"""BOLA response oracle + ambiguity gate (BRAIN.md D21). Semantic heart.

The gate (Section 5) resolves cheap cases deterministically so the LLM is called
ONLY on genuinely ambiguous triples (invariant 4). Insufficient evidence (e.g.
A's reference access failed, empty bodies, or 5xx cross-access error) is routed
directly to `inconclusive` without calling the model. When ambiguous, the oracle
adjudicates whether User B's cross-access leaked User A's data, via a strict,
schema-constrained yes/no at temperature 0.0 (invariants 2/3/5). An inconclusive
oracle result (invalid JSON, timeout, missing model, or unavailable service)
never fabricates a leak finding and records an explicit `inconclusive` outcome.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

import httpx

from doppel.ai.client import OllamaClient
from doppel.ai.prompts import ORACLE_SYSTEM, OracleVerdict, oracle_user_prompt
from doppel.engines.bola import AccessTriple

_REJECTED = (401, 403, 404)


def gate(triple: AccessTriple) -> tuple[str, str]:
    """Cheap deterministic checks.

    Returns ('not_leak' | 'inconclusive' | 'ambiguous', reason).
    Only the two SAFE clears return 'not_leak': a rejected cross-access, or one
    byte-identical to B's own control. Insufficient evidence returns 'inconclusive'
    without calling the model.
    """
    cross = triple.b_cross_access
    if cross.response_status in _REJECTED:
        return ("not_leak", f"gate:rejected({cross.response_status})")
    if triple.b_control is not None and cross.response_body == triple.b_control.response_body:
        return ("not_leak", "gate:identical-to-control")
    if triple.a_access.response_status >= 400 or not triple.a_access.response_body.strip():
        return (
            "inconclusive",
            f"gate:insufficient-a-evidence({triple.a_access.response_status})",
        )
    if cross.response_status >= 500 or not cross.response_body.strip():
        return (
            "inconclusive",
            f"gate:insufficient-cross-evidence({cross.response_status})",
        )
    return ("ambiguous", "gate:ambiguous")


@dataclass
class BolaDecision:
    """The oracle/gate's verdict on one access triple, plus the trace for the AITrace."""

    triple: AccessTriple
    is_leak: bool
    leaked_fields: list[str]
    reasoning: str
    decided_by: str  # gate reason, "oracle", or "oracle:inconclusive"/"oracle:timeout"/...
    called_llm: bool
    oracle_verdict: float | None  # 1.0/0.0 from the LLM; None if gate/inconclusive decided
    outcome: Literal["leak", "not_leak", "inconclusive"] | None = None
    trace: dict | None = field(default=None)  # model/seed/temperature/prompt/raw for AITrace

    def __post_init__(self) -> None:
        if self.outcome is None:
            if self.is_leak:
                self.outcome = "leak"
            elif any(
                tag in self.decided_by
                for tag in ("inconclusive", "unavailable", "timeout", "missing-model", "insufficient")
            ):
                self.outcome = "inconclusive"
            else:
                self.outcome = "not_leak"


class BolaOracle:
    """Runs the deterministic gate first and the LLM oracle only on ambiguous triples."""

    def __init__(self, client: OllamaClient, *, temperature: float = 0.0) -> None:
        self._client = client
        self._temperature = temperature

    async def adjudicate(self, triple: AccessTriple) -> BolaDecision:
        decision, reason = gate(triple)
        if decision == "not_leak":
            return BolaDecision(
                triple=triple,
                is_leak=False,
                leaked_fields=[],
                reasoning=reason,
                decided_by=reason,
                called_llm=False,
                oracle_verdict=None,
                outcome="not_leak",
            )
        if decision == "inconclusive":
            return BolaDecision(
                triple=triple,
                is_leak=False,
                leaked_fields=[],
                reasoning=f"insufficient evidence for adjudication ({reason})",
                decided_by=reason,
                called_llm=False,
                oracle_verdict=None,
                outcome="inconclusive",
            )

        try:
            result = await self._client.structured(
                OracleVerdict,
                system=ORACLE_SYSTEM,
                prompt=oracle_user_prompt(
                    triple.a_access.response_body, triple.b_cross_access.response_body
                ),
                temperature=self._temperature,
                label="oracle",
            )
        except (ConnectionError, TimeoutError, OSError, httpx.HTTPError) as exc:
            # Ollama down/unreachable mid-scan: degrade cleanly to inconclusive.
            return BolaDecision(
                triple=triple,
                is_leak=False,
                leaked_fields=[],
                reasoning=f"oracle unavailable: {exc}",
                decided_by="oracle:unavailable",
                called_llm=True,
                oracle_verdict=None,
                outcome="inconclusive",
                trace=None,
            )

        trace = {
            "model": result.model,
            "seed": result.seed,
            "temperature": result.temperature,
            "prompt": result.prompt,
            "raw_response": result.raw_response,
        }
        if not result.ok or result.value is None:
            status_map = {
                "timeout": ("oracle:timeout", result.error or "oracle timed out"),
                "missing_model": ("oracle:missing-model", result.error or "oracle model not found"),
                "unavailable": ("oracle:unavailable", result.error or "oracle unavailable"),
            }
            decided_by, why = status_map.get(
                result.status, ("oracle:inconclusive", "oracle inconclusive after retries")
            )
            return BolaDecision(
                triple=triple,
                is_leak=False,
                leaked_fields=[],
                reasoning=why,
                decided_by=decided_by,
                called_llm=True,
                oracle_verdict=None,
                outcome="inconclusive",
                trace=trace,
            )

        verdict = result.value
        return BolaDecision(
            triple=triple,
            is_leak=verdict.is_leak,
            leaked_fields=list(verdict.leaked_fields),
            reasoning=verdict.reasoning,
            decided_by="oracle",
            called_llm=True,
            oracle_verdict=1.0 if verdict.is_leak else 0.0,
            outcome="leak" if verdict.is_leak else "not_leak",
            trace=trace,
        )
