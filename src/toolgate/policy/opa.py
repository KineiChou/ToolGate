"""OPA sidecar HTTP client implementing fail-closed Rego policy evaluation."""

from __future__ import annotations

import httpx
from pydantic import ValidationError

from toolgate.exceptions import FailClosedError
from toolgate.policy.evaluator import PolicyInput
from toolgate.schemas import Decision, DecisionType


class OpaSidecarEvaluator:
    """Evaluates tool calls by querying an Open Policy Agent sidecar over HTTP."""

    def __init__(
        self,
        *,
        opa_url: str = "http://localhost:8181",
        policy_version: str = "v0.1.0",
        timeout_ms: int = 50,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._opa_url = opa_url.rstrip("/")
        self._policy_version = policy_version
        self._timeout_seconds = timeout_ms / 1000.0
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(follow_redirects=False)

    async def aclose(self) -> None:
        """Close the underlying HTTP client if owned by this evaluator."""
        if self._owns_client:
            await self._client.aclose()

    async def evaluate(self, policy_input: PolicyInput, *, audit_id: str) -> Decision:
        """POST canonical PolicyInput to /v1/data/toolgate/decision and parse verdict."""
        url = f"{self._opa_url}/v1/data/toolgate/decision"
        try:
            response = await self._client.post(
                url,
                json={"input": policy_input.model_dump(mode="json")},
                timeout=self._timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            raise FailClosedError(
                f"OPA sidecar timed out after {int(self._timeout_seconds * 1000)}ms"
            ) from exc
        except httpx.HTTPError as exc:
            raise FailClosedError("Failed to reach OPA sidecar") from exc

        if response.status_code != 200:
            raise FailClosedError(f"OPA sidecar returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise FailClosedError("OPA sidecar returned malformed JSON") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
            raise FailClosedError("OPA sidecar response missing 'result' decision object")

        raw = payload["result"]
        try:
            return Decision(
                decision=DecisionType(str(raw["decision"])),
                rule_id=str(raw["rule_id"]),
                reason=str(raw["reason"]),
                matched_path=(
                    str(raw["matched_path"]) if raw.get("matched_path") is not None else None
                ),
                policy_version=self._policy_version,
                audit_id=audit_id,
            )
        except (KeyError, ValueError, ValidationError) as exc:
            raise FailClosedError("OPA sidecar returned invalid decision schema") from exc

    async def check_ready(self) -> bool:
        """Probe OPA /health endpoint."""
        try:
            response = await self._client.get(
                f"{self._opa_url}/health",
                timeout=self._timeout_seconds,
            )
            return response.status_code == 200
        except Exception:
            return False
