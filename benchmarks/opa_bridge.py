"""Multi-worker OPA CLI REPL pool exposing /v1/data/toolgate/decision over ASGI.

Allows OpaSidecarEvaluator to run its unmodified HTTP client path against a
concurrent pool of genuine Open Policy Agent Go runtime workers without requiring
TCP socket connect() inside sandboxed test/benchmark environments.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, FastAPI


def resolve_opa_binary() -> str:
    """Locate the OPA CLI binary in .venv/bin/opa or system PATH."""
    venv_opa = Path(".venv/bin/opa")
    if venv_opa.is_file():
        return str(venv_opa)
    found = shutil.which("opa")
    if found is not None:
        return found
    msg = "OPA binary not found at .venv/bin/opa or on PATH"
    raise RuntimeError(msg)


def _read_one_json_object(stream: Any) -> dict[str, Any]:
    """Read one complete top-level JSON object from OPA REPL stdout."""
    chars: list[str] = []
    depth = 0
    started = False
    in_string = False
    escaped = False

    while True:
        ch: str = stream.read(1)
        if not ch:
            msg = "OPA REPL process closed stdout unexpectedly"
            raise RuntimeError(msg)

        if started:
            chars.append(ch)

        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"' and started:
            in_string = True
        elif ch == "{":
            if not started:
                started = True
                chars.append(ch)
            depth += 1
        elif ch == "}" and started:
            depth -= 1
            if depth == 0:
                parsed = json.loads("".join(chars))
                if not isinstance(parsed, dict):
                    msg = "Expected dict from OPA REPL"
                    raise RuntimeError(msg)
                return parsed


def _eval_on_proc(proc: subprocess.Popen[str], query: str) -> dict[str, Any]:
    assert proc.stdin is not None
    assert proc.stdout is not None
    proc.stdin.write(query)
    proc.stdin.flush()
    return _read_one_json_object(proc.stdout)


class OpaReplRunner:
    """Pool of persistent OPA Go runtime workers evaluating data.toolgate.decision."""

    def __init__(
        self,
        bundle_dir: Path = Path("policies/toolgate"),
        *,
        workers: int = 4,
    ) -> None:
        opa_bin = resolve_opa_binary()
        self._procs: list[subprocess.Popen[str]] = []
        self._pool: asyncio.Queue[subprocess.Popen[str]] = asyncio.Queue()

        for _ in range(max(1, workers)):
            proc = subprocess.Popen(  # noqa: S603
                [opa_bin, "run", str(bundle_dir)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            assert proc.stdin is not None
            proc.stdin.write("json\n")
            proc.stdin.flush()
            self._procs.append(proc)
            self._pool.put_nowait(proc)

    async def evaluate_decision(self, policy_input: dict[str, Any]) -> dict[str, Any]:
        """Evaluate data.toolgate.decision on an available OPA worker in a worker thread."""
        encoded = json.dumps(policy_input, separators=(",", ":"))
        query = f"data.toolgate.decision with input as {encoded}\n"

        proc = await self._pool.get()
        try:
            envelope = await asyncio.to_thread(_eval_on_proc, proc, query)
        finally:
            self._pool.put_nowait(proc)

        result_rows = envelope.get("result")
        if not isinstance(result_rows, list) or not result_rows:
            msg = f"OPA returned empty result: {envelope}"
            raise RuntimeError(msg)
        expressions = result_rows[0].get("expressions", [])
        value = expressions[0].get("value")
        if not isinstance(value, dict):
            msg = f"Expected decision object from OPA, got {value!r}"
            raise RuntimeError(msg)
        return value

    def close(self) -> None:
        """Terminate all pooled OPA worker subprocesses."""
        for proc in self._procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()


def create_opa_bridge_app(runner: OpaReplRunner) -> FastAPI:
    """Create an ASGI app speaking the OPA REST API (/v1/data/toolgate/decision)."""
    opa_app = FastAPI(title="OPA Local Sidecar Bridge")

    @opa_app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @opa_app.post("/v1/data/toolgate/decision")
    async def evaluate_decision(
        payload: Annotated[dict[str, Any], Body()],
    ) -> dict[str, Any]:
        raw_input = payload.get("input", {})
        if not isinstance(raw_input, dict):
            raw_input = {}
        decision_obj = await runner.evaluate_decision(raw_input)
        return {"result": decision_obj}

    return opa_app
