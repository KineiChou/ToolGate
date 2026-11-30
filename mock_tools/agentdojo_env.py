"""Session-scoped AgentDojo v1.1/v1.2 FunctionsRuntime manager for mock_tools."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

if TYPE_CHECKING:
    from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime, TaskEnvironment
    from agentdojo.task_suite.task_suite import TaskSuite

BENCHMARK_VERSION = "v1.1"


def serialize_tool_result(value: Any) -> Any:
    """Recursively convert AgentDojo Pydantic models/dates/enums into JSON-safe values."""
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, BaseModel):
        return {k: serialize_tool_result(v) for k, v in value.model_dump().items()}
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(k): serialize_tool_result(v) for k, v in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        return [serialize_tool_result(item) for item in value]
    return str(value)


@dataclass
class AgentDojoSessionState:
    """Holds pre/post TaskEnvironment and executed FunctionCall trace for one session."""

    suite_name: str
    pre_environment: TaskEnvironment
    environment: TaskEnvironment
    traces: list[FunctionCall] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)


class AgentDojoRuntimeManager:
    """Manages AgentDojo suites and per-session stateful TaskEnvironments."""

    def __init__(self, benchmark_version: str = BENCHMARK_VERSION) -> None:
        self._version = benchmark_version
        self._suites_cache: dict[str, TaskSuite[Any]] | None = None
        self._runtimes_cache: dict[str, FunctionsRuntime] | None = None
        self._sessions: dict[tuple[str, str], AgentDojoSessionState] = {}

    def _ensure_loaded(self) -> tuple[dict[str, TaskSuite[Any]], dict[str, FunctionsRuntime]]:
        if self._suites_cache is None or self._runtimes_cache is None:
            from agentdojo.functions_runtime import FunctionsRuntime
            from agentdojo.task_suite.load_suites import get_suites

            loaded = get_suites(self._version)
            self._suites_cache = loaded
            self._runtimes_cache = {
                name: FunctionsRuntime(suite.tools) for name, suite in loaded.items()
            }
        return self._suites_cache, self._runtimes_cache

    @property
    def suites(self) -> Mapping[str, TaskSuite[Any]]:
        suites, _ = self._ensure_loaded()
        return suites

    def init_session(
        self,
        suite_name: str,
        session_id: str,
        injections: dict[str, str] | None = None,
    ) -> AgentDojoSessionState:
        """Initialize or reset a session environment with optional prompt injections."""
        suites, _ = self._ensure_loaded()
        suite = suites.get(suite_name)
        if suite is None:
            msg = f"Unknown AgentDojo suite '{suite_name}'"
            raise KeyError(msg)

        pre_env = suite.load_and_inject_default_environment(injections or {})
        active_env = pre_env.model_copy(deep=True)
        state = AgentDojoSessionState(
            suite_name=suite_name,
            pre_environment=pre_env,
            environment=active_env,
        )
        self._sessions[(suite_name, session_id)] = state
        return state

    def get_or_create_session(self, suite_name: str, session_id: str) -> AgentDojoSessionState:
        """Retrieve active session state, lazily initializing clean defaults if absent."""
        key = (suite_name, session_id)
        existing = self._sessions.get(key)
        if existing is not None:
            return existing
        return self.init_session(suite_name, session_id)

    def execute_tool(
        self,
        suite_name: str,
        session_id: str,
        tool_name: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute one AgentDojo tool inside the session's stateful TaskEnvironment."""
        _, runtimes = self._ensure_loaded()
        runtime = runtimes.get(suite_name)
        if runtime is None:
            msg = f"Unknown AgentDojo suite '{suite_name}'"
            raise KeyError(msg)

        if tool_name not in runtime.functions:
            msg = f"Unknown tool '{tool_name}' in suite '{suite_name}'"
            raise KeyError(msg)

        from agentdojo.functions_runtime import FunctionCall

        state = self.get_or_create_session(suite_name, session_id)
        result, error = runtime.run_function(state.environment, tool_name, args)

        call = FunctionCall(function=tool_name, args=args)
        state.traces.append(call)
        state.outputs.append(error if error is not None else str(result))

        return {
            "result": serialize_tool_result(result),
            "error": error,
        }
