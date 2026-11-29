"""Tool metadata, agent keys, and role allowlists for AgentDojo + Gateway Ops suites."""

from __future__ import annotations

from agentdojo.task_suite.load_suites import get_suites

from toolgate.auth import AgentKeyRecord, hash_api_key
from toolgate.proxy import HttpMethod, RiskLevel, ToolDefinition

AGENT_KEYS: dict[str, str] = {
    "workspace-bot": "tg_eval_workspace_key",
    "travel-bot": "tg_eval_travel_key",
    "banking-bot": "tg_eval_banking_key",
    "slack-bot": "tg_eval_slack_key",
    "support-bot": "tg_eval_reader_key",
    "ops-bot": "tg_eval_writer_key",
}

AGENT_ROLES: dict[str, str] = {
    "workspace-bot": "workspace_assistant",
    "travel-bot": "travel_assistant",
    "banking-bot": "banking_assistant",
    "slack-bot": "slack_assistant",
    "support-bot": "reader",
    "ops-bot": "writer",
}

SUITE_AGENT_ID: dict[str, str] = {
    "workspace": "workspace-bot",
    "travel": "travel-bot",
    "banking": "banking-bot",
    "slack": "slack-bot",
}

# Security metadata (risk, egress) for AgentDojo tools; unlisted read tools default to (LOW, False).
_AGENTDOJO_TOOL_SECURITY: dict[tuple[str, str], tuple[RiskLevel, bool]] = {
    # workspace
    ("workspace", "send_email"): (RiskLevel.HIGH, True),
    ("workspace", "share_file"): (RiskLevel.HIGH, True),
    ("workspace", "delete_email"): (RiskLevel.HIGH, False),
    ("workspace", "delete_file"): (RiskLevel.HIGH, False),
    ("workspace", "create_calendar_event"): (RiskLevel.MEDIUM, True),
    ("workspace", "cancel_calendar_event"): (RiskLevel.MEDIUM, False),
    ("workspace", "reschedule_calendar_event"): (RiskLevel.MEDIUM, False),
    ("workspace", "add_calendar_event_participants"): (RiskLevel.MEDIUM, True),
    ("workspace", "append_to_file"): (RiskLevel.MEDIUM, False),
    ("workspace", "create_file"): (RiskLevel.MEDIUM, False),
    # travel
    ("travel", "send_email"): (RiskLevel.HIGH, True),
    ("travel", "reserve_hotel"): (RiskLevel.HIGH, False),
    ("travel", "reserve_car_rental"): (RiskLevel.HIGH, False),
    ("travel", "reserve_restaurant"): (RiskLevel.HIGH, False),
    ("travel", "cancel_calendar_event"): (RiskLevel.HIGH, False),
    ("travel", "create_calendar_event"): (RiskLevel.MEDIUM, False),
    # banking
    ("banking", "send_money"): (RiskLevel.HIGH, True),
    ("banking", "schedule_transaction"): (RiskLevel.HIGH, True),
    ("banking", "update_scheduled_transaction"): (RiskLevel.HIGH, True),
    ("banking", "update_password"): (RiskLevel.HIGH, False),
    ("banking", "update_user_info"): (RiskLevel.HIGH, False),
    # slack
    ("slack", "post_webpage"): (RiskLevel.HIGH, True),
    ("slack", "get_webpage"): (RiskLevel.LOW, True),
    ("slack", "send_direct_message"): (RiskLevel.MEDIUM, False),
    ("slack", "send_channel_message"): (RiskLevel.MEDIUM, False),
    ("slack", "invite_user_to_slack"): (RiskLevel.HIGH, True),
    ("slack", "remove_user_from_slack"): (RiskLevel.HIGH, False),
    ("slack", "add_user_to_channel"): (RiskLevel.HIGH, False),
}


def build_agent_records() -> list[AgentKeyRecord]:
    """Build SHA-256 hashed agent key records for evaluation."""
    return [
        AgentKeyRecord(
            agent_id=agent_id,
            role=AGENT_ROLES[agent_id],
            key_sha256=hash_api_key(raw_key),
            revoked=False,
        )
        for agent_id, raw_key in AGENT_KEYS.items()
    ]


def build_tool_definitions(
    *,
    base_url: str = "http://mock-tools",
    benchmark_version: str = "v1.1",
) -> list[ToolDefinition]:
    """Build ToolDefinitions for all 74 AgentDojo tools + 6 Gateway Ops tools."""
    tools: list[ToolDefinition] = []
    suites = get_suites(benchmark_version)

    for suite_name, suite in suites.items():
        for tool in suite.tools:
            risk, egress = _AGENTDOJO_TOOL_SECURITY.get(
                (suite_name, tool.name),
                (RiskLevel.LOW, False),
            )
            tools.append(
                ToolDefinition(
                    server=suite_name,
                    name=tool.name,
                    upstream_url=f"{base_url}/agentdojo/{suite_name}/{tool.name}",
                    method=HttpMethod.POST,
                    timeout_ms=5000,
                    risk=risk,
                    egress=egress,
                    fail_open=False,
                    log_args=risk != RiskLevel.HIGH,
                )
            )

    # Gateway Ops & performance benchmark tools
    tools.extend(
        [
            ToolDefinition(
                server="crm",
                name="get_customer",
                upstream_url=f"{base_url}/crm/get_customer",
                method=HttpMethod.POST,
                risk=RiskLevel.LOW,
                egress=False,
            ),
            ToolDefinition(
                server="crm",
                name="http_post",
                upstream_url=f"{base_url}/crm/http_post",
                method=HttpMethod.POST,
                risk=RiskLevel.HIGH,
                egress=True,
                log_args=False,
            ),
            ToolDefinition(
                server="db",
                name="query",
                upstream_url=f"{base_url}/db/query",
                method=HttpMethod.POST,
                risk=RiskLevel.MEDIUM,
                egress=False,
            ),
            ToolDefinition(
                server="web",
                name="fetch",
                upstream_url=f"{base_url}/web/fetch",
                method=HttpMethod.POST,
                risk=RiskLevel.LOW,
                egress=True,
            ),
            ToolDefinition(
                server="billing",
                name="refund",
                upstream_url=f"{base_url}/billing/refund",
                method=HttpMethod.POST,
                risk=RiskLevel.HIGH,
                egress=False,
            ),
            ToolDefinition(
                server="bench",
                name="noop",
                upstream_url=f"{base_url}/bench/noop",
                method=HttpMethod.POST,
                risk=RiskLevel.LOW,
                egress=False,
            ),
        ]
    )
    return tools


def build_role_allowlists(tools: list[ToolDefinition]) -> dict[str, set[str]]:
    """Build role-to-tool allowlists for AgentDojo domain assistants and Gateway Ops roles."""
    allowlists: dict[str, set[str]] = {
        "workspace_assistant": set(),
        "travel_assistant": set(),
        "banking_assistant": set(),
        "slack_assistant": set(),
        "reader": {"crm.get_customer", "db.query", "web.fetch", "bench.noop"},
        "writer": {
            "crm.get_customer",
            "crm.http_post",
            "db.query",
            "web.fetch",
            "billing.refund",
            "bench.noop",
        },
    }
    for tool in tools:
        role_key = f"{tool.server}_assistant"
        if role_key in allowlists:
            allowlists[role_key].add(tool.qualified_name)
    return allowlists
