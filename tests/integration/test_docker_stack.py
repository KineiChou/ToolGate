"""Full Docker Compose stack integration tests (Gateway + OPA + PostgreSQL 16 + Mock Tools).

Executed in CI (or locally via `TOOLGATE_RUN_DOCKER_INTEGRATION=1 uv run pytest tests/integration`)
once `docker compose up -d` is running.
"""

from __future__ import annotations

import os
import subprocess

import httpx
import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("TOOLGATE_RUN_DOCKER_INTEGRATION") != "1",
        reason="Set TOOLGATE_RUN_DOCKER_INTEGRATION=1 with Docker Compose running",
    ),
]

GATEWAY_URL = os.environ.get("TOOLGATE_BASE_URL", "http://localhost:8080")


async def test_live_gateway_health_invoke_and_audit_roundtrip() -> None:
    async with httpx.AsyncClient(base_url=GATEWAY_URL, timeout=5.0) as client:
        ready = await client.get("/readyz")
        assert ready.status_code == 200

        allowed = await client.post(
            "/v1/tools/crm/get_customer/invoke",
            headers={
                "X-ToolGate-Key": "tg_dev_reader_key",
                "X-Session-Id": "s-docker-int-1",
            },
            json={"args": {"customer_id": 42}},
        )
        assert allowed.status_code == 200
        audit_id = allowed.json()["decision"]["audit_id"]

        denied = await client.post(
            "/v1/tools/db/query/invoke",
            headers={
                "X-ToolGate-Key": "tg_dev_reader_key",
                "X-Session-Id": "s-docker-int-1",
            },
            json={"args": {"sql": "DROP TABLE audit_logs"}},
        )
        assert denied.status_code == 403
        assert denied.json()["decision"]["rule_id"] == "R-ARG-01"

        audit_resp = await client.get(
            f"/v1/audit/decisions/{audit_id}",
            headers={"X-ToolGate-Audit-Key": "dev-audit-key-replace-me"},
        )
        assert audit_resp.status_code == 200
        assert audit_resp.json()["audit_id"] == audit_id


def test_threat_t9_writer_role_cannot_update_or_delete_audit_logs() -> None:
    """Verify toolgate_writer cannot UPDATE or DELETE rows in audit_logs."""
    for forbidden_sql in (
        "DELETE FROM audit_logs;",
        "UPDATE audit_logs SET decision = 'allow';",
    ):
        proc = subprocess.run(  # noqa: S603
            [  # noqa: S607
                "docker",
                "compose",
                "exec",
                "-T",
                "-e",
                "PGPASSWORD=change-me-writer",
                "postgres",
                "psql",
                "-U",
                "toolgate_writer",
                "-d",
                "toolgate",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                forbidden_sql,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "permission denied for table audit_logs" in proc.stderr.lower()
