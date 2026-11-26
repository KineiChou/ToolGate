"""API-key authentication, role resolution, and X-Session-Id agent binding."""

from toolgate.auth.keystore import (
    AgentKeyRecord,
    AgentPrincipal,
    Authenticator,
    PostgresApiKeyAuthenticator,
    hash_api_key,
)
from toolgate.auth.session import (
    PostgresSessionBindingStore,
    SessionBindingStore,
    validate_session_id,
)

__all__ = [
    "AgentKeyRecord",
    "AgentPrincipal",
    "Authenticator",
    "PostgresApiKeyAuthenticator",
    "PostgresSessionBindingStore",
    "SessionBindingStore",
    "hash_api_key",
    "validate_session_id",
]
