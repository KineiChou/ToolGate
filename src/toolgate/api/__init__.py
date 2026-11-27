"""FastAPI route handlers for proxy, audit, admin, and health endpoints."""

from toolgate.api.app import create_app
from toolgate.api.deps import GatewayComponents, build_default_components, get_components

__all__ = [
    "GatewayComponents",
    "build_default_components",
    "create_app",
    "get_components",
]
