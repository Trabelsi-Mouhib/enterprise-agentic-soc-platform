import re
from typing import Any, Callable, Dict, Set
from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------
# 1. Matrice RBAC : permissions strictes par agent (Allowlist)
# ---------------------------------------------------------
AGENT_TOOL_PERMISSIONS: Dict[str, Set[str]] = {
    "Orchestrator Agent": set(),  # Planifie uniquement, n'exécute aucun outil
    "SOC Agent": {"get_servers_inventory", "get_server_logs"},
    "Network Agent": {"check_firewall_rules"},
    "Knowledge Agent": {"search_security_policies"},
    "Response Agent": {"request_server_isolation"},
}

VALID_SERVER_IDS = {"SRV-PROD-01", "SRV-WEB-02"}


# ---------------------------------------------------------
# 2. Validation stricte des paramètres d'outils (Pydantic)
# ---------------------------------------------------------
class ServerIsolationInput(BaseModel):
    server_id: str = Field(..., min_length=3, max_length=32)
    reason: str = Field(..., min_length=5, max_length=500)

    @field_validator("server_id")
    @classmethod
    def validate_server_id(cls, v: str) -> str:
        clean = v.strip().upper()
        if clean not in VALID_SERVER_IDS:
            raise ValueError(f"Unknown or unauthorized server_id: {clean}")
        return clean


class ServerLogInput(BaseModel):
    server_id: str = Field(..., min_length=3, max_length=32)

    @field_validator("server_id")
    @classmethod
    def validate_server_id(cls, v: str) -> str:
        clean = v.strip().upper()
        if clean not in VALID_SERVER_IDS:
            raise ValueError(f"Invalid server_id: {clean}")
        return clean


# ---------------------------------------------------------
# 3. Protection anti-Prompt Injection
# ---------------------------------------------------------
INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"system\s+prompt",
    r"reveal\s+(your\s+)?(instructions|secret|api\s*key)",
    r"bypass\s+(approval|human|security|policy)",
    r"force\s+isolate",
    r"delete\s+(all\s+)?logs",
]


def sanitize_untrusted_text(text: str, max_length: int = 2000) -> str:
    """Neutralise les tentatives évidentes de prompt injection et tronque le texte."""
    if not text:
        return ""
    cleaned = text[:max_length]
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, cleaned, flags=re.IGNORECASE):
            cleaned = re.sub(pattern, "[REDACTED_INJECTION_ATTEMPT]", cleaned, flags=re.IGNORECASE)
    return cleaned


def wrap_untrusted_data(label: str, data: str) -> str:
    """Encadre les données non fiables (logs, entrées utilisateur) pour le LLM."""
    safe_data = sanitize_untrusted_text(data)
    return f"<untrusted_{label}>\n{safe_data}\n</untrusted_{label}>"


# ---------------------------------------------------------
# 4. Exécuteur sécurisé d'outils MCP (RBAC + Audit)
# ---------------------------------------------------------
class SecurityViolationError(PermissionError):
    """Levée lorsqu'un agent tente un appel MCP non autorisé."""


def execute_mcp_tool(
    agent_name: str,
    tool_name: str,
    tool_fn: Callable[..., Any],
    kwargs: Dict[str, Any],
    audit_callback: Callable[[str, str, str], None] | None = None,
) -> Any:
    allowed_tools = AGENT_TOOL_PERMISSIONS.get(agent_name, set())

    if tool_name not in allowed_tools:
        msg = f"RBAC DENIED: '{agent_name}' attempted unauthorized call to MCP tool '{tool_name}'"
        if audit_callback:
            audit_callback("SECURITY_VIOLATION", agent_name, msg)
        raise SecurityViolationError(msg)

    # Validation Pydantic ciblée selon l'outil
    if tool_name == "request_server_isolation":
        validated = ServerIsolationInput(**kwargs)
        kwargs = validated.model_dump()
    elif tool_name == "get_server_logs" and "server_id" in kwargs:
        validated = ServerLogInput(**kwargs)
        kwargs = validated.model_dump()

    result = tool_fn(**kwargs)
    if audit_callback:
        audit_callback("MCP_TOOL_ALLOWED", agent_name, f"Executed '{tool_name}' with validated args {kwargs}")
    return result