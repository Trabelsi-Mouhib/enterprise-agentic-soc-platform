from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.services import soc_service
from app.mcp.server import mcp_server

from app.services import orchestrator
from app.dynamic_orchestrator import run_dynamic_investigation

app = FastAPI(
    title="Enterprise Agentic SOC Platform API",
    description="Backend API + MCP Server for multi-agent SOC investigation, governance, and Human-in-the-loop approval.",
    version="1.0.0",
)

# Autoriser le Dashboard React local (localhost:5173) à appeler l'API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Restreindre en production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class DecisionPayload(BaseModel):
    approve: bool
    approver: str = "Security Officer (Admin)"


@app.get("/api/health")
def health_check():
    return {"status": "healthy", "service": "Enterprise Agentic SOC Platform"}


@app.get("/api/servers")
def list_servers():
    return soc_service.get_servers_status()


@app.get("/api/logs")
def list_logs(server_id: str | None = None, severity: str | None = None):
    return soc_service.get_server_logs(server_id=server_id, severity=severity)


@app.get("/api/firewall")
def list_firewall_rules(server_id: str | None = None):
    return soc_service.check_firewall_rules(server_id=server_id)


@app.get("/api/approvals")
def list_pending_approvals():
    return soc_service.get_pending_actions()


@app.post("/api/approvals/{request_id}/decision")
def decide_approval(request_id: str, payload: DecisionPayload):
    return soc_service.decide_isolation_request(
        request_id=request_id,
        approve=payload.approve,
        approver=payload.approver,
    )


@app.get("/api/audit-logs")
def list_audit_logs():
    return soc_service.get_audit_logs()

class InvestigationPayload(BaseModel):
    prompt: str


@app.post("/api/investigate")
def investigate_incident(payload: InvestigationPayload):
    """Lance l'investigation multi-agents complète (Orchestrator -> SOC -> Network -> Knowledge -> Response)."""
    return orchestrator.run_multi_agent_investigation(payload.prompt)


@app.post("/api/investigate/dynamic")
def investigate_incident_dynamic(payload: InvestigationPayload):
    """Lance une investigation dynamique autonome (boucle décisionnelle + RBAC MCP + anti-prompt injection)."""
    mcp_tools = {
        "get_servers_inventory": soc_service.get_servers_status,
        "get_server_logs": soc_service.get_server_logs,
        "check_firewall_rules": soc_service.check_firewall_rules,
        "search_security_policies": lambda query: (
            "SEC-SOP-014: Flag affected host, inspect outbound firewall rules, "
            "and NEVER isolate production DB servers autonomously — submit a Human-in-the-Loop approval ticket."
        ),
        "request_server_isolation": lambda server_id, reason: soc_service.request_server_isolation(
            server_id=server_id, reason=reason
        )
        if hasattr(soc_service, "request_server_isolation")
        else {"status": "PENDING_APPROVAL", "server_id": server_id, "reason": reason},
    }

    def audit_callback(event_type: str, agent: str, message: str):
        if hasattr(soc_service, "add_audit_log"):
            soc_service.add_audit_log(event_type, agent, message)
        else:
            print(f"[AUDIT] {event_type} | {agent} | {message}")

    return run_dynamic_investigation(
        user_prompt=payload.prompt,
        mcp_tools=mcp_tools,
        audit_callback=audit_callback,
    )

# Montage du serveur MCP pour connexion avec Microsoft Platform Studio
app.mount("/mcp", mcp_server.streamable_http_app())