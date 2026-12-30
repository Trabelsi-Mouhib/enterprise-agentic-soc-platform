from mcp.server.fastmcp import FastMCP
from typing import Optional
from app.services import soc_service

# Initialisation du serveur MCP
mcp_server = FastMCP("Enterprise-SOC-Agentic-Tools")


@mcp_server.tool()
def get_servers_inventory() -> dict:
    """
    Returns the list of all monitored enterprise servers, their IP addresses, roles,
    criticality level, and whether they are currently ONLINE or ISOLATED.
    Use this first to identify the servers in the environment.
    """
    return soc_service.get_servers_status()


@mcp_server.tool()
def get_server_logs(server_id: Optional[str] = None, severity: Optional[str] = None) -> list:
    """
    Retrieves security and network logs for SOC incident investigation.
    Optionally filter by server_id (e.g., 'SRV-PROD-01') and/or severity ('INFO', 'WARNING', 'CRITICAL').
    Use this tool to detect suspicious outbound connections, port anomalies, or data exfiltration.
    """
    soc_service.log_audit_event(
        actor="SOC Agent (MCP)",
        action="READ_NETWORK_LOGS",
        target=server_id or "ALL_SERVERS",
        status="SUCCESS",
        details=f"Queried logs with severity={severity or 'ALL'}",
    )
    return soc_service.get_server_logs(server_id=server_id, severity=severity)


@mcp_server.tool()
def check_firewall_rules(server_id: Optional[str] = None) -> list:
    """
    Checks active firewall rules for a specific server or all servers.
    Use this tool to identify misconfigurations, overly permissive rules, or high-risk open ports.
    """
    soc_service.log_audit_event(
        actor="Network Agent (MCP)",
        action="CHECK_FIREWALL_RULES",
        target=server_id or "ALL_SERVERS",
        status="SUCCESS",
        details="Inspected active firewall rules for misconfigurations.",
    )
    return soc_service.check_firewall_rules(server_id=server_id)


@mcp_server.tool()
def request_server_isolation(server_id: str, reason: str) -> dict:
    """
    Submits a Human-in-the-loop approval request to isolate a compromised server from the network.
    IMPORTANT: This tool does NOT immediately isolate the server. It creates a pending approval ticket
    that a Security Officer must validate on the Enterprise Governance Dashboard.
    """
    return soc_service.request_server_isolation(server_id=server_id, reason=reason)