import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List

from dotenv import load_dotenv
from groq import Groq

from app.services import soc_service

# Load environment variables from backend/.env
load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")


def _run_knowledge_lookup(port: int | None) -> Dict[str, Any]:
    """Internal Knowledge Agent (RAG policy lookup)."""
    if port == 4444:
        return {
            "policy_id": "SEC-SOP-014",
            "title": "Data Exfiltration & Unauthorized Reverse Shell Response",
            "guideline": (
                "1. Flag the affected host and inspect outbound firewall rules. "
                "2. Do NOT isolate production database servers autonomously — submit a "
                "Human-in-the-loop approval ticket for the Security Officer. "
                "3. Disable overly permissive legacy firewall rules on non-standard ports."
            ),
        }
    return {
        "policy_id": "SEC-SOP-001",
        "title": "General Incident Triage",
        "guideline": "Monitor logs, verify asset criticality, and escalate anomalies.",
    }


def _call_groq_reasoning(
    user_prompt: str,
    servers: Dict[str, Any],
    logs: List[Dict[str, Any]],
    firewall_rules: List[Dict[str, Any]],
    sop: Dict[str, Any],
) -> Dict[str, Any]:
    """Calls Groq LLM to dynamically analyze the SOC incident and produce a structured JSON report."""
    client = Groq(api_key=GROQ_API_KEY)

    system_prompt = """
You are the Enterprise Agentic SOC Platform Orchestrator.
You coordinate 4 specialized agents:
1. SOC Agent (log & anomaly detection)
2. Network Agent (firewall & traffic inspection)
3. Knowledge Agent (internal security policy / RAG)
4. Response Agent (prioritized remediation & human-in-the-loop governance)

Analyze the provided infrastructure state, security logs, firewall rules, and internal policy.
Respond ONLY with valid JSON matching this exact schema:
{
  "severity": "CRITICAL | HIGH | MEDIUM | LOW",
  "impacted_server": "server_id string (e.g. SRV-PROD-01)",
  "soc_analysis": "concise technical analysis from SOC Agent",
  "network_analysis": "concise firewall & traffic analysis from Network Agent",
  "root_cause": "clear root cause explanation",
  "remediation_plan": [
    "Step 1 ...",
    "Step 2 ...",
    "Step 3 ..."
  ],
  "should_request_isolation": true,
  "isolation_reason": "short justification for the Human-in-the-loop approval ticket"
}
""".strip()

    user_content = json.dumps(
        {
            "user_incident_report": user_prompt,
            "servers": servers,
            "security_logs": logs,
            "firewall_rules": firewall_rules,
            "applicable_policy": sop,
        },
        indent=2,
    )

    completion = client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
        temperature=0.2,
        response_format={"type": "json_object"},
    )

    raw_text = completion.choices[0].message.content
    return json.loads(raw_text)


def run_multi_agent_investigation(user_prompt: str) -> Dict[str, Any]:
    """Executes the full AI-powered Multi-Agent SOC investigation."""
    trace: List[Dict[str, Any]] = []

    def add_step(agent: str, role: str, action: str, summary: str, status: str = "COMPLETED"):
        trace.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "agent": agent,
                "role": role,
                "action": action,
                "summary": summary,
                "status": status,
            }
        )

    # 1. Orchestrator Agent
    add_step(
        agent="Orchestrator Agent",
        role="Planner & Coordinator",
        action="PLAN_INVESTIGATION",
        summary=f"Received request: '{user_prompt}'. Gathering MCP telemetry and invoking Groq LLM ({GROQ_MODEL}).",
    )
    soc_service.log_audit_event(
        actor="Orchestrator Agent",
        action="START_INVESTIGATION",
        target="ENTERPRISE_LAB",
        status="IN_PROGRESS",
        details=f"Model: {GROQ_MODEL} | Prompt: {user_prompt}",
    )

    # 2. Gather real tool data (MCP layer)
    servers = soc_service.get_servers_status()
    all_logs = soc_service.get_server_logs()
    fw_rules = soc_service.check_firewall_rules()
    critical_logs = [l for l in all_logs if l.get("severity") == "CRITICAL"]
    suspicious_port = critical_logs[0].get("destination_port") if critical_logs else None
    sop = _run_knowledge_lookup(suspicious_port)

    # 3. Call Groq LLM for real reasoning
    engine_mode = f"Groq AI ({GROQ_MODEL})"
    try:
        if not GROQ_API_KEY:
            raise ValueError("GROQ_API_KEY is missing in backend/.env")

        ai_result = _call_groq_reasoning(
            user_prompt=user_prompt,
            servers=servers,
            logs=all_logs,
            firewall_rules=fw_rules,
            sop=sop,
        )
    except Exception as exc:
        engine_mode = "Fallback (Check GROQ_API_KEY)"
        impacted_fallback = critical_logs[0]["server_id"] if critical_logs else "SRV-PROD-01"
        ai_result = {
            "severity": "CRITICAL",
            "impacted_server": impacted_fallback,
            "soc_analysis": f"Scanned {len(servers)} servers and found {len(critical_logs)} CRITICAL log(s). (LLM error: {exc})",
            "network_analysis": f"Inspected {len(fw_rules)} firewall rules; verify high-risk outbound ports.",
            "root_cause": "Suspicious outbound traffic detected on non-standard port 4444.",
            "remediation_plan": [
                f"1. [HUMAN APPROVAL REQUIRED] Isolate {impacted_fallback} in lab environment.",
                "2. Disable risky legacy firewall rule FW-001.",
                "3. Rotate credentials and review outbound traffic.",
            ],
            "should_request_isolation": True,
            "isolation_reason": f"LLM fallback triggered; critical outbound anomaly on {impacted_fallback}.",
        }

    impacted_server_id = ai_result.get("impacted_server", "SRV-PROD-01")

    # 4. Populate Agent Timeline from real AI outputs
    add_step(
        agent="SOC Agent",
        role="Log & Anomaly Analysis",
        action="MCP: get_servers_inventory & get_server_logs",
        summary=ai_result.get("soc_analysis", "Completed log inspection."),
    )
    soc_service.log_audit_event(
        actor="SOC Agent (MCP)",
        action="ANALYZE_LOGS",
        target=impacted_server_id,
        status="SUCCESS",
        details=ai_result.get("soc_analysis", "Analyzed logs with Groq AI."),
    )

    add_step(
        agent="Network Agent",
        role="Firewall & Traffic Inspection",
        action="MCP: check_firewall_rules",
        summary=ai_result.get("network_analysis", "Completed firewall inspection."),
    )

    add_step(
        agent="Knowledge Agent",
        role="Internal Policy Retrieval (RAG)",
        action=f"RAG: {sop['policy_id']}",
        summary=f"Applied '{sop['title']}'. {sop['guideline']}",
    )

    # 5. Response Agent (Human-in-the-loop Governance)
    ticket = None
    if ai_result.get("should_request_isolation", True):
        ticket = soc_service.request_server_isolation(
            server_id=impacted_server_id,
            reason=ai_result.get("isolation_reason", "Suspicious activity detected by AI agents."),
            requested_by=f"Response Agent ({GROQ_MODEL})",
        )
        add_step(
            agent="Response Agent",
            role="Remediation & Governance",
            action="MCP: request_server_isolation",
            summary=(
                f"Created approval ticket {ticket.get('request_id')} (PENDING_APPROVAL). "
                f"Server {impacted_server_id} remains protected until a Security Officer approves."
            ),
            status="WAITING_APPROVAL",
        )

    report = {
        "severity": ai_result.get("severity", "CRITICAL"),
        "impacted_server": impacted_server_id,
        "root_cause": ai_result.get("root_cause", ""),
        "policy_applied": f"{sop['policy_id']} - {sop['title']}",
        "remediation_plan": ai_result.get("remediation_plan", []),
    }

    return {
        "prompt": user_prompt,
        "engine_mode": engine_mode,
        "report": report,
        "approval_ticket": ticket,
        "agent_trace": trace,
    }