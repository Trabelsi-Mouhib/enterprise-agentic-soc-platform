# Enterprise Agentic SOC Platform

An AI-powered, multi-agent Security Operations Center (SOC) orchestration platform built with **FastAPI**, **React + Vite**, **Model Context Protocol (MCP)**, and **Groq LLM (`openai/gpt-oss-120b`)**, containerized with **Docker**.

## Architecture

`React Dashboard` → `FastAPI Backend` → `Security Triage Gatekeeper` → `Dynamic Multi-Agent Orchestrator` → `RBAC-Enforced MCP Tool Layer` → `Human-in-the-Loop Governance & Immutable Audit Log`

## Multi-Agent Architecture

```mermaid
flowchart TD
    User["Security Analyst / User"] -->|Incident Prompt| UI["React Dashboard (Vite)"]
    UI -->|POST /api/investigate/dynamic| API["FastAPI Backend"]

    subgraph Security["AI Security & Guardrails Layer"]
        Gate["Semantic Triage Gatekeeper<br/>(Intent Classifier)"]
        Shield["Prompt-Injection Shield<br/>(sanitize & wrap_untrusted_data)"]
        RBAC["RBAC MCP Allowlist<br/>& Pydantic Validation"]
    end

    API --> Shield --> Gate
    Gate -->|Non-Security / Gibberish / Injection| Reject["ROUTE -> DONE<br/>(No Action Required)"]

    subgraph Orchestration["Dynamic Multi-Agent Orchestrator (Groq LLM - openai/gpt-oss-120b)"]
        Orch["Orchestrator Agent<br/>(Multi-Step Dynamic Router)"]
        SOC["SOC Agent<br/>(Log & Anomaly Analysis)"]
        Net["Network Agent<br/>(Firewall & Traffic Inspection)"]
        Know["Knowledge Agent<br/>(Internal Policy / RAG)"]
        Resp["Response Agent<br/>(Remediation & Governance)"]

        Orch <-->|Step-by-step reasoning| SOC
        Orch <-->|Step-by-step reasoning| Net
        Orch <-->|Step-by-step reasoning| Know
        Orch <-->|Step-by-step reasoning| Resp
    end

    Gate -->|Valid Security Request| Orch

    subgraph Tools["MCP Tool Layer (RBAC-Protected)"]
        SOC -->|get_servers_inventory & get_server_logs| MCP1["Telemetry Tools"]
        Net -->|check_firewall_rules| MCP2["Firewall Tools"]
        Know -->|search_security_policies| MCP3["Policy Tools"]
        Resp -->|request_server_isolation| MCP4["Action Tools"]
    end

    SOC -.-> RBAC
    Net -.-> RBAC
    Know -.-> RBAC
    Resp -.-> RBAC

    subgraph Governance["Human-in-the-Loop & Audit"]
        Resp -->|Creates Ticket| HITL["PENDING_APPROVAL Queue"]
        HITL -->|Approve / Reject| Officer["Security Officer"]
        Officer -->|Executes Isolation| Server["SRV-PROD-01 / SRV-WEB-02"]
        Orch -.-> Audit[("Immutable Audit Log")]
        Gate -.-> Audit
        RBAC -.-> Audit
        Resp -.-> Audit
        Officer -.-> Audit
    end

    Orch -->|Normalized Trace & Executive Report| UI
```

### Specialized Agents
- **Orchestrator Agent:** Runs a dynamic multi-step decision loop (`dynamic_orchestrator.py`), selecting the next specialized agent based on gathered evidence and stopping automatically when the investigation is complete (or when no anomaly is found).
- **SOC Agent:** Analyzes server inventory and security logs to detect anomalies (e.g., outbound data exfiltration spikes).
- **Network Agent:** Inspects firewall rules to pinpoint overly permissive configurations.
- **Knowledge Agent:** Retrieves internal security SOPs (`SEC-SOP-014`, `SEC-SOP-001`) to enforce compliance.
- **Response Agent:** Produces an executive incident report and creates `PENDING_APPROVAL` tickets—never isolating critical production assets autonomously.

## Security & Guardrails (`backend/app/security.py`)

- **Semantic Security Triage Gatekeeper:** LLM-based intent classifier that filters out greetings, gibberish, off-topic prompts, and malicious requests before launching any investigation or MCP tool call.
- **Prompt-Injection Protection:** Neutralizes injection patterns via `sanitize_untrusted_text()` and isolates untrusted user/context inputs using `wrap_untrusted_data()`.
- **Per-Agent RBAC Allowlist:** Every MCP tool invocation passes through `execute_mcp_tool()`, blocking unauthorized agent-to-tool calls with a `SecurityViolationError` and logging the attempt.
- **Pydantic Input Validation:** Strictly validates API payloads and MCP tool arguments to prevent malformed inputs or hallucinated LLM parameters.

## API Endpoints

- `POST /api/investigate/dynamic` — Launches the dynamic multi-agent investigation loop with the triage gatekeeper, RBAC-enforced MCP tools, and prompt-injection shield.
- `POST /api/investigate` — Legacy sequential multi-agent investigation pipeline.
- `GET /api/servers` — Lists monitored infrastructure and isolation status.
- `GET /api/logs` — Retrieves server security logs.
- `GET /api/firewall` — Lists firewall rules.
- `GET /api/approvals` / `POST /api/approvals/{request_id}/decision` — Human-in-the-Loop approval queue and decision endpoints.
- `GET /api/audit-logs` — Returns the immutable audit trail.

## Quick Start (Docker)

1. Clone the repository:
   ```bash
   git clone [https://github.com/Trabelsi-Mouhib/enterprise-agentic-soc-platform.git](https://github.com/Trabelsi-Mouhib/enterprise-agentic-soc-platform.git)
   cd enterprise-agentic-soc-platform
   ```

2. Create `backend/.env` with your Groq API key:
   ```ini
   GROQ_API_KEY=gsk_your_api_key_here
   GROQ_MODEL=openai/gpt-oss-120b
   ```

3. Launch the full stack:
   ```bash
   docker compose up --build
   ```

4. Open the dashboard at `http://localhost:5173` (FastAPI Swagger docs at `http://localhost:8000/docs`).

## Key Features

- **Dynamic Multi-Agent Reasoning:** Autonomous step-by-step routing loop powered by Groq LLM (`openai/gpt-oss-120b`) with duplicate-call prevention.
- **Zero-Trust AI Security:** Semantic triage gatekeeper, RBAC allowlists for MCP tools, Pydantic validation, and prompt-injection neutralization.
- **Human-in-the-Loop Governance:** Critical actions (server isolation) require explicit Security Officer approval or rejection.
- **Immutable Audit Trail:** Every agent step, rejected prompt, RBAC violation, MCP tool call, and human decision is logged with UTC timestamps.
- **Containerized Deployment:** One-command orchestration with `docker-compose.yml`.