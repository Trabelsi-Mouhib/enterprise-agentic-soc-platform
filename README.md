
# Enterprise Agentic SOC Platform

An AI-powered, multi-agent Security Operations Center (SOC) orchestration platform built with **FastAPI**, **React + Vite**, **Model Context Protocol (MCP)**, and **Groq LLM (`openai/gpt-oss-120b`)**, containerized with **Docker**.

## Architecture

`React Dashboard` → `FastAPI Backend` → `Groq Multi-Agent Orchestrator` → `MCP Tools (Inventory / Logs / Firewall / Isolation)` → `Human-in-the-Loop Governance & Immutable Audit Log`

## Multi-Agent Architecture

```mermaid
flowchart TD
    User["Security Analyst / User"] -->|Incident Prompt| UI["React Dashboard (Vite)"]
    UI -->|POST /api/investigate| API["FastAPI Backend"]

    subgraph Orchestration["Multi-Agent Orchestrator (Groq LLM - openai/gpt-oss-120b)"]
        Orch["Orchestrator Agent<br/>(Planner & Coordinator)"]
        SOC["SOC Agent<br/>(Log & Anomaly Analysis)"]
        Net["Network Agent<br/>(Firewall & Traffic Inspection)"]
        Know["Knowledge Agent<br/>(Internal Policy / RAG)"]
        Resp["Response Agent<br/>(Remediation & Governance)"]

        Orch --> SOC
        Orch --> Net
        Orch --> Know
        SOC --> Resp
        Net --> Resp
        Know --> Resp
    end

    API --> Orch

    subgraph Tools["MCP Tool Layer"]
        SOC -->|get_servers_inventory & get_server_logs| MCP1["Telemetry Tools"]
        Net -->|check_firewall_rules| MCP2["Firewall Tools"]
        Resp -->|request_server_isolation| MCP3["Action Tools"]
    end

    subgraph Governance["Human-in-the-Loop & Audit"]
        Resp -->|Creates Ticket| HITL["PENDING_APPROVAL Queue"]
        HITL -->|Approve / Reject| Officer["Security Officer"]
        Officer -->|Executes Isolation| Server["SRV-PROD-01 / SRV-WEB-02"]
        Orch -.-> Audit[("Immutable Audit Log")]
        SOC -.-> Audit
        Resp -.-> Audit
        Officer -.-> Audit
    end

    Resp -->|Executive Report & Trace| UI

```

### Specialized Agents
- **Orchestrator Agent:** Plans the investigation and coordinates tool execution across specialized agents.
- **SOC Agent:** Analyzes server inventory and security logs to detect anomalies (e.g., outbound data exfiltration spikes).
- **Network Agent:** Inspects firewall rules to pinpoint overly permissive configurations.
- **Knowledge Agent:** Retrieves internal security SOPs (`SEC-SOP-014`, `SEC-SOP-001`) to enforce compliance.
- **Response Agent:** Produces an executive incident report and creates `PENDING_APPROVAL` tickets—never isolating critical production assets autonomously.

## Quick Start (Docker)

1. Clone the repository:
   ```bash
   git clone [https://github.com/Trabelsi-Mouhib/enterprise-agentic-soc-platform.git](https://github.com/Trabelsi-Mouhib/enterprise-agentic-soc-platform.git)
   cd enterprise-agentic-soc-platform
   ```

2. Create `backend/.env` with your Groq API key:

   Extrait de code
   ```ini
   GROQ_API_KEY=gsk_your_api_key_here
   GROQ_MODEL=openai/gpt-oss-120b
   ```

3. Launch the full stack:

   Bash
   ```shell
   docker compose up --build
   ```

4. Open the dashboard at `http://localhost:5173` (FastAPI Swagger docs at `http://localhost:8000/docs`).

## **Key Features**

- **Dynamic Multi-Agent Reasoning:** Powered by Groq LLM (`openai/gpt-oss-120b`) returning structured incident analyses.
- **Human-in-the-Loop Governance:** Critical actions (server isolation) require explicit Security Officer approval or rejection.
- **Immutable Audit Trail:** Every agent step, MCP tool call, and human decision is logged with UTC timestamps.
- **Containerized Deployment:** One-command orchestration with `docker-compose.yml`.
