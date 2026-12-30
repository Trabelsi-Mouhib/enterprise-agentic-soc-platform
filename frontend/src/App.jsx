import { useEffect, useState } from "react";

const API_BASE = "http://127.0.0.1:8000/api";

export default function App() {
  const [prompt, setPrompt] = useState(
    "Our company's server is experiencing suspicious network activity. Investigate the incident, identify the potential cause and recommend remediation actions."
  );
  const [servers, setServers] = useState({});
  const [approvals, setApprovals] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [investigation, setInvestigation] = useState(null);
  const [loading, setLoading] = useState(false);

  const refreshData = async () => {
    const [srvRes, appRes, audRes] = await Promise.all([
      fetch(`${API_BASE}/servers`),
      fetch(`${API_BASE}/approvals`),
      fetch(`${API_BASE}/audit-logs`),
    ]);
    setServers(await srvRes.json());
    setApprovals(await appRes.json());
    setAuditLogs(await audRes.json());
  };

  useEffect(() => {
    refreshData();
  }, []);

  const handleInvestigate = async (e) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/investigate/dynamic`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt }),
      });
      const data = await res.json();

      // Normalize dynamic orchestrator output for the existing UI timeline
      const normalized = {
        engine_mode: "Dynamic Orchestrator + RBAC MCP",
        agent_trace: (data.trace || []).map((t) => ({
          agent: t.agent,
          role: `Step ${t.step}`,
          action: t.action,
          status:
            t.action === "SECURITY_VIOLATION" || t.action === "ERROR"
              ? "WAITING_APPROVAL"
              : "DONE",
          summary: t.detail,
        })),
        report: data.context?.ticket
          ? {
              severity: "CRITICAL",
              root_cause:
                data.context.logs?.[0]?.details ||
                "Confirmed critical anomaly during dynamic investigation.",
              policy_applied: data.context.policies || "SEC-SOP-014",
              remediation_plan: [
                `Review and approve/reject ticket ${data.context.ticket.request_id} for ${data.context.ticket.server_id}.`,
                "Inspect and restrict overly permissive outbound firewall rules.",
              ],
            }
          : {
              severity: "NO ACTION REQUIRED",
              root_cause:
                "No security investigation was needed or no critical anomaly was confirmed (e.g., greeting, off-topic prompt, or blocked injection).",
              policy_applied: "Zero-Trust / Anti-Prompt Injection",
              remediation_plan: ["No containment ticket created."],
            },
      };

      setInvestigation(normalized);
      await refreshData();
    } finally {
      setLoading(false);
    }
  };

  const handleDecision = async (requestId, approve) => {
    await fetch(`${API_BASE}/approvals/${requestId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approve, approver: "Security Officer (Admin)" }),
    });
    await refreshData();
  };

  const serverList = Object.entries(servers);
  const isolatedCount = serverList.filter(([, s]) => s.isolated).length;
  const pendingCount = approvals.filter((a) => a.status === "PENDING_APPROVAL").length;

  return (
    <div style={{ width: "100%", minHeight: "100vh", background: "#070b14", color: "#f1f5f9" }}>
      {/* Top Navbar */}
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          padding: "18px 32px",
          background: "#0d1526",
          borderBottom: "1px solid #1e293b",
          width: "100%",
        }}
      >
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <div
              style={{
                width: "10px",
                height: "10px",
                borderRadius: "50%",
                background: "#22c55e",
                boxShadow: "0 0 10px #22c55e",
              }}
            />
            <h1 style={{ fontSize: "20px", fontWeight: 700, color: "#38bdf8", letterSpacing: "-0.3px" }}>
              Enterprise Agentic SOC Platform
            </h1>
            <span
              style={{
                fontSize: "11px",
                padding: "3px 8px",
                borderRadius: "999px",
                background: "rgba(56, 189, 248, 0.12)",
                color: "#7dd3fc",
                border: "1px solid rgba(56, 189, 248, 0.3)",
                fontWeight: 600,
              }}
            >
              {investigation?.engine_mode || "MCP + Multi-Agent"}
            </span>
          </div>
          <p style={{ marginTop: "4px", color: "#94a3b8", fontSize: "13px" }}>
            Multi-Agent Orchestration • MCP Tool Integration • Human-in-the-Loop Governance • Audit Trail
          </p>
        </div>

        <button
          onClick={refreshData}
          style={{
            background: "#1e293b",
            color: "#f1f5f9",
            border: "1px solid #334155",
            padding: "9px 16px",
            borderRadius: "8px",
            cursor: "pointer",
            fontSize: "13px",
            fontWeight: 500,
          }}
        >
          ↻ Refresh Data
        </button>
      </header>

      <main style={{ width: "100%", padding: "24px 32px", display: "flex", flexDirection: "column", gap: "20px" }}>
        {/* KPI Row */}
        <section style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "16px" }}>
          <KpiCard label="Monitored Servers" value={serverList.length} color="#38bdf8" />
          <KpiCard label="Isolated Assets" value={isolatedCount} color={isolatedCount > 0 ? "#ef4444" : "#22c55e"} />
          <KpiCard label="Pending Approvals" value={pendingCount} color={pendingCount > 0 ? "#f59e0b" : "#94a3b8"} />
          <KpiCard label="Audit Log Events" value={auditLogs.length} color="#a78bfa" />
        </section>

        {/* Prompt Bar */}
        <section style={cardStyle}>
          <h2 style={sectionTitleStyle}>Launch Multi-Agent Investigation</h2>
          <form onSubmit={handleInvestigate} style={{ display: "flex", gap: "12px" }}>
            <input
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="Describe the security incident or ask the agents to investigate..."
              style={{
                flex: 1,
                background: "#070b14",
                color: "#f8fafc",
                border: "1px solid #334155",
                borderRadius: "8px",
                padding: "13px 16px",
                fontSize: "14px",
                outline: "none",
              }}
            />
            <button
              type="submit"
              disabled={loading}
              style={{
                background: loading ? "#0369a1" : "#0284c7",
                color: "#ffffff",
                border: "none",
                borderRadius: "8px",
                padding: "13px 26px",
                fontSize: "14px",
                fontWeight: 600,
                cursor: loading ? "wait" : "pointer",
                whiteSpace: "nowrap",
              }}
            >
              {loading ? "Agents Running..." : "Run Agents"}
            </button>
          </form>
        </section>

        {/* Main 2-Column Workspace */}
        <div style={{ display: "grid", gridTemplateColumns: "1.35fr 1fr", gap: "20px", alignItems: "start" }}>
          {/* Left: Agent Execution Timeline & Executive Report */}
          <section style={cardStyle}>
            <h2 style={sectionTitleStyle}>Agent Execution Timeline</h2>
            {!investigation ? (
              <p style={{ color: "#64748b", fontSize: "14px" }}>
                Click <strong>Run Agents</strong> to launch the Orchestrator, SOC, Network, Knowledge, and Response agents.
              </p>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
                {investigation.agent_trace.map((step, i) => (
                  <div
                    key={i}
                    style={{
                      background: "#070b14",
                      border: "1px solid #1e293b",
                      borderLeft: `4px solid ${step.status === "WAITING_APPROVAL" ? "#f59e0b" : "#38bdf8"}`,
                      padding: "14px 16px",
                      borderRadius: "6px",
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", marginBottom: "6px" }}>
                      <span style={{ fontSize: "14px", fontWeight: 600, color: "#f8fafc" }}>
                        {step.agent} <span style={{ color: "#64748b", fontWeight: 400 }}>• {step.role}</span>
                      </span>
                      <span
                        style={{
                          fontSize: "11px",
                          fontWeight: 600,
                          color: step.status === "WAITING_APPROVAL" ? "#fbbf24" : "#4ade80",
                          background: step.status === "WAITING_APPROVAL" ? "rgba(245,158,11,0.12)" : "rgba(34,197,94,0.12)",
                          padding: "3px 8px",
                          borderRadius: "4px",
                        }}
                      >
                        {step.action}
                      </span>
                    </div>
                    <p style={{ fontSize: "13px", lineHeight: 1.5, color: "#cbd5e1" }}>{step.summary}</p>
                  </div>
                ))}

                {/* Executive Incident Report */}
                <div
                  style={{
                    marginTop: "6px",
                    background: "linear-gradient(135deg, rgba(67,56,202,0.22), rgba(30,27,75,0.6))",
                    border: "1px solid #4f46e5",
                    borderRadius: "8px",
                    padding: "18px",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
                    <h3 style={{ fontSize: "15px", fontWeight: 700, color: "#c7d2fe" }}>Executive Incident Report</h3>
                    <span
                      style={{
                        fontSize: "11px",
                        fontWeight: 700,
                        background: "#7f1d1d",
                        color: "#fecaca",
                        padding: "3px 10px",
                        borderRadius: "999px",
                      }}
                    >
                      {investigation.report.severity}
                    </span>
                  </div>
                  <p style={{ fontSize: "13px", color: "#e2e8f0", marginBottom: "8px", lineHeight: 1.5 }}>
                    <strong>Root Cause:</strong> {investigation.report.root_cause}
                  </p>
                  <p style={{ fontSize: "13px", color: "#e2e8f0", marginBottom: "10px" }}>
                    <strong>Policy Applied:</strong> {investigation.report.policy_applied}
                  </p>
                  <ul style={{ paddingLeft: "18px", fontSize: "13px", color: "#cbd5e1", lineHeight: 1.6 }}>
                    {investigation.report.remediation_plan.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </section>

          {/* Right: Servers & Human Approvals */}
          <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
            <section style={cardStyle}>
              <h2 style={sectionTitleStyle}>Monitored Infrastructure</h2>
              <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                {serverList.map(([id, srv]) => (
                  <div
                    key={id}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      background: "#070b14",
                      border: "1px solid #1e293b",
                      padding: "14px 16px",
                      borderRadius: "8px",
                    }}
                  >
                    <div>
                      <div style={{ fontSize: "14px", fontWeight: 700, color: "#f8fafc" }}>
                        {id} <span style={{ color: "#94a3b8", fontWeight: 400, fontSize: "13px" }}>({srv.ip})</span>
                      </div>
                      <div style={{ fontSize: "12px", color: "#64748b", marginTop: "3px" }}>{srv.role}</div>
                    </div>
                    <span
                      style={{
                        padding: "5px 12px",
                        borderRadius: "999px",
                        fontSize: "11px",
                        fontWeight: 700,
                        background: srv.isolated ? "rgba(220,38,38,0.2)" : "rgba(16,185,129,0.2)",
                        color: srv.isolated ? "#fca5a5" : "#6ee7b7",
                        border: `1px solid ${srv.isolated ? "#dc2626" : "#10b981"}`,
                      }}
                    >
                      {srv.status}
                    </span>
                  </div>
                ))}
              </div>
            </section>

            <section style={cardStyle}>
              <h2 style={sectionTitleStyle}>Human-in-the-Loop Approvals</h2>
              {approvals.length === 0 ? (
                <p style={{ color: "#64748b", fontSize: "14px" }}>No pending or past approval tickets.</p>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                  {approvals.map((req) => (
                    <div
                      key={req.request_id}
                      style={{
                        background: "#070b14",
                        padding: "14px 16px",
                        borderRadius: "8px",
                        border: "1px solid #334155",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
                        <strong style={{ fontSize: "13px", color: "#f8fafc" }}>
                          {req.request_id} — Isolate {req.server_id}
                        </strong>
                        <span
                          style={{
                            fontSize: "11px",
                            fontWeight: 700,
                            color:
                              req.status === "PENDING_APPROVAL"
                                ? "#fbbf24"
                                : req.status === "REJECTED"
                                ? "#f87171"
                                : "#4ade80",
                          }}
                        >
                          {req.status}
                        </span>
                      </div>
                      <p style={{ fontSize: "12px", color: "#cbd5e1", lineHeight: 1.5, marginBottom: "10px" }}>
                        {req.reason}
                      </p>
                      {req.status === "PENDING_APPROVAL" && (
                        <div style={{ display: "flex", gap: "10px" }}>
                          <button
                            onClick={() => handleDecision(req.request_id, true)}
                            style={{
                              background: "#dc2626",
                              color: "#ffffff",
                              border: "none",
                              padding: "8px 14px",
                              borderRadius: "6px",
                              cursor: "pointer",
                              fontSize: "12px",
                              fontWeight: 600,
                            }}
                          >
                            Approve Isolation
                          </button>
                          <button
                            onClick={() => handleDecision(req.request_id, false)}
                            style={{
                              background: "#334155",
                              color: "#ffffff",
                              border: "none",
                              padding: "8px 14px",
                              borderRadius: "6px",
                              cursor: "pointer",
                              fontSize: "12px",
                              fontWeight: 500,
                            }}
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        </div>

        {/* Full-Width Audit Trail */}
        <section style={cardStyle}>
          <h2 style={sectionTitleStyle}>Governance & Audit Log</h2>
          <div style={{ maxHeight: "280px", overflowY: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
              <thead>
                <tr style={{ textAlign: "left", color: "#94a3b8", borderBottom: "1px solid #1e293b", background: "#070b14" }}>
                  <th style={{ padding: "10px 12px" }}>Time (UTC)</th>
                  <th style={{ padding: "10px 12px" }}>Actor</th>
                  <th style={{ padding: "10px 12px" }}>Action</th>
                  <th style={{ padding: "10px 12px" }}>Target</th>
                  <th style={{ padding: "10px 12px" }}>Status</th>
                  <th style={{ padding: "10px 12px" }}>Details</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log) => (
                  <tr key={log.audit_id} style={{ borderBottom: "1px solid #1e293b" }}>
                    <td style={{ padding: "10px 12px", color: "#64748b", whiteSpace: "nowrap" }}>
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td style={{ padding: "10px 12px", color: "#f1f5f9" }}>{log.actor}</td>
                    <td style={{ padding: "10px 12px", color: "#38bdf8", fontWeight: 600 }}>{log.action}</td>
                    <td style={{ padding: "10px 12px", color: "#e2e8f0" }}>{log.target}</td>
                    <td style={{ padding: "10px 12px", color: log.status === "SUCCESS" ? "#4ade80" : "#fbbf24", fontWeight: 600 }}>
                      {log.status}
                    </td>
                    <td style={{ padding: "10px 12px", color: "#cbd5e1" }}>{log.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}

const cardStyle = {
  background: "#0d1526",
  border: "1px solid #1e293b",
  borderRadius: "12px",
  padding: "20px",
};

const sectionTitleStyle = {
  fontSize: "15px",
  fontWeight: 700,
  color: "#f8fafc",
  marginBottom: "14px",
  letterSpacing: "0.2px",
};

function KpiCard({ label, value, color }) {
  return (
    <div style={{ ...cardStyle, padding: "16px 20px" }}>
      <div style={{ fontSize: "12px", color: "#94a3b8", marginBottom: "6px", textTransform: "uppercase", letterSpacing: "0.5px" }}>
        {label}
      </div>
      <div style={{ fontSize: "26px", fontWeight: 700, color }}>{value}</div>
    </div>
  );
}