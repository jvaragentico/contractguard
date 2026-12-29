"use client";
import { useEffect, useState } from "react";
import { api, fmtDate, short } from "../../lib/api";

export default function AgentsPage() {
  const [agents, setAgents] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [err, setErr] = useState("");
  async function load() {
    try {
      const [a, s] = await Promise.all([api("/api/agents?limit=300"), api("/api/stats")]);
      setAgents(a.agents || []); setStats(s);
    } catch (e: any) { setErr(String(e.message || e)); }
  }
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t); }, []);
  return (
    <div className="container">
      <h1 style={{ fontSize: 20 }}>Agent Activity</h1>
      <div className="panel" style={{ marginBottom: 12 }}>
        <div className="row">
          <div><div className="kpi-label">Agent runs</div><div className="kpi">{stats?.agent_runs ?? 0}</div></div>
          <div><div className="kpi-label">Attack paths</div><div className="kpi">{stats?.attack_paths ?? 0}</div></div>
          <div><div className="kpi-label">Independently verified</div><div className="kpi">{stats?.verified_independent ?? 0}</div></div>
          <div><div className="kpi-label">False positives</div><div className="kpi">{stats?.false_positive ?? 0}</div></div>
        </div>
        <div className="small muted" style={{ marginTop: 8 }}>
          Mission n2 orchestration: Researcher → Hunter → Attack-Path Analyst → Reproduction Engineer → Independent Verifier → Remediation Engineer → Intelligence Agent.
          All summaries are derived from recorded scan evidence/tests; no fabricated CVE or loss numbers.
        </div>
      </div>
      {err && <div className="panel">{err}</div>}
      <div className="panel">
        <h2>Recent agent tasks ({agents.length})</h2>
        {agents.length === 0 && <div className="muted small">Run a scan to populate agent activity.</div>}
        {agents.map((a) => (
          <div key={`${a.id}-${a.run_id}`} className="finding">
            <div className="row between">
              <div><span className="badge b-info">{a.agent}</span> <b>{a.role}</b> <span className="small muted">· {a.run_id} · {short(a.address, 10)}</span></div>
              <span className={a.status === "completed" ? "passed" : ""}>{a.status}</span>
            </div>
            <div className="small" style={{ marginTop: 4 }}><b>Task:</b> {a.task}</div>
            <div className="small muted" style={{ marginTop: 4 }}>{a.summary}</div>
            <div className="small muted" style={{ marginTop: 2 }}>{fmtDate(a.finished_at || a.started_at)}</div>
            <details style={{ marginTop: 6 }}><summary className="small">Structured result</summary><pre>{JSON.stringify(a.result, null, 2)}</pre></details>
          </div>
        ))}
      </div>
    </div>
  );
}
