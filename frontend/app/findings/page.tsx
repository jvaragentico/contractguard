"use client";
import { useEffect, useState } from "react";
import { api, SEV, SEV_LABEL, STATUS_LABEL, fmtDate, chainLabel } from "../../lib/api";

export default function Findings() {
  const [findings, setFindings] = useState<any[]>([]);
  const [sev, setSev] = useState("");
  const [status, setStatus] = useState("");
  const [chain, setChain] = useState("");
  const [chains, setChains] = useState<any[]>([]);

  async function load() {
    const q = new URLSearchParams();
    if (sev) q.set("severity", sev);
    if (status) q.set("status", status);
    if (chain) q.set("chain", chain);
    const d = await api(`/api/findings?${q.toString()}`);
    setFindings(d.findings);
  }
  useEffect(() => { load(); api("/api/networks").then((d) => setChains(d.networks)); }, [sev, status, chain]);
  useEffect(() => { const t = setInterval(load, 6000); return () => clearInterval(t); }, [sev, status, chain]);

  return (
    <div className="container">
      <h1 style={{ fontSize: 20 }}>Security Findings</h1>
      <div className="panel" style={{ marginBottom: 12 }}>
        <div className="row">
          <div><label>Severity</label>
            <select value={sev} onChange={(e) => setSev(e.target.value)}>
              <option value="">all</option>{SEV.map((s) => <option key={s} value={s}>{s} {SEV_LABEL[s]}</option>)}
            </select></div>
          <div><label>Status</label>
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">all</option>{["confirmed", "hypothesis", "potential", "info"].map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
            </select></div>
          <div><label>Chain</label>
            <select value={chain} onChange={(e) => setChain(e.target.value)}>
              <option value="">all</option>{chains.map((c) => <option key={c.key} value={c.key}>{c.key}</option>)}
            </select></div>
          <div className="small muted" style={{ alignSelf: "end", paddingBottom: 8 }}>{findings.length} findings</div>
        </div>
      </div>
      {findings.map((f) => (
        <div key={f.id} className="finding">
          <h3>{f.token && <b style={{ color: "#fff", marginRight: 8 }}>{f.token}</b>}<span className={`badge b-${f.severity}`}>{f.severity}</span> <span className={`badge b-${f.status}`}>{STATUS_LABEL[f.status]}</span> {f.lifecycle_status && <span className="badge b-info">{f.lifecycle_status}</span>} <code>{f.code}</code> — {f.title}</h3>
          <div className="small muted">{chainLabel(f.chain)} · <code>{f.contract_address}</code>{f.target_address && f.target_address !== f.contract_address ? <> → target <code>{f.target_address}</code></> : null} · {f.function_name || "—"} · lines {f.lines?.join(",") || "—"} · <a href={`/scans/${f.run_id}`}>run {f.run_id}</a></div>
          <div style={{ marginTop: 6 }}>{f.description}</div>
          {f.why_matters && <div className="small muted" style={{ marginTop: 4 }}><b>Why it matters:</b> {f.why_matters}</div>}
          {f.remediation && <div className="small" style={{ marginTop: 4 }}><b>Fix:</b> {f.remediation}</div>}
          {f.verification_result && <div className="small muted" style={{ marginTop: 4 }}><b>Independent verification:</b> {f.verified_independent ? "verified" : "pending"} · {f.verification_result}</div>}
          {f.regression_test && <div className="small muted" style={{ marginTop: 2 }}><b>Regression:</b> {f.regression_test}</div>}
          <div className="small muted" style={{ marginTop: 4 }}>{fmtDate(f.created_at)}</div>
        </div>
      ))}
      {findings.length === 0 && <div className="panel muted">No findings match the filter.</div>}
    </div>
  );
}
