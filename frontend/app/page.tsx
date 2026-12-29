"use client";
import { useEffect, useState } from "react";
import { api, postApi, SEV, SEV_COLOR, SEV_LABEL, STATUS_LABEL, fmtDate, short, fmtMs, chainLabel } from "../lib/api";

export default function Dashboard() {
  const [stats, setStats] = useState<any>(null);
  const [health, setHealth] = useState<any>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api("/api/stats").then(setStats).catch((e) => setErr(String(e)));
    api("/api/health").then(setHealth).catch(() => {});
    const t = setInterval(() => api("/api/stats").then(setStats).catch(() => {}), 5000);
    return () => clearInterval(t);
  }, []);

  if (err) return <div className="container"><div className="panel">API error: {err}</div></div>;
  if (!stats) return <div className="container"><div className="panel muted">Loading dashboard…</div></div>;

  const maxSev = Math.max(1, ...SEV.map((s) => stats.severity[s] || 0));
  const maxChain = Math.max(1, ...Object.values(stats.chains || {}) as number[]);
  const maxAct = Math.max(1, ...(stats.activity || []).map((a: any) => a.count));
  const scanning = stats.scanning !== false;
  const fmtUsd = (v: number) => v >= 1e6 ? `$${(v / 1e6).toFixed(1)}M` : v >= 1e3 ? `$${(v / 1e3).toFixed(0)}K` : `$${v.toFixed(0)}`;

  async function controlScan(action: "start" | "stop") {
    try { await postApi(`/api/scan/${action}`, {}); } catch {}
    const s = await api("/api/stats"); setStats(s);
  }

  return (
    <div className="container">
      <div className="row between" style={{ marginBottom: 14 }}>
        <h1 style={{ margin: 0, fontSize: 20 }}>Security Dashboard</h1>
        <span className="small muted" style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <span>
            <span style={{ display: "inline-block", width: 8, height: 8, borderRadius: "50%", background: scanning ? "#35d07f" : "#ff4d67", marginRight: 6, boxShadow: scanning ? "0 0 0 3px rgba(53,208,127,.15)" : "none" }} />
            {scanning ? "scanning" : "paused"}
          </span>
          {scanning
            ? <button onClick={() => controlScan("stop")} style={{ borderColor: "#ff4d67", color: "#ff4d67", padding: "3px 10px" }}>Stop</button>
            : <button onClick={() => controlScan("start")} style={{ padding: "3px 10px" }}>Start scan</button>}
          <span>watchlist {stats.watches ?? 0} · executions {stats.executions ?? 0}</span>
        </span>
      </div>

      <div className="grid cols-5">
        <div className="panel"><div className="kpi-label">Contracts scanned</div><div className="kpi">{stats.done_scans}</div><div className="small muted">completed</div></div>
        <div className="panel"><div className="kpi-label">Confirmed vulnerabilities</div><div className="kpi" style={{ color: stats.confirmed ? "#fca5a5" : "#fff" }}>{stats.confirmed}</div><div className="small muted">of {stats.total_findings} findings</div></div>
        <div className="panel"><div className="kpi-label">Tests executed</div><div className="kpi">{stats.tests.total}</div><div className="small muted">{stats.tests.passed} passed · {stats.tests.failed} failed (invariant violated / repro)</div></div>
        <div className="panel"><div className="kpi-label">Live feeds</div><div className="kpi">{stats.live_feeds ?? 0}</div><div className="small muted">Chainlink price feeds</div></div>
        <div className="panel"><div className="kpi-label">Networks</div><div className="kpi">{Object.keys(stats.chains || {}).length}</div><div className="small muted">multi-chain EVM</div></div>
      </div>

      <div className="grid cols-2" style={{ marginTop: 14 }}>
        <div className="panel">
          <h2>Vulnerability severity distribution</h2>
          {SEV.map((s) => (
            <div key={s} style={{ marginBottom: 8 }}>
              <div className="row between small"><span><span className={`badge b-${s}`}>{s} {SEV_LABEL[s]}</span></span><span>{stats.severity[s] || 0}</span></div>
              <div className="bar"><div style={{ width: `${((stats.severity[s] || 0) / maxSev) * 100}%`, background: SEV_COLOR[s] }} /></div>
            </div>
          ))}
        </div>
        <div className="panel">
          <h2>Network distribution</h2>
          {Object.keys(stats.chains || {}).length === 0 && <div className="muted small">No scans yet.</div>}
          {Object.entries(stats.chains || {}).sort((a: any, b: any) => b[1] - a[1]).map(([c, n]: any) => (
            <div key={c} style={{ marginBottom: 8 }}>
              <div className="row between small"><span>{c}</span><span>{n}</span></div>
              <div className="bar"><div style={{ width: `${(n / maxChain) * 100}%` }} /></div>
            </div>
          ))}
          <h2 style={{ marginTop: 16 }}>Scan activity</h2>
          {(stats.activity || []).length === 0 && <div className="muted small">—</div>}
          <div className="row" style={{ alignItems: "flex-end", gap: 4, height: 60 }}>
            {(stats.activity || []).slice(-21).map((a: any) => (
              <div key={a.date} title={`${a.date}: ${a.count}`} style={{ width: 16, flex: "0 0 16px", background: "#22d3ee", opacity: .8, height: `${Math.max(6, (a.count / maxAct) * 56)}px`, borderRadius: 2 }} />
            ))}
          </div>
        </div>
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>Live feed — contracts being scanned</h2>
        <table>
          <thead><tr><th>Run</th><th>Token</th><th>Chain</th><th>Address</th><th>Status</th><th>Severity</th><th>Confirmed</th><th>Liquidity</th><th>Created</th></tr></thead>
          <tbody>
            {(stats.recent_scans || []).map((s: any) => (
              <tr key={s.run_id} onClick={() => window.location.href = `/scans/${s.run_id}`} style={{ cursor: "pointer" }}>
                <td><a href={`/scans/${s.run_id}`} onClick={(e) => e.stopPropagation()}>{s.run_id}</a></td>
                <td><b style={{ color: "#fff" }}>{s.token || "—"}</b></td>
                <td>{chainLabel(s.chain)}</td>
                <td><code>{short(s.address, 12)}</code></td>
                <td>{s.status}{s.stage && s.status === "running" ? ` · ${s.stage}` : ""}</td>
                <td>{SEV.map((k) => s.summary?.counts?.[k] ? <span key={k} className={`badge b-${k}`} style={{ marginRight: 3 }}>{k}:{s.summary.counts[k]}</span> : null)}</td>
                <td>{s.summary?.confirmed ?? "—"}</td>
                <td>{s.summary?.liquidity_usd != null ? fmtUsd(s.summary.liquidity_usd) : "—"}</td>
                <td className="small muted">{fmtDate(s.created_at)}</td>
              </tr>
            ))}
            {(stats.recent_scans || []).length === 0 && <tr><td colSpan={8} className="muted">No scans yet — start one on “New Scan”.</td></tr>}
          </tbody>
        </table>
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>Latest findings</h2>
        <table>
          <thead><tr><th>Token</th><th>Severity</th><th>Rule</th><th>Status</th><th>Title</th></tr></thead>
          <tbody>
            {(stats.recent_findings || []).map((f: any) => (
              <tr key={f.id} onClick={() => f.run_id && (window.location.href = `/scans/${f.run_id}`)} style={{ cursor: f.run_id ? "pointer" : "default" }}>
                <td><b style={{ color: "#fff" }}>{f.token || "—"}</b></td>
                <td><span className={`badge b-${f.severity}`}>{f.severity}</span></td>
                <td><code>{f.code}</code></td>
                <td><span className={`badge b-${f.status}`}>{STATUS_LABEL[f.status] || f.status}</span></td>
                <td><a href={`/scans/${f.run_id}`} onClick={(e) => e.stopPropagation()} style={{ color: "var(--text)" }}>{f.title}</a></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
