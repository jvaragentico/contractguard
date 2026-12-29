"use client";
import { useEffect, useState, useCallback } from "react";
import { useParams } from "next/navigation";
import { api, API, SEV, SEV_LABEL, STATUS_LABEL, short, fmtDate, fmtMs } from "../../../lib/api";

const TABS = ["Overview", "Source", "Functions", "Findings", "Tests", "Logs", "Reports"];

export default function ScanPage() {
  const params = useParams();
  const runId = String(params.run);
  const [tab, setTab] = useState("Overview");
  const [scan, setScan] = useState<any>(null);
  const [contract, setContract] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tests, setTests] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [reports, setReports] = useState<any[]>([]);
  const [tools, setTools] = useState<any[]>([]);
  const [sevFilter, setSevFilter] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [err, setErr] = useState("");

  const load = useCallback(async () => {
    try {
      const s = await api(`/api/scans/${runId}`);
      setScan(s);
      api(`/api/scans/${runId}/findings`).then((d) => setFindings(d.findings)).catch(() => {});
      api(`/api/scans/${runId}/tests`).then((d) => setTests(d.tests)).catch(() => {});
      api(`/api/scans/${runId}/logs`).then((d) => setLogs(d.logs)).catch(() => {});
      api(`/api/scans/${runId}/reports`).then((d) => setReports(d.reports)).catch(() => {});
      api(`/api/scans/${runId}/tools`).then((d) => setTools(d.tools)).catch(() => {});
      if (s.contract) api(`/api/scans/${runId}/contract`).then(setContract).catch(() => {});
    } catch (e: any) { setErr(String(e.message || e)); }
  }, [runId]);

  useEffect(() => {
    load();
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [load]);

  if (err) return <div className="container"><div className="panel">{err}</div></div>;
  if (!scan) return <div className="container"><div className="panel muted">Loading…</div></div>;
  const s = scan.scan;
  const filtered = findings.filter((f) => (!sevFilter || f.severity === sevFilter) && (!statusFilter || f.status === statusFilter));

  return (
    <div className="container">
      <div className="row between">
        <div>
          <h1 style={{ margin: 0, fontSize: 20 }}>{s.chain} · <code>{s.address}</code></h1>
          <div className="small muted">run {s.run_id} · depth {s.depth} · {s.status}{s.stage && s.status === "running" ? ` · ${s.stage}` : ""} · {fmtMs(s.duration_ms)}</div>
        </div>
        <div className="row">
          {s.summary && SEV.map((k) => s.summary.counts?.[k] ? <span key={k} className={`badge b-${k}`}>{k} {s.summary.counts[k]}</span> : null)}
          {s.summary && <span className="badge b-confirmed">{s.summary.confirmed} confirmed</span>}
        </div>
      </div>

      <div className="tabs">
        {TABS.map((t) => <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>{t}{t === "Findings" ? ` (${findings.length})` : ""}</button>)}
      </div>

      {tab === "Overview" && (
        <>
          {!s.summary && s.status !== "failed" && <div className="panel" style={{ marginBottom: 12 }}>Scan in progress — partial data will appear as stages complete. <a href="#" onClick={(e) => { e.preventDefault(); load(); }}>refresh</a></div>}
          {s.error && <div className="panel" style={{ borderColor: "#7f1d1d", marginBottom: 12 }}>Error: {s.error}</div>}
          <div className="grid cols-2">
            <div className="panel">
              <h2>Contract metadata</h2>
              <div className="kv">
                <div>Name / Symbol</div><div>{contract?.name || "?"} {contract?.symbol ? `(${contract.symbol})` : ""}</div>
                <div>Decimals</div><div>{contract?.decimals ?? "—"}</div>
                <div>Total supply raw</div><div><code>{contract?.total_supply_raw ?? "—"}</code></div>
                <div>Verified source</div><div>{contract?.is_verified ? `yes · ${contract?.source_provider} · ${contract?.compiler_version || ""}` : `no · provider: ${contract?.source_provider || "—"}`}</div>
                <div>Proxy</div><div>{contract?.is_proxy ? `yes · ${contract?.proxy_type} · impl ${short(contract?.implementation, 14)}` : "no"}</div>
                <div>Bytecode size</div><div>{contract?.bytecode_size} bytes</div>
                <div>Scan block</div><div>{contract?.block_number}</div>
                <div>Liquidity (USD)</div><div>{contract?.liquidity_usd != null ? `$${Number(contract.liquidity_usd).toLocaleString(undefined, { maximumFractionDigits: 2 })}` : "—"}</div>
                <div>AI invariants</div><div>{contract?.ai_invariants?.length ? contract.ai_invariants.length : 0}</div>
              </div>
            </div>
            <div className="panel">
              <h2>Tool runs</h2>
              <table>
                <thead><tr><th>Tool</th><th>Status</th><th>Time</th><th>Summary</th></tr></thead>
                <tbody>{tools.map((t: any, i: number) => (
                  <tr key={i}><td>{t.tool}</td><td className={t.status === "ok" || t.status === "passed" ? "passed" : ""}>{t.status}</td><td>{fmtMs(t.duration_ms)}</td><td className="small muted">{JSON.stringify(t.summary)}</td></tr>
                ))}</tbody>
              </table>
              <h2 style={{ marginTop: 14 }}>Token / oracle dependencies</h2>
              {(contract?.pairs || []).length === 0 && <div className="small muted">No DEX pairs discovered for this token.</div>}
              <div className="small">
                {(contract?.pairs || []).map((p: any) => (
                  <div key={p.pool} style={{ marginBottom: 6 }}>
                    <code>{short(p.pool, 14)}</code> · {p.dex} · {p.kind} · reserve token <code>{p.reserve_token_raw ?? "—"}</code> · balanceOf(pair) <code>{p.token_balance_raw ?? "—"}</code> · ${p.reserve_in_usd != null ? Number(p.reserve_in_usd).toFixed(2) : "—"}
                  </div>
                ))}
              </div>
            </div>
          </div>
          <div className="panel" style={{ marginTop: 14 }}>
            <h2>Dependency graph</h2>
            <div className="graph">
              {Array.from(new Map((contract?.dependencies?.nodes || []).map((n: any) => [n.id, n])).values()).map((n: any) => <span key={n.id} className="node">{n.type}: {short(n.id, 12)}</span>)}
            </div>
            <div style={{ marginTop: 8 }}>
              {(contract?.dependencies?.edges || []).map((e: any, i: number) => (
                <div key={i} className="edge">{short(e.from, 12)} → {short(e.to, 12)} <span className="muted">[{e.label}]</span></div>
              ))}
            </div>
          </div>
        </>
      )}

      {tab === "Source" && (
        <div className="panel">
          <h2>Verified source files ({(contract?.source_files || []).length})</h2>
          {(contract?.source_files || []).length === 0 && <div className="muted">Source unavailable — contract is unverified (analysis used deployed bytecode + on-chain calls).</div>}
          {(contract?.source_files || []).map((f: any) => (
            <div key={f.path} style={{ marginBottom: 14 }}>
              <div className="small" style={{ marginBottom: 4 }}><code>{f.path}</code> <span className="muted">({(f.content || "").split("\n").length} lines)</span></div>
              <pre className="source">{f.content}</pre>
            </div>
          ))}
        </div>
      )}

      {tab === "Functions" && (
        <div className="panel">
          <h2>Function inventory ({(contract?.functions || []).length})</h2>
          <table>
            <thead><tr><th>Name</th><th>Signature</th><th>Selector</th><th>Mutability</th><th>Origin</th><th>Line</th></tr></thead>
            <tbody>{(contract?.functions || []).map((f: any, i: number) => (
              <tr key={i}><td>{f.name}</td><td className="small"><code>{f.signature}</code></td><td><code>{f.selector}</code></td><td className="small">{f.mutability}</td><td className="small">{f.source}</td><td>{f.line ?? "—"}</td></tr>
            ))}</tbody>
          </table>
          <h2 style={{ marginTop: 14 }}>Detected bytecode selectors</h2>
          <div className="row small">{Object.entries(contract?.selectors || {}).map(([k, v]: any) => <span key={k} className="node">{v} <span className="muted">{k}</span></span>)}</div>
        </div>
      )}

      {tab === "Findings" && (
        <>
          <div className="row" style={{ marginBottom: 10 }}>
            <span className="small muted">Severity:</span>
            <button className="btn" style={{ background: sevFilter ? "#1f2937" : "#22d3ee", color: sevFilter ? "#e5e7eb" : "#06121a" }} onClick={() => setSevFilter("")}>all</button>
            {SEV.map((k) => <button key={k} className="btn" style={{ background: sevFilter === k ? "#22d3ee" : "#1f2937", color: sevFilter === k ? "#06121a" : "#e5e7eb" }} onClick={() => setSevFilter(k)}>{k}</button>)}
            <span className="small muted" style={{ marginLeft: 12 }}>Status:</span>
            {["", "confirmed", "hypothesis", "potential", "info"].map((k) => <button key={k} className="btn" style={{ background: statusFilter === k ? "#22d3ee" : "#1f2937", color: statusFilter === k ? "#06121a" : "#e5e7eb" }} onClick={() => setStatusFilter(k)}>{k || "all"}</button>)}
          </div>
          {filtered.length === 0 && <div className="panel muted">No findings for this filter.</div>}
          {filtered.map((f: any) => <FindingCard key={f.id} f={f} runId={runId} />)}
        </>
      )}

      {tab === "Tests" && (
        <div className="panel">
          <h2>Test Laboratory ({tests.length})</h2>
          {tests.length === 0 && <div className="muted">No tests generated for this scan (no supported finding).</div>}
          {tests.map((t: any) => (
            <div key={t.id} className="finding">
              <div className="row between">
                <div><span className="badge b-hypothesis">{t.kind}</span> <b>{t.name || t.finding_code}</b> <span className="muted small">· rule {t.finding_code || "—"} · {fmtMs(t.duration_ms)}</span></div>
                <span className={t.status === "passed" ? "passed" : t.status === "failed" ? "failed" : ""}>{t.status}</span>
              </div>
              <div className="small muted" style={{ marginTop: 4 }}>{t.file_path}</div>
              {t.kind === "echidna" && t.status === "failed" && <div className="small" style={{ marginTop: 4 }}>Echidna reports the property as falsified — for a token invariant this is the reproduction (the invariant is violated).</div>}
              <details style={{ marginTop: 8 }}><summary className="small">Generated Solidity</summary><pre>{t.source}</pre></details>
              <details style={{ marginTop: 6 }}><summary className="small">Execution output</summary><pre>{t.output}</pre></details>
            </div>
          ))}
        </div>
      )}

      {tab === "Logs" && (
        <div className="panel">
          <h2>Analysis log ({logs.length})</h2>
          <pre>{logs.map((l: any) => `[${l.ts}] ${l.level.toUpperCase()} (${l.stage}) ${l.message}${l.data && Object.keys(l.data).length ? " " + JSON.stringify(l.data) : ""}`).join("\n")}</pre>
        </div>
      )}

      {tab === "Reports" && (
        <div className="panel">
          <h2>Reports</h2>
          {reports.length === 0 && <div className="muted">Reports are produced when the scan completes.</div>}
          <div className="row">
            {reports.map((r: any) => (
              <a key={r.format} className="btn" href={`${API}${r.url}`} target="_blank" rel="noreferrer">{r.format.toUpperCase()}</a>
            ))}
          </div>
          <div className="small muted" style={{ marginTop: 10 }}>
            "combined" = 3-in-1 report (platform + Slither + Mythril). "pdf" = technical audit report. "json" = structured findings.
          </div>
        </div>
      )}
    </div>
  );
}

function FindingCard({ f, runId }: { f: any; runId: string }) {
  const [show, setShow] = useState(false);
  return (
    <div className="finding">
      <h3>
        {f.token && <b style={{ color: "#fff", marginRight: 8 }}>{f.token}</b>}
        <span className={`badge b-${f.severity}`}>{f.severity} {SEV_LABEL[f.severity]}</span>{" "}
        <span className={`badge b-${f.status}`}>{STATUS_LABEL[f.status] || f.status}</span>{" "}
        <code>{f.code}</code> — {f.title}
      </h3>
      <div className="kv">
        <div>Affected contract</div><div>{f.token && <b style={{ color: "#fff" }}>{f.token} </b>}<code>{f.contract_address}</code></div>
        <div>Affected function</div><div>{f.function_name || "—"}</div>
        <div>Source lines</div><div>{f.lines?.length ? f.lines.join(", ") : "— (bytecode / unverified)"}</div>
        <div>Confidence</div><div>{f.confidence}</div>
        <div>Module</div><div>{f.module}</div>
        <div>Root cause</div><div>{f.description}</div>
        {f.why_matters && <><div>Why it matters</div><div>{f.why_matters}</div></>}
        {f.preconditions && <><div>Preconditions</div><div>{f.preconditions}</div></>}
        {f.tx_sequence && <><div>Transaction sequence</div><div>{f.tx_sequence}</div></>}
        {f.economic_impact && <><div>Economic impact</div><div>{f.economic_impact}</div></>}
        {f.expected && <><div>Expected</div><div>{f.expected}</div></>}
        {f.observed && <><div>Observed</div><div>{f.observed}</div></>}
        <div>Remediation</div><div>{f.remediation}</div>
        {f.ai_notes && <><div>AI note</div><div>{f.ai_notes}</div></>}
      </div>
      <button className="btn" style={{ marginTop: 8, background: "#1f2937", color: "#e5e7eb" }} onClick={() => setShow(!show)}>{show ? "Hide" : "Show"} evidence & references</button>
      {show && (
        <div style={{ marginTop: 8 }}>
          <div className="small muted">Evidence</div>
          <pre>{JSON.stringify(f.evidence, null, 2)}</pre>
          <div className="small muted">References: {(f.references || []).join(", ") || "—"}</div>
          <div className="small"><a href={`/scans/${runId}`}>scan {runId}</a></div>
        </div>
      )}
    </div>
  );
}
