"use client";
import { useEffect, useState } from "react";
import { api, short, fmtMs } from "../../lib/api";

export default function EvidenceLab() {
  const [scans, setScans] = useState<any[]>([]);
  const [runId, setRunId] = useState("");
  const [data, setData] = useState<any>(null);
  const [findingId, setFindingId] = useState("");
  const [detail, setDetail] = useState<any>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api("/api/scans?limit=40").then((d) => { setScans(d.scans || []); if (d.scans?.[0]) setRunId((prev) => prev || d.scans[0].run_id); }).catch(() => {});
    const qs = typeof window !== "undefined" ? new URLSearchParams(window.location.search) : null;
    const f = qs?.get("finding");
    const r = qs?.get("run");
    if (f) setFindingId(f);
    if (r) setRunId(r);
  }, []);
  useEffect(() => {
    if (!runId) return;
    api(`/api/scans/${runId}/evidence`).then(setData).catch((e) => setErr(String(e.message || e)));
  }, [runId]);
  useEffect(() => {
    if (!findingId) return;
    api(`/api/findings/${findingId}`).then(setDetail).catch((e) => setErr(String(e.message || e)));
  }, [findingId]);

  return (
    <div className="container">
      <h1 style={{ fontSize: 20 }}>Evidence Lab</h1>
      <div className="panel" style={{ marginBottom: 12 }}>
        <div className="row">
          <div style={{ flex: 2 }}>
            <label>Scan run</label>
            <select value={runId} onChange={(e) => setRunId(e.target.value)}>
              {scans.map((s) => <option key={s.run_id} value={s.run_id}>{s.run_id} · {s.chain} · {short(s.address, 12)}</option>)}
            </select>
          </div>
          <div style={{ flex: 1 }}>
            <label>Finding id (optional)</label>
            <input value={findingId} onChange={(e) => setFindingId(e.target.value)} placeholder="e.g. 12" />
          </div>
        </div>
        <div className="small muted" style={{ marginTop: 8 }}>
          Evidence Lab: findings evidence, expected/observed behavior, executed tests/logs, independent verification, patch and regression definition.
        </div>
      </div>
      {err && <div className="panel">{err}</div>}
      {detail && (
        <div className="panel" style={{ marginBottom: 12 }}>
          <h2>Finding #{detail.finding.id} evidence detail</h2>
          <div className="small"><b>{detail.finding.severity} · {detail.finding.code} — {detail.finding.title}</b></div>
          <div className="small" style={{ marginTop: 4 }}><b>Lifecycle:</b> {detail.finding.lifecycle_status || "—"} · verified={String(detail.finding.verified_independent)} · {detail.finding.verification_result || "—"}</div>
          <div className="small" style={{ marginTop: 4 }}><b>Expected vs observed:</b> {detail.finding.expected || "—"} | {detail.finding.observed || "—"}</div>
          <details open style={{ marginTop: 6 }}><summary className="small">Evidence JSON</summary><pre>{JSON.stringify(detail.finding.evidence, null, 2)}</pre></details>
          <details style={{ marginTop: 6 }}><summary className="small">Attack paths</summary><pre>{JSON.stringify(detail.attack_paths, null, 2)}</pre></details>
          <div className="small" style={{ marginTop: 4 }}><b>Patch:</b> {detail.finding.patch || detail.finding.remediation || "—"}</div>
          <div className="small" style={{ marginTop: 4 }}><b>Regression test:</b> {detail.finding.regression_test || "—"}</div>
        </div>
      )}
      {data && (
        <>
          <div className="panel" style={{ marginBottom: 12 }}>
            <h2>Scan {data.run_id} · {data.chain} · {short(data.address, 14)}</h2>
            <div className="small muted">findings {data.findings.length} · tests {data.tests.length} · logs {data.logs.length}</div>
          </div>
          {data.findings.map((f: any) => (
            <div key={f.id} className="finding">
              <h3><span className={`badge b-${f.severity}`}>{f.severity}</span> <code>{f.code}</code> — {f.title} {f.lifecycle_status && <span className="badge b-info">{f.lifecycle_status}</span>}</h3>
              <div className="small muted">finding #{f.id} · {f.function_name || "—"} · lines {f.lines?.join(",") || "—"}</div>
              <div className="small" style={{ marginTop: 4 }}>{f.verification_result || "—"}</div>
              <details style={{ marginTop: 4 }}><summary className="small">Evidence</summary><pre>{JSON.stringify(f.evidence, null, 2)}</pre></details>
              <div className="small" style={{ marginTop: 4 }}><a href={`/evidence?finding=${f.id}`} onClick={() => setFindingId(String(f.id))}>load finding detail</a></div>
            </div>
          ))}
          <div className="panel" style={{ marginTop: 12 }}>
            <h2>Tests ({data.tests.length})</h2>
            {data.tests.map((t: any) => (
              <div key={t.id} className="finding">
                <div className="row between"><b>{t.name}</b><span className={t.status === "passed" ? "passed" : "failed"}>{t.status}</span></div>
                <div className="small muted">rule {t.finding_code || "—"} · {fmtMs(t.duration_ms)}</div>
                <details style={{ marginTop: 6 }}><summary className="small">Test source</summary><pre>{t.source}</pre></details>
                <details style={{ marginTop: 4 }}><summary className="small">Execution logs</summary><pre>{t.output}</pre></details>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
