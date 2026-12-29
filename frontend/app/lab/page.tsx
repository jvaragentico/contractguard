"use client";
import { useEffect, useState } from "react";
import { api, fmtMs } from "../../lib/api";

export default function Lab() {
  const [tests, setTests] = useState<any[]>([]);
  useEffect(() => {
    const load = () => api("/api/tests?limit=100").then((d) => setTests(d.tests)).catch(() => {});
    load(); const t = setInterval(load, 6000); return () => clearInterval(t);
  }, []);
  return (
    <div className="container">
      <h1 style={{ fontSize: 20 }}>Test Laboratory</h1>
      <div className="panel" style={{ marginBottom: 12 }}>
        <div className="small muted">
          Generated Foundry fork tests and Echidna property invariants. A Foundry test reproduces the bug when it passes (asserts buggy state).
          An Echidna "failed" status means an invariant (echidna_* property) was falsified.
        </div>
      </div>
      {tests.length === 0 && <div className="panel muted">No tests yet — run a standard/deep scan.</div>}
      {tests.map((t) => (
        <div key={t.id} className="finding">
          <div className="row between">
            <div><span className="badge b-hypothesis">{t.kind}</span> <b>{t.name || t.finding_code || "test"}</b> <span className="small muted">· rule {t.finding_code || "—"} · {t.run_id} · {fmtMs(t.duration_ms)}</span></div>
            <span className={t.status === "passed" ? "passed" : t.status === "failed" ? "failed" : ""}>{t.status}</span>
          </div>
          <div className="small muted" style={{ marginTop: 4 }}>{t.file_path}</div>
          <details style={{ marginTop: 8 }}><summary className="small">Inspection</summary><pre>{t.source}</pre></details>
          <details style={{ marginTop: 6 }}><summary className="small">Execution logs</summary><pre>{t.output}</pre></details>
        </div>
      ))}
    </div>
  );
}
