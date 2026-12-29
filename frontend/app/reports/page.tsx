"use client";
import { useEffect, useState } from "react";
import { api, API, fmtDate, chainLabel } from "../../lib/api";

export default function Reports() {
  const [scans, setScans] = useState<any[]>([]);
  useEffect(() => { api("/api/scans?status=done&limit=200").then((d) => setScans(d.scans || [])).catch(() => {}); }, []);
  return (
    <div className="container">
      <h1 style={{ fontSize: 20 }}>Reports</h1>
      <div className="panel">
        <table>
          <thead><tr><th>Run</th><th>Token</th><th>Chain</th><th>Address</th><th>Status</th><th>Downloads</th></tr></thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.run_id}>
                <td><a href={`/scans/${s.run_id}`}>{s.run_id}</a><div className="small muted">{fmtDate(s.created_at)}</div></td>
                <td><b style={{ color: "#fff" }}>{s.token || "—"}</b></td>
                <td>{chainLabel(s.chain)}</td>
                <td><code>{s.address}</code></td>
                <td>{s.status}</td>
                <td>
                  {s.status === "done" ? (
                    <div className="row">
                      {["pdf", "json", "combined", "platform", "slither", "mythril"].map((f) => (
                        <a key={f} className="btn" style={{ padding: "4px 8px", fontSize: 11 }} target="_blank" rel="noreferrer" href={`${API}/api/scans/${s.run_id}/report?format=${f}`}>{f}</a>
                      ))}
                    </div>
                  ) : null}
                </td>
              </tr>
            ))}
            {scans.length === 0 && <tr><td colSpan={5} className="muted">No scans yet.</td></tr>}
          </tbody>
        </table>
        <div className="small muted" style={{ marginTop: 10 }}>
          PDF = technical audit report · JSON = structured findings · combined = 3-in-1 (platform + Slither + Mythril) · platform / slither / mythril = individual sections.
        </div>
      </div>
    </div>
  );
}
