"use client";
import { useEffect, useState } from "react";
import { api, postApi, fmtDate, short } from "../../lib/api";

export default function Watchlist() {
  const [nets, setNets] = useState<any[]>([]);
  const [watches, setWatches] = useState<any[]>([]);
  const [chain, setChain] = useState("ethereum");
  const [address, setAddress] = useState("");
  const [depth, setDepth] = useState("quick");
  const [interval, setIntervalSec] = useState(300);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function load() {
    try {
      const [w, n] = await Promise.all([api("/api/watches"), api("/api/networks")]);
      setWatches(w.watches || []);
      setNets(n.networks || []);
    } catch (e: any) { setErr(String(e.message || e)); }
  }
  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);

  async function add(e: any) {
    e.preventDefault();
    setBusy(true); setErr(""); setMsg("");
    try {
      await postApi("/api/watches", { chain, address: address.trim(), depth, interval_seconds: Number(interval) });
      setAddress("");
      setMsg("Watch added. The scheduler will enqueue a scan immediately and then each interval.");
      await load();
    } catch (e: any) { setErr(String(e.message || e)); }
    setBusy(false);
  }

  async function toggle(w: any) {
    try { await postApi(`/api/watches/${w.id}?enabled=${w.enabled ? "false" : "true"}`, {}, "PATCH"); await load(); }
    catch (e: any) { setErr(String(e.message || e)); }
  }
  async function remove(w: any) {
    try { await postApi(`/api/watches/${w.id}`, {}, "DELETE"); await load(); }
    catch (e: any) { setErr(String(e.message || e)); }
  }

  return (
    <div className="container" style={{ maxWidth: 980 }}>
      <h1 style={{ fontSize: 20 }}>Continuous scanning</h1>
      <div className="panel small muted" style={{ marginBottom: 12 }}>
        The worker checks the watchlist every second and enqueues a new scan when the interval has elapsed.
        Keep the worker (or inline worker) running; results appear as normal scans in the dashboard.
      </div>
      <form className="panel" onSubmit={add}>
        <div className="grid cols-2">
          <div>
            <label>Network</label>
            <select value={chain} onChange={(e) => setChain(e.target.value)}>
              {nets.map((n) => <option key={n.key} value={n.key}>{n.key} (chain {n.chain_id})</option>)}
            </select>
          </div>
          <div>
            <label>Contract address</label>
            <input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="0x…" required spellCheck={false} />
          </div>
          <div>
            <label>Depth</label>
            <select value={depth} onChange={(e) => setDepth(e.target.value)}>
              <option value="quick">quick</option>
              <option value="standard">standard</option>
              <option value="deep">deep</option>
            </select>
          </div>
          <div>
            <label>Interval (seconds, min 30)</label>
            <input type="number" min={30} max={86400} value={interval} onChange={(e) => setIntervalSec(Number(e.target.value))} />
          </div>
        </div>
        {err && <div style={{ color: "#f87171", marginTop: 10 }}>{err}</div>}
        {msg && <div style={{ color: "#86efac", marginTop: 10 }}>{msg}</div>}
        <div style={{ marginTop: 14 }}><button type="submit" disabled={busy}>{busy ? "Adding…" : "Add watch"}</button></div>
      </form>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>Watchlist ({watches.length})</h2>
        <table>
          <thead><tr><th>ID</th><th>Chain</th><th>Address</th><th>Depth</th><th>Interval</th><th>Enabled</th><th>Last run</th><th>Actions</th></tr></thead>
          <tbody>
            {watches.map((w) => (
              <tr key={w.id}>
                <td>{w.id}</td><td>{w.chain}</td><td><code>{short(w.address, 14)}</code></td>
                <td>{w.depth}</td><td>{w.interval_seconds}s</td>
                <td><span className={`badge ${w.enabled ? "b-confirmed" : "b-info"}`}>{w.enabled ? "enabled" : "paused"}</span></td>
                <td>{w.last_run_id ? <a href={`/scans/${w.last_run_id}`}>{w.last_run_id}</a> : "—"}<div className="small muted">{fmtDate(w.last_scan_at)}</div></td>
                <td className="row">
                  <button className="btn" onClick={() => toggle(w)}>{w.enabled ? "pause" : "resume"}</button>
                  <button className="btn" onClick={() => remove(w)} style={{ background: "#374151", color: "#e5e7eb" }}>delete</button>
                </td>
              </tr>
            ))}
            {watches.length === 0 && <tr><td colSpan={8} className="muted">No watched contracts yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
