"use client";
import { useEffect, useState } from "react";
import { api, postApi, short, fmtDate } from "../../lib/api";

export default function Execute() {
  const [nets, setNets] = useState<any[]>([]);
  const [config, setConfig] = useState<any>(null);
  const [executions, setExecutions] = useState<any[]>([]);
  const [deployments, setDeployments] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [chain, setChain] = useState("ethereum");
  const [mode, setMode] = useState("direct");
  const [key, setKey] = useState("");
  const [remember, setRemember] = useState(false);
  const [target, setTarget] = useState("");
  const [findingId, setFindingId] = useState("");
  const [pool, setPool] = useState("");
  const [asset, setAsset] = useState("");
  const [amount, setAmount] = useState("");
  const [flashCalls, setFlashCalls] = useState('[{"target":"0x...","value":"0","data":"0x"}]');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function load() {
    try {
      const [n, c, e, d, f] = await Promise.all([
        api("/api/networks"), api("/api/executions/config"), api("/api/executions"),
        api("/api/deployments"), api("/api/findings?limit=100"),
      ]);
      setNets(n.networks || []);
      setConfig(c);
      setExecutions(e.executions || []);
      setDeployments(d.deployments || []);
      setFindings((f.findings || []).filter((x: any) => ["P0", "P1", "P2"].includes(x.severity)));
      setErr("");
    } catch (e: any) { setErr(String(e.message || e)); }
  }

  useEffect(() => {
    load();
    const saved = typeof window !== "undefined" ? localStorage.getItem("cg_private_key") : null;
    if (saved) { setKey(saved); setRemember(true); }
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (config?.aave_v3_pools?.[chain]) setPool(config.aave_v3_pools[chain]);
  }, [chain, config]);

  function effectiveKey() {
    const k = key.trim() || "";
    if (typeof window !== "undefined") {
      if (remember && k) localStorage.setItem("cg_private_key", k);
      else localStorage.removeItem("cg_private_key");
    }
    return k || undefined;
  }

  async function run(e: any) {
    e.preventDefault();
    setBusy(true); setErr(""); setMsg("");
    try {
      const body: any = {
        chain, mode, private_key: effectiveKey(), target: target.trim() || null,
      };
      if (findingId) body.finding_id = Number(findingId);
      if (mode === "flash" || mode === "batch") {
        let calls: any[] = [];
        try { calls = JSON.parse(flashCalls); } catch { throw new Error("calls must be valid JSON array"); }
        body.targets = calls.map((c) => c.target);
        body.values = calls.map((c) => Number(c.value || 0));
        body.datas = calls.map((c) => c.data || "0x");
        if (mode === "flash") {
          body.pool = pool.trim() || null;
          body.asset = asset.trim() || null;
          body.amount = Number(amount || 0);
        }
      }
      const r = await postApi("/api/executions", body);
      setMsg(`Submitted: ${r.tx_hash || "(tx pending)"} · status ${r.status}`);
      await load();
    } catch (e: any) { setErr(String(e.message || e)); }
    setBusy(false);
  }

  async function deploy(e: any) {
    e.preventDefault();
    setBusy(true); setErr(""); setMsg("");
    try {
      const r = await postApi("/api/executions/deploy", { chain, private_key: effectiveKey() });
      setMsg(`Deployed AtomicFlashExecutor at ${r.deployment.address} · ${r.deployment.tx_hash}`);
      await load();
    } catch (e: any) { setErr(String(e.message || e)); }
    setBusy(false);
  }

  return (
    <div className="container" style={{ maxWidth: 1020 }}>
      <h1 style={{ fontSize: 20 }}>Execute transaction</h1>
      <div className="panel small muted" style={{ marginBottom: 12 }}>
        Private key is sent only with the request and used locally by Foundry <code>cast</code> to sign; it is not stored server-side.
        {" "}{config?.env_key_configured ? `Server CG_PRIVATE_KEY configured${config.env_sender ? ` (${short(config.env_sender, 12)})` : ""}; leave field blank to use it.` : "No server CG_PRIVATE_KEY; enter a key below."}
      </div>

      <form className="panel" onSubmit={run}>
        <label>Private key (0x + 64 hex; gas-funded account)</label>
        <input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder="0x…" spellCheck={false} autoComplete="off" />
        <label className="small" style={{ marginTop: 6 }}>
          <input type="checkbox" checked={remember} onChange={(e) => { const v = e.target.checked; setRemember(v); if (typeof window !== "undefined" && !v) localStorage.removeItem("cg_private_key"); }} style={{ width: "auto", marginRight: 6 }} />
          Remember key in this browser localStorage
        </label>

        <div className="grid cols-2" style={{ marginTop: 10 }}>
          <div>
            <label>Network</label>
            <select value={chain} onChange={(e) => setChain(e.target.value)}>
              {nets.map((n) => <option key={n.key} value={n.key}>{n.key} (chain {n.chain_id})</option>)}
            </select>
          </div>
          <div>
            <label>Mode</label>
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="direct">direct — send from EOA</option>
              <option value="atomic">atomic — single call via AtomicFlashExecutor</option>
              <option value="batch">batch — executeBatch calls atomically via executor</option>
              <option value="flash">flash — Aave V3 flashLoanSimple callback</option>
            </select>
          </div>
          <div>
            <label>Finding (optional; critical findings)</label>
            <select value={findingId} onChange={(e) => {
              setFindingId(e.target.value);
              const f = findings.find((x) => String(x.id) === e.target.value);
              if (f?.contract_address) setTarget(f.contract_address);
            }}>
              <option value="">— none —</option>
              {findings.map((f) => <option key={f.id} value={f.id}>#{f.id} {f.severity} {f.code} {short(f.contract_address, 10)} — {String(f.title).slice(0, 55)}</option>)}
            </select>
          </div>
          <div>
            <label>Target contract (direct/atomic)</label>
            <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="0x…" spellCheck={false} />
          </div>
        </div>

        {mode === "flash" && (
          <>
            <div className="grid cols-3" style={{ marginTop: 10 }}>
              <div>
                <label>Aave V3 pool</label>
                <input value={pool} onChange={(e) => setPool(e.target.value)} placeholder="0x…" spellCheck={false} />
              </div>
              <div>
                <label>Flash asset</label>
                <input value={asset} onChange={(e) => setAsset(e.target.value)} placeholder="WETH / token address" spellCheck={false} />
              </div>
              <div>
                <label>Amount (raw units)</label>
                <input value={amount} onChange={(e) => setAmount(e.target.value)} placeholder="1000000000000000000" spellCheck={false} />
              </div>
            </div>
            <label style={{ marginTop: 10 }}>Flash callback calls (JSON array of target/value/data)</label>
            <textarea rows={5} value={flashCalls} onChange={(e) => setFlashCalls(e.target.value)} spellCheck={false} />
          </>
        )}
        {mode === "batch" && (
          <>
            <label style={{ marginTop: 10 }}>Atomic batch calls (JSON array of target/value/data)</label>
            <textarea rows={5} value={flashCalls} onChange={(e) => setFlashCalls(e.target.value)} spellCheck={false} />
          </>
        )}

        {err && <div style={{ color: "#f87171", marginTop: 10 }}>{err}</div>}
        {msg && <div style={{ color: "#86efac", marginTop: 10, wordBreak: "break-all" }}>{msg}</div>}
        <div className="row" style={{ marginTop: 14 }}>
          <button type="submit" disabled={busy}>{busy ? "Sending…" : "Execute transaction"}</button>
          <button type="button" className="btn" onClick={deploy} disabled={busy} style={{ background: "#1f2937", color: "#e5e7eb" }}>
            Deploy AtomicFlashExecutor
          </button>
        </div>
        <div className="small muted" style={{ marginTop: 8 }}>
          Flash mode deploys the executor if none exists, calls <code>flashExecute</code>, and the callback executes the listed calls atomically. Repay asset + Aave premium inside the callback; leftover profit stays in the executor for <code>withdraw</code>/<code>sweep</code>.
        </div>
      </form>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>Executions ({executions.length})</h2>
        <table>
          <thead><tr><th>#</th><th>Chain</th><th>Mode</th><th>Status</th><th>Tx</th><th>Target</th><th>Profit (wei)</th><th>Error</th><th>When</th></tr></thead>
          <tbody>
            {executions.map((x) => (
              <tr key={x.id}>
                <td>{x.id}</td><td>{x.chain}</td><td>{x.mode}</td>
                <td className={x.status === "confirmed" ? "passed" : x.status === "error" || x.status === "failed" ? "failed" : ""}>{x.status}</td>
                <td>{x.tx_hash ? <a href={x.explorer_url} target="_blank" rel="noreferrer"><code>{short(x.tx_hash, 14)}</code></a> : "—"}</td>
                <td><code>{short(x.target, 12)}</code></td>
                <td className="small">{x.profit_wei || "—"}</td>
                <td className="small" style={{ color: "#fca5a5" }}>{x.error ? String(x.error).slice(0, 120) : ""}</td>
                <td className="small muted">{fmtDate(x.created_at)}</td>
              </tr>
            ))}
            {executions.length === 0 && <tr><td colSpan={9} className="muted">No executions yet.</td></tr>}
          </tbody>
        </table>
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>Atomic executor deployments ({deployments.length})</h2>
        <table>
          <thead><tr><th>#</th><th>Chain</th><th>Name</th><th>Address</th><th>Tx</th><th>Sender</th><th>When</th></tr></thead>
          <tbody>
            {deployments.map((d) => (
              <tr key={d.id}>
                <td>{d.id}</td><td>{d.chain}</td><td>{d.name}</td>
                <td><a href={d.explorer_url} target="_blank" rel="noreferrer"><code>{short(d.address, 14)}</code></a></td>
                <td><code>{short(d.tx_hash, 14)}</code></td>
                <td><code>{short(d.sender, 12)}</code></td>
                <td className="small muted">{fmtDate(d.created_at)}</td>
              </tr>
            ))}
            {deployments.length === 0 && <tr><td colSpan={7} className="muted">No executor deployed yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
