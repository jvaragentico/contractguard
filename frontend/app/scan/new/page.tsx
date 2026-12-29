"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { API, api } from "../../../lib/api";

export default function NewScan() {
  const router = useRouter();
  const [nets, setNets] = useState<any[]>([]);
  const [chain, setChain] = useState("polygon");
  const [address, setAddress] = useState("");
  const [rpc, setRpc] = useState("");
  const [depth, setDepth] = useState("standard");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => { api("/api/networks").then((d) => setNets(d.networks)).catch(() => {}); }, []);

  async function submit(e: any) {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const r = await fetch(`${API}/api/scans`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ chain, address: address.trim(), rpc_url: rpc.trim() || null, depth }),
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.detail || JSON.stringify(data));
      router.push(`/scans/${data.run_id}`);
    } catch (err: any) {
      setError(String(err.message || err));
      setBusy(false);
    }
  }

  return (
    <div className="container" style={{ maxWidth: 720 }}>
      <h1 style={{ fontSize: 20 }}>New Scan</h1>
      <form className="panel" onSubmit={submit}>
        <label>Network</label>
        <select value={chain} onChange={(e) => setChain(e.target.value)}>
          {nets.length === 0 && <option value="polygon">polygon</option>}
          {nets.map((n) => <option key={n.key} value={n.key}>{n.key} (chain {n.chain_id})</option>)}
        </select>
        <label>Contract address</label>
        <input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="0x…" required spellCheck={false} />
        <label>Custom RPC endpoint (optional)</label>
        <input value={rpc} onChange={(e) => setRpc(e.target.value)} placeholder="https://… (defaults to configured public RPC)" spellCheck={false} />
        <label>Scan depth</label>
        <select value={depth} onChange={(e) => setDepth(e.target.value)}>
          <option value="quick">quick — discovery + static (no Mythril/Echidna)</option>
          <option value="standard">standard — + Mythril + Foundry fork tests + Echidna invariants</option>
          <option value="deep">deep — extended timeouts, deeper pair sampling</option>
        </select>
        <div className="small muted" style={{ marginTop: 8 }}>
          Read-only: no private keys, no transactions sent. Analysis runs in isolated local worker directories.
        </div>
        {error && <div style={{ color: "#f87171", marginTop: 10 }}>{error}</div>}
        <div style={{ marginTop: 16 }}>
          <button type="submit" disabled={busy}>{busy ? "Submitting…" : "Start scan"}</button>
        </div>
      </form>
    </div>
  );
}
