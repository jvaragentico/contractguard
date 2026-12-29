"use client";
import { useEffect, useMemo, useState } from "react";
import { ReactFlow, Background, Controls, MiniMap, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { api, short } from "../../lib/api";

export default function AttackGraph() {
  const [paths, setPaths] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  async function load() {
    try {
      const d = await api("/api/attack-paths?limit=300");
      setPaths(d.paths || []);
      setSelected((prev: any) => prev || (d.paths?.[0] ?? null));
    } catch (e: any) { setErr(String(e.message || e)); }
  }
  useEffect(() => { load(); const t = setInterval(load, 7000); return () => clearInterval(t); }, []);
  const filtered = paths.filter((p) => !code || (p.code || "").toLowerCase().includes(code.toLowerCase()));

  const { nodes, edges } = useMemo(() => {
    if (!selected) return { nodes: [] as Node[], edges: [] as Edge[] };
    const ns: Node[] = [];
    const es: Edge[] = [];
    const add = (id: string, label: string, x: number, y: number, color = "#0e7490") => {
      ns.push({ id, position: { x, y }, data: { label }, style: { background: "#0a0f1a", color: "#e5e7eb", border: `1px solid ${color}`, borderRadius: 8, padding: 8, fontSize: 12, maxWidth: 230 } });
    };
    add("entry", `ENTRY\n${selected.entrypoint || "—"}`, 0, 80);
    const funcs = selected.functions || [];
    if (funcs.length) {
      funcs.slice(0, 6).forEach((f: string, i: number) => add(`fn${i}`, `FUNCTION\n${f}`, 260, 20 + i * 78));
    } else add("fn0", "FUNCTION\n—", 260, 80);
    const steps = selected.state_transitions || [];
    steps.slice(0, 5).forEach((s: string, i: number) => add(`st${i}`, `STATE ${i + 1}\n${s.slice(0, 110)}`, 520, 20 + i * 86, "#7c3aed"));
    if (!steps.length) add("st0", "STATE\n—", 520, 80, "#7c3aed");
    add("impact", `IMPACT\n${String(selected.impact || "—").slice(0, 130)}`, 790, 80, "#16a34a");
    es.push({ id: "e-entry-fn", source: "entry", target: "fn0", animated: true });
    (funcs.length ? funcs.slice(0, 6) : ["—"]).forEach((_f: string, i: number) => {
      es.push({ id: `e-fn-st-${i}`, source: funcs.length ? `fn${i}` : "fn0", target: steps.length ? `st${Math.min(i, steps.length - 1)}` : "st0" });
    });
    (steps.length ? steps.slice(0, 5) : ["—"]).forEach((_s: string, i: number) => {
      es.push({ id: `e-st-impact-${i}`, source: `st${i}`, target: "impact" });
    });
    return { nodes: ns, edges: es };
  }, [selected]);

  return (
    <div className="container">
      <h1 style={{ fontSize: 20 }}>Attack Graph</h1>
      <div className="panel" style={{ marginBottom: 12 }}>
        <div className="row">
          <div><label>Filter by rule code</label><input value={code} onChange={(e) => setCode(e.target.value)} placeholder="e.g. TOK-01, ORA-01" /></div>
          <div className="small muted" style={{ alignSelf: "end", paddingBottom: 8 }}>{filtered.length} paths · click a path; demonstrated = evidence/test-backed</div>
        </div>
      </div>
      {err && <div className="panel">{err}</div>}
      <div className="grid cols-2" style={{ alignItems: "start" }}>
        <div className="panel" style={{ maxHeight: 620, overflow: "auto" }}>
          <h2>Paths ({filtered.length})</h2>
          {filtered.length === 0 && <div className="muted small">No attack paths yet — run a scan with findings.</div>}
          {filtered.map((p) => (
            <div key={p.id} onClick={() => setSelected(p)} style={{ cursor: "pointer", padding: 8, marginBottom: 6, borderRadius: 8, border: `1px solid ${selected?.id === p.id ? "#22d3ee" : "#1f2937"}`, background: "#0a0f1a" }}>
              <div className="row between"><span><span className="badge b-info">{p.status}</span> <b>{p.code}</b></span><span className="small muted">{p.exploitability}</span></div>
              <div className="small muted">{short(p.run_id, 16)} · {p.chain} · finding #{p.finding_id ?? "—"}</div>
              <div className="small" style={{ marginTop: 3 }}>{p.entrypoint} → {String(p.impact || "").slice(0, 80)}</div>
            </div>
          ))}
        </div>
        <div className="panel">
          <h2>Interactive attack path {selected ? `· ${selected.code}` : ""}</h2>
          {selected ? (
            <>
              <div style={{ height: 360, border: "1px solid #1f2937", borderRadius: 8, overflow: "hidden" }}>
                <ReactFlow nodes={nodes} edges={edges} fitView proOptions={{ hideAttribution: true }}>
                  <Background color="#1f2937" gap={18} />
                  <Controls />
                  <MiniMap pannable zoomable style={{ background: "#0a0f1a" }} />
                </ReactFlow>
              </div>
              <div className="small" style={{ marginTop: 8 }}><b>Permissions:</b> {selected.permissions}</div>
              <div className="small" style={{ marginTop: 3 }}><b>Preconditions:</b> {selected.preconditions}</div>
              <div className="small" style={{ marginTop: 3 }}><b>Dependencies:</b> {(selected.dependencies || []).join(", ") || "—"}</div>
              <div className="row" style={{ marginTop: 8 }}>
                {selected.run_id && <a className="btn" href={`/scans/${selected.run_id}`}>open scan</a>}
                {selected.finding_id && <a className="btn" style={{ background: "#1f2937", color: "#e5e7eb" }} href={`/evidence?finding=${selected.finding_id}`}>evidence</a>}
              </div>
            </>
          ) : <div className="muted small">Select a path.</div>}
        </div>
      </div>
    </div>
  );
}
