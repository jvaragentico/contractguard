export const API = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export async function api(path: string): Promise<any> {
  const r = await fetch(`${API}${path}`, { cache: "no-store" });
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.json();
}

export async function postApi(path: string, body: any, method = "POST"): Promise<any> {
  const r = await fetch(`${API}${path}`, {
    method,
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await r.text();
  let data: any = text;
  try { data = JSON.parse(text); } catch {}
  if (!r.ok) throw new Error(`${r.status} ${typeof data === "string" ? data : JSON.stringify(data)}`);
  return data;
}

export const SEV = ["P0", "P1", "P2", "P3", "P4"];
export const SEV_LABEL: Record<string, string> = { P0: "CRITICAL", P1: "HIGH", P2: "MEDIUM", P3: "LOW", P4: "INFO" };
export const SEV_COLOR: Record<string, string> = { P0: "#ef4444", P1: "#f97316", P2: "#eab308", P3: "#38bdf8", P4: "#94a3b8" };
export const STATUS_LABEL: Record<string, string> = {
  confirmed: "Confirmed", hypothesis: "Hypothesis", potential: "Potential", info: "Info",
};

export function short(a?: string | null, n = 10) {
  if (!a) return "—";
  return a.length > n + 4 ? `${a.slice(0, n)}…${a.slice(-4)}` : a;
}
export function fmtDate(s?: string | null) {
  if (!s) return "—";
  return new Date(s).toLocaleString();
}
export function fmtMs(ms?: number | null) {
  if (ms == null) return "—";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export const CHAIN_LABEL: Record<string, string> = {
  ethereum: "Ethereum", eth: "Ethereum", bsc: "BNB Chain", base: "Base",
  polygon: "Polygon", matic: "Polygon", arbitrum: "Arbitrum", arb: "Arbitrum",
  optimism: "Optimism", op: "Optimism", avalanche: "Avalanche", avax: "Avalanche",
};
export function chainLabel(c?: string | null) {
  if (!c) return "—";
  return CHAIN_LABEL[c.toLowerCase()] || c;
}
