import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ContractGuard — Web3 Security Intelligence",
  description: "Autonomous smart-contract security & economic vulnerability platform",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <nav className="nav">
          <span className="brand">CONTRACT<span>GUARD</span></span>
          <a className="navlink" href="/">Dashboard</a>
          <a className="navlink" href="/scan/new">New Scan</a>
          <a className="navlink" href="/findings">Findings</a>
          <a className="navlink" href="/lab">Test Lab</a>
          <a className="navlink" href="/reports">Reports</a>
          <a className="navlink" href="/attack-graph">Attack Graph</a>
          <a className="navlink" href="/agents">Agents</a>
          <a className="navlink" href="/evidence">Evidence</a>
          <a className="navlink" href="/watch">Watchlist</a>
          <a className="navlink" href="/execute">Execute</a>
        </nav>
        {children}
        <div className="footer">ContractGuard MVP · evidence-backed findings · confirmed ≠ hypothesis</div>
      </body>
    </html>
  );
}
