import type { RecentScan } from "../api";

interface Props {
  scans: RecentScan[];
}

function verdictBadge(verdict: string) {
  const styles: Record<string, string> = {
    safe: "bg-emerald-500/15 text-emerald-400",
    suspicious: "bg-yellow-500/15 text-yellow-400",
    malicious: "bg-red-500/15 text-red-400",
  };
  return (
    <span className={`px-2 py-0.5 rounded-md text-[11px] font-semibold ${styles[verdict] ?? "bg-white/10 text-white/60"}`}>
      {verdict}
    </span>
  );
}

function scoreColor(score: number): string {
  if (score >= 70) return "text-red-400";
  if (score >= 30) return "text-yellow-400";
  return "text-emerald-400";
}

export default function RecentScans({ scans }: Props) {
  return (
    <div className="dashboard-card animate-fade-in" style={{ animationDelay: "500ms" }}>
      <h3 className="text-sm font-semibold mb-4">Recent Scans</h3>
      {scans.length === 0 ? (
        <p className="text-sm text-[var(--rm-text-muted)] text-center py-8">No scans recorded yet</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-[var(--rm-text-muted)] border-b border-white/5">
                <th className="text-left pb-2 font-medium">Subject</th>
                <th className="text-left pb-2 font-medium">Sender</th>
                <th className="text-center pb-2 font-medium">Score</th>
                <th className="text-center pb-2 font-medium">Verdict</th>
                <th className="text-right pb-2 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {scans.map((scan) => (
                <tr key={scan.id} className="hover:bg-white/[0.02] transition-colors">
                  <td className="py-2.5 pr-3 max-w-[200px] truncate">{scan.subject}</td>
                  <td className="py-2.5 pr-3 max-w-[150px] truncate text-[var(--rm-text-muted)]">{scan.sender}</td>
                  <td className={`py-2.5 text-center font-bold ${scoreColor(scan.threat_risk_score)}`}>
                    {scan.threat_risk_score}
                  </td>
                  <td className="py-2.5 text-center">{verdictBadge(scan.verdict)}</td>
                  <td className="py-2.5 text-right text-[var(--rm-text-muted)]">
                    {new Date(scan.analyzed_at + (scan.analyzed_at.endsWith("Z") ? "" : "Z")).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
