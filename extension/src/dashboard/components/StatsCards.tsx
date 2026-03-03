interface Props {
  totalScans: number;
  avgScore: number;
  verdictCounts: { safe: number; suspicious: number; malicious: number };
}

export default function StatsCards({ totalScans, avgScore, verdictCounts }: Props) {
  const cards = [
    { label: "Total Scans", value: totalScans, icon: "📊", color: "text-[var(--rm-accent)]" },
    { label: "Avg Score", value: avgScore.toFixed(1), icon: "⚡", color: avgScore >= 70 ? "text-red-400" : avgScore >= 30 ? "text-yellow-400" : "text-emerald-400" },
    { label: "Safe", value: verdictCounts.safe, icon: "✅", color: "text-emerald-400" },
    { label: "Suspicious", value: verdictCounts.suspicious, icon: "⚠️", color: "text-yellow-400" },
    { label: "Malicious", value: verdictCounts.malicious, icon: "🚨", color: "text-red-400" },
  ];

  return (
    <div className="grid grid-cols-5 gap-4">
      {cards.map((c, i) => (
        <div
          key={c.label}
          className="dashboard-card flex flex-col items-center gap-2 animate-fade-in"
          style={{ animationDelay: `${i * 80}ms` }}
        >
          <span className="text-2xl">{c.icon}</span>
          <span className={`text-2xl font-extrabold ${c.color}`}>{c.value}</span>
          <span className="text-xs text-[var(--rm-text-muted)] font-medium">{c.label}</span>
        </div>
      ))}
    </div>
  );
}
