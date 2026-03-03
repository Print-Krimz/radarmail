import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from "recharts";

interface Props {
  verdictCounts: { safe: number; suspicious: number; malicious: number };
}

const COLORS = ["#34d399", "#fbbf24", "#f87171"];

export default function ScoreDistribution({ verdictCounts }: Props) {
  const data = [
    { name: "Safe", value: verdictCounts.safe },
    { name: "Suspicious", value: verdictCounts.suspicious },
    { name: "Malicious", value: verdictCounts.malicious },
  ].filter((d) => d.value > 0);

  if (data.length === 0) {
    return (
      <div className="dashboard-card flex items-center justify-center h-[280px]">
        <p className="text-sm text-[var(--rm-text-muted)]">No scan data yet</p>
      </div>
    );
  }

  return (
    <div className="dashboard-card animate-fade-in" style={{ animationDelay: "200ms" }}>
      <h3 className="text-sm font-semibold mb-4">Verdict Distribution</h3>
      <ResponsiveContainer width="100%" height={240}>
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            innerRadius={55}
            outerRadius={90}
            paddingAngle={4}
            dataKey="value"
            stroke="none"
          >
            {data.map((_, i) => (
              <Cell key={i} fill={COLORS[i % COLORS.length]} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              background: "#1e293b",
              border: "1px solid rgba(99,102,241,0.3)",
              borderRadius: 10,
              fontSize: 12,
            }}
          />
          <Legend
            verticalAlign="bottom"
            iconType="circle"
            iconSize={8}
            formatter={(value: string) => (
              <span style={{ color: "#94a3b8", fontSize: 12 }}>{value}</span>
            )}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}
