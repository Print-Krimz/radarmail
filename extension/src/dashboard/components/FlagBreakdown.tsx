import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from "recharts";

interface Props {
  breakdown: { semantic: number; visual: number; url: number };
}

const ITEMS = [
  { key: "semantic", label: "Semantic", color: "#818cf8", icon: "🧠" },
  { key: "visual",   label: "Visual",   color: "#c084fc", icon: "👁" },
  { key: "url",      label: "URL",      color: "#f472b6", icon: "🔗" },
];

export default function FlagBreakdown({ breakdown }: Props) {
  const data = ITEMS.map((item) => ({
    name: item.label,
    count: breakdown[item.key as keyof typeof breakdown],
    color: item.color,
    icon: item.icon,
  }));

  const total = data.reduce((s, d) => s + d.count, 0);

  return (
    <div className="dashboard-card animate-fade-in" style={{ animationDelay: "400ms" }}>
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold">Flag Breakdown</h3>
        <span className="text-xs text-[var(--rm-text-muted)]">{total} total</span>
      </div>
      <ResponsiveContainer width="100%" height={240}>
        <BarChart data={data} barCategoryGap="30%">
          <XAxis
            dataKey="name"
            tick={{ fontSize: 12, fill: "#94a3b8" }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis hide />
          <Tooltip
            contentStyle={{
              background: "#1e293b",
              border: "1px solid rgba(99,102,241,0.3)",
              borderRadius: 10,
              fontSize: 12,
            }}
            formatter={(value: number) => [`${value} flags`, "Count"]}
          />
          <Bar dataKey="count" radius={[8, 8, 0, 0]}>
            {data.map((d, i) => (
              <Cell key={i} fill={d.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
