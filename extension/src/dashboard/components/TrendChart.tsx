import {
  LineChart, Line, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, Area, AreaChart,
} from "recharts";
import type { ScoreTrendPoint } from "../api";

interface Props {
  data: ScoreTrendPoint[];
}

export default function TrendChart({ data }: Props) {
  if (data.length === 0) {
    return (
      <div className="dashboard-card flex items-center justify-center h-[280px]">
        <p className="text-sm text-[var(--rm-text-muted)]">No trend data yet</p>
      </div>
    );
  }

  return (
    <div className="dashboard-card animate-fade-in" style={{ animationDelay: "300ms" }}>
      <h3 className="text-sm font-semibold mb-4">Threat Score Trend</h3>
      <ResponsiveContainer width="100%" height={240}>
        <AreaChart data={data}>
          <defs>
            <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#818cf8" stopOpacity={0.3} />
              <stop offset="95%" stopColor="#818cf8" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" />
          <XAxis
            dataKey="date"
            tickFormatter={(d: string) => d.slice(5)}
            tick={{ fontSize: 11, fill: "#64748b" }}
          />
          <YAxis
            domain={[0, 100]}
            tick={{ fontSize: 11, fill: "#64748b" }}
          />
          <Tooltip
            contentStyle={{
              background: "#1e293b",
              border: "1px solid rgba(99,102,241,0.3)",
              borderRadius: 10,
              fontSize: 12,
            }}
            formatter={(value: number) => [`${value}`, "Avg Score"]}
            labelFormatter={(label: string) => `Date: ${label}`}
          />
          <Area
            type="monotone"
            dataKey="avg_score"
            stroke="#818cf8"
            strokeWidth={2}
            fill="url(#scoreGrad)"
            dot={{ r: 3, fill: "#818cf8" }}
            activeDot={{ r: 5, fill: "#a5b4fc" }}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
