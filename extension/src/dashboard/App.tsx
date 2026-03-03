import { useEffect, useState } from "react";
import { fetchDashboardStats, type DashboardStats } from "./api";
import StatsCards from "./components/StatsCards.tsx";
import ScoreDistribution from "./components/ScoreDistribution.tsx";
import TrendChart from "./components/TrendChart.tsx";
import FlagBreakdown from "./components/FlagBreakdown.tsx";
import RecentScans from "./components/RecentScans.tsx";

export default function DashboardApp() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchDashboardStats()
      .then(setStats)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="flex flex-col items-center gap-4">
          <div className="w-10 h-10 border-3 border-indigo-500/20 border-t-indigo-500 rounded-full animate-spin" />
          <p className="text-sm text-[var(--rm-text-muted)]">Loading dashboard…</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="dashboard-card text-center max-w-md">
          <p className="text-red-400 font-semibold mb-2">Failed to load dashboard</p>
          <p className="text-xs text-[var(--rm-text-muted)]">{error}</p>
          <p className="text-xs text-[var(--rm-text-muted)] mt-2">
            Make sure the FastAPI backend is running on localhost:8000
          </p>
        </div>
      </div>
    );
  }

  if (!stats) return null;

  return (
    <div className="min-h-screen bg-[var(--rm-bg-primary)]">
      {/* Header */}
      <header className="border-b border-white/5 bg-[var(--rm-bg-secondary)]">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center gap-4">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-indigo-500 to-purple-600 flex items-center justify-center text-white font-bold shadow-lg">
            RM
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight">RadarMail Dashboard</h1>
            <p className="text-xs text-[var(--rm-text-muted)]">
              AI-Driven Email Security Analytics
            </p>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <button
              onClick={() => window.open("http://localhost:8000/api/v1/reports/csv", "_blank")}
              className="px-4 py-2 rounded-lg bg-emerald-500/10 text-emerald-400 text-xs font-semibold hover:bg-emerald-500/20 transition-colors"
            >
              📄 Export CSV
            </button>
            <button
              onClick={() => window.open("http://localhost:8000/api/v1/reports/pdf", "_blank")}
              className="px-4 py-2 rounded-lg bg-purple-500/10 text-purple-400 text-xs font-semibold hover:bg-purple-500/20 transition-colors"
            >
              📑 Export PDF
            </button>
            <button
              onClick={() => {
                setLoading(true);
                fetchDashboardStats()
                  .then(setStats)
                  .catch((e) => setError(e.message))
                  .finally(() => setLoading(false));
              }}
              className="px-4 py-2 rounded-lg bg-indigo-500/10 text-indigo-400 text-xs font-semibold hover:bg-indigo-500/20 transition-colors"
            >
              ↻ Refresh
            </button>
          </div>
        </div>
      </header>

      {/* Content */}
      <main className="max-w-7xl mx-auto px-6 py-6 flex flex-col gap-6">
        {/* Summary cards */}
        <StatsCards
          totalScans={stats.total_scans}
          avgScore={stats.avg_score}
          verdictCounts={stats.verdict_counts}
        />

        {/* Charts row */}
        <div className="grid grid-cols-3 gap-6">
          <ScoreDistribution verdictCounts={stats.verdict_counts} />
          <TrendChart data={stats.score_trend} />
          <FlagBreakdown breakdown={stats.flag_breakdown} />
        </div>

        {/* Recent scans table */}
        <RecentScans scans={stats.recent_scans} />
      </main>
    </div>
  );
}
