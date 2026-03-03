/**
 * Dashboard API client — fetches stats from the FastAPI backend.
 */

const API_BASE = "http://localhost:8000";

export interface RecentScan {
  id: number;
  sender: string;
  subject: string;
  threat_risk_score: number;
  verdict: string;
  analyzed_at: string;
}

export interface ScoreTrendPoint {
  date: string;
  avg_score: number;
  count: number;
}

export interface DashboardStats {
  total_scans: number;
  verdict_counts: { safe: number; suspicious: number; malicious: number };
  avg_score: number;
  recent_scans: RecentScan[];
  flag_breakdown: { semantic: number; visual: number; url: number };
  score_trend: ScoreTrendPoint[];
}

export async function fetchDashboardStats(): Promise<DashboardStats> {
  const res = await fetch(`${API_BASE}/api/v1/dashboard/stats`);
  if (!res.ok) throw new Error(`API error ${res.status}`);
  return res.json();
}
