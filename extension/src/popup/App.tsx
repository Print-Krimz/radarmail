import { useEffect, useState } from "react";
import type { ScanResponse, FlagOut } from "../types/messages";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface StoredState {
  status: "idle" | "loading" | "success" | "error";
  result: ScanResponse | null;
  error: string | null;
  lastScanTime: string | null;
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

export default function App() {
  const [state, setState] = useState<StoredState>({
    status: "idle",
    result: null,
    error: null,
    lastScanTime: null,
  });
  const [isEmailView, setIsEmailView] = useState<boolean>(true);

  useEffect(() => {
    // Initial load
    chrome.storage.local.get("radarmail", (data) => {
      if (data.radarmail) setState(data.radarmail as StoredState);
    });

    // Check if we are actually looking at an opened email
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs.length > 0 && tabs[0].url) {
        const url = tabs[0].url;
        // Gmail URLs look like: mail.google.com/mail/u/0/#inbox/18d8a...
        // If it's just #inbox, #sent, etc without an ID, we aren't in an email.
        if (url.includes("mail.google.com")) {
            const isListUrl = url.match(/#(inbox|sent|all|trash|spam|drafts)$/i);
            setIsEmailView(!isListUrl);
        } else {
            setIsEmailView(false)
        }
      }
    });

    // Listen for live state updates from the background worker
    const listener = (changes: { [key: string]: chrome.storage.StorageChange }, areaName: string) => {
      if (areaName === "local" && changes.radarmail?.newValue) {
        setState(changes.radarmail.newValue as StoredState);
      }
    };
    chrome.storage.onChanged.addListener(listener);
    return () => chrome.storage.onChanged.removeListener(listener);
  }, []);

  return (
    <div className="flex flex-col min-h-[480px] p-4 gap-3">
      {/* Header */}
      <header className="flex items-center gap-3">
        <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-indigo-500 to-purple-600 flex items-center justify-center text-white font-bold text-sm shadow-lg">
          RM
        </div>
        <div className="flex-1">
          <h1 className="text-base font-bold tracking-tight">RadarMail</h1>
          <p className="text-[11px] text-[var(--rm-text-muted)]">
            AI-Driven Email Security
          </p>
        </div>
        <button
          onClick={() => chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") })}
          className="px-3 py-1.5 rounded-lg bg-indigo-500/10 text-indigo-400 text-[11px] font-semibold hover:bg-indigo-500/20 transition-colors"
        >
          📊 Dashboard
        </button>
      </header>

      {/* Main content area */}
      <main className="flex-1 flex flex-col gap-3">
        {state.status === "idle" && <IdleView isEmailView={isEmailView} />}
        {state.status === "loading" && <LoadingView />}
        {state.status === "success" && state.result && (
          <ResultView result={state.result} />
        )}
        {state.status === "error" && <ErrorView error={state.error} />}
      </main>

      {/* Footer */}
      <footer className="text-center text-[10px] text-[var(--rm-text-muted)] pt-2 border-t border-white/5">
        {state.lastScanTime && (
          <span>Last scan: {new Date(state.lastScanTime).toLocaleTimeString()}</span>
        )}
      </footer>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Sub-views
// ---------------------------------------------------------------------------

function IdleView({ isEmailView }: { isEmailView: boolean }) {
  return (
    <div className="radar-card flex flex-col items-center justify-center gap-4 py-10">
      <div className={`w-16 h-16 rounded-full ${isEmailView ? 'bg-indigo-500/10' : 'bg-yellow-500/10'} flex items-center justify-center pulse-glow`}>
        {isEmailView ? (
           <svg className="w-8 h-8 text-[var(--rm-accent)]" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M21.75 6.75v10.5a2.25 2.25 0 01-2.25 2.25h-15a2.25 2.25 0 01-2.25-2.25V6.75m19.5 0A2.25 2.25 0 0019.5 4.5h-15a2.25 2.25 0 00-2.25 2.25m19.5 0v.243a2.25 2.25 0 01-1.07 1.916l-7.5 4.615a2.25 2.25 0 01-2.36 0L3.32 8.91a2.25 2.25 0 01-1.07-1.916V6.75" />
           </svg>
        ) : (
           <svg className="w-8 h-8 text-yellow-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
             <path strokeLinecap="round" strokeLinejoin="round" d="M15 15l5-5m0 0l-5-5m5 5H4" />
           </svg>
        )}
      </div>
      <div className="text-center px-4">
        {isEmailView ? (
          <>
            <p className="text-sm font-medium">No active scan</p>
            <p className="text-xs text-[var(--rm-text-muted)] mt-1">
              Open an email in Gmail to automatically scan it
            </p>
          </>
        ) : (
          <>
            <p className="text-sm font-semibold text-yellow-400">Click on an email to scan</p>
            <p className="text-xs text-[var(--rm-text-muted)] mt-2">
              RadarMail needs you to open the email from the list so it can extract the text safely.
            </p>
          </>
        )}
      </div>
    </div>
  );
}

function LoadingView() {
  return (
    <div className="radar-card flex flex-col items-center justify-center gap-5 py-10">
      <div className="radar-spinner" />
      <div className="text-center">
        <p className="text-sm font-semibold">Analyzing email…</p>
        <p className="text-xs text-[var(--rm-text-muted)] mt-1">
          Gemini AI + phishing checks + URL sandbox
        </p>
      </div>
      <div className="flex gap-2 mt-2">
        {["Semantic", "Visual", "URLs", "Sandbox"].map((mod) => (
          <span
            key={mod}
            className="px-2 py-0.5 rounded-md bg-white/5 text-[10px] text-[var(--rm-text-muted)] pulse-glow"
          >
            {mod}
          </span>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Alert Banner
// ---------------------------------------------------------------------------

function AlertBanner({ verdict, score }: { verdict: string; score: number }) {
  const config = {
    safe: {
      bg: "bg-emerald-500/10 border-emerald-500/30",
      icon: "🟢",
      glow: "shadow-emerald-500/10",
      title: "Email appears safe",
      subtitle: "No significant threats detected",
      textColor: "text-emerald-400",
    },
    suspicious: {
      bg: "bg-yellow-500/10 border-yellow-500/30",
      icon: "🟡",
      glow: "shadow-yellow-500/10",
      title: "Suspicious elements detected",
      subtitle: "Review the flagged items below carefully",
      textColor: "text-yellow-400",
      pulse: true,
    },
    malicious: {
      bg: "bg-red-500/10 border-red-500/30",
      icon: "🔴",
      glow: "shadow-red-500/10",
      title: "HIGH RISK — Likely phishing",
      subtitle: "Do NOT click any links or provide personal information",
      textColor: "text-red-400",
      pulse: true,
    },
  }[verdict] ?? {
    bg: "bg-white/5 border-white/10",
    icon: "❓",
    glow: "",
    title: "Scan complete",
    subtitle: `Score: ${score}`,
    textColor: "text-white",
  };

  return (
    <div className={`rounded-xl border px-4 py-3 flex items-center gap-3 shadow-lg ${config.bg} ${config.glow} ${"pulse" in config && config.pulse ? "pulse-glow" : ""}`}>
      <span className="text-xl">{config.icon}</span>
      <div className="flex-1 min-w-0">
        <p className={`text-sm font-bold ${config.textColor}`}>{config.title}</p>
        <p className="text-[11px] text-[var(--rm-text-muted)]">{config.subtitle}</p>
      </div>
      <span className={`text-lg font-extrabold ${config.textColor}`}>{score}</span>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Result view (with alert banner)
// ---------------------------------------------------------------------------

function ResultView({ result }: { result: ScanResponse }) {
  const score = result.threat_risk_score;
  const verdict = result.verdict;

  const verdictColor =
    verdict === "safe"
      ? "var(--rm-safe)"
      : verdict === "suspicious"
      ? "var(--rm-suspicious)"
      : "var(--rm-malicious)";

  const totalFlags =
    result.semantic_flags.length +
    result.visual_flags.length +
    result.url_flags.length;

  return (
    <>
      {/* ★ Active Alert Banner */}
      <AlertBanner verdict={verdict} score={score} />

      {/* Trust note (Phase 10) */}
      {result.trust_note && (
        <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 flex items-center gap-2">
          <span className="text-sm">🛡️</span>
          <p className="text-xs text-emerald-400">{result.trust_note}</p>
        </div>
      )}

      {/* Score card */}
      <div className="radar-card flex items-center gap-5">
        <div
          className="score-ring shrink-0"
          style={{
            "--ring-color": verdictColor,
            "--ring-pct": `${Math.min(score, 100)}%`,
          } as React.CSSProperties}
        >
          <div className="text-center">
            <span className="text-2xl font-bold" style={{ color: verdictColor }}>
              {score}
            </span>
            <p className="text-[10px] text-[var(--rm-text-muted)]">/ 100</p>
          </div>
        </div>
        <div>
          <p className="text-lg font-bold capitalize" style={{ color: verdictColor }}>
            {verdict}
          </p>
          <p className="text-xs text-[var(--rm-text-muted)] mt-1">
            {totalFlags} threat flag{totalFlags !== 1 ? "s" : ""} detected
          </p>
          <p className="text-xs text-[var(--rm-text-muted)]">
            {result.sandbox_results.length} URL{result.sandbox_results.length !== 1 ? "s" : ""}{" "}
            sandboxed
          </p>
        </div>
      </div>

      {/* Flag breakdown */}
      <div className="radar-card">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--rm-text-muted)] mb-3">
          Threat Breakdown
        </h3>
        <div className="flex flex-col gap-2">
          <FlagRow label="Semantic" flags={result.semantic_flags} icon="🧠" />
          <FlagRow label="Visual" flags={result.visual_flags} icon="👁" />
          <FlagRow label="URL / Phishing" flags={result.url_flags} icon="🔗" />
        </div>
      </div>

      {/* XAI: Explainable flag detail cards */}
      {totalFlags > 0 && (
        <div className="radar-card">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--rm-text-muted)] mb-3">
            AI Analysis Details
          </h3>
          <div className="flex flex-col gap-2 max-h-[200px] overflow-y-auto pr-1">
            {[...result.semantic_flags, ...result.visual_flags, ...result.url_flags]
              .slice(0, 8)
              .map((flag, i) => (
                <FlagDetailCard key={i} flag={flag} />
              ))}
          </div>
        </div>
      )}
    </>
  );
}

function FlagRow({
  label,
  flags,
  icon,
}: {
  label: string;
  flags: FlagOut[];
  icon: string;
}) {
  const count = flags.length;
  const maxSev = flags.reduce((max, f) => {
    const order = { critical: 4, high: 3, medium: 2, low: 1 };
    const fOrder = order[f.severity as keyof typeof order] ?? 0;
    return fOrder > max ? fOrder : max;
  }, 0);
  const barColor =
    maxSev >= 4
      ? "bg-red-400/60"
      : maxSev >= 3
      ? "bg-orange-400/60"
      : maxSev >= 2
      ? "bg-yellow-400/60"
      : count > 0
      ? "bg-green-400/60"
      : "bg-white/10";

  return (
    <div className="flex items-center gap-3">
      <span className="text-sm">{icon}</span>
      <span className="text-xs font-medium w-24">{label}</span>
      <div className="flex-1 h-2 rounded-full bg-white/5 overflow-hidden">
        <div
          className={`h-full rounded-full transition-all ${barColor}`}
          style={{ width: `${Math.min(count * 25, 100)}%` }}
        />
      </div>
      <span className="text-xs text-[var(--rm-text-muted)] w-6 text-right">
        {count}
      </span>
    </div>
  );
}

// ---------------------------------------------------------------------------
// XAI Flag Detail Card
// ---------------------------------------------------------------------------

function FlagDetailCard({ flag }: { flag: FlagOut }) {
  const severityColors: Record<string, string> = {
    critical: "border-l-red-500 bg-red-500/5",
    high: "border-l-orange-500 bg-orange-500/5",
    medium: "border-l-yellow-500 bg-yellow-500/5",
    low: "border-l-green-500 bg-green-500/5",
  };

  const borderClass = severityColors[flag.severity] ?? "border-l-white/20 bg-white/5";
  const descLower = (flag.description ?? "").toLowerCase();
  const detailsLower = (flag.details ?? "").toLowerCase();
  const combined = `${descLower} ${detailsLower}`;

  // XAI: highlight urgency/manipulation flags
  const isUrgency = /urgency|manipulation|pressure|impersonat|secrecy|fear/i.test(combined);
  // XAI: highlight logo/brand mismatch
  const isLogoMismatch = /logo.*mismatch|brand.*mismatch|visual.*spoof/i.test(combined);

  return (
    <div className={`rounded-lg border-l-[3px] ${borderClass} px-3 py-2`}>
      <div className="flex items-center gap-2 mb-1">
        <span className={`flag-badge flag-badge--${flag.severity} shrink-0 text-[10px]`}>
          {flag.severity}
        </span>
        <p className="text-xs font-semibold leading-tight">{flag.description}</p>
      </div>
      {flag.details && (
        <p className="text-[11px] text-[var(--rm-text-muted)] leading-snug ml-0.5">
          {flag.details}
        </p>
      )}
      {isUrgency && (
        <div className="mt-1.5 rounded bg-yellow-500/10 border border-yellow-500/20 px-2 py-1">
          <p className="text-[10px] text-yellow-400 font-semibold">
            ⚠ Psychological manipulation detected — this flag indicates urgency or fear tactics
          </p>
        </div>
      )}
      {isLogoMismatch && (
        <div className="mt-1.5 rounded bg-red-500/10 border border-red-500/20 px-2 py-1">
          <p className="text-[10px] text-red-400 font-semibold">
            🎨 Visual brand mismatch — logo or branding does not match sender domain
          </p>
        </div>
      )}
    </div>
  );
}

function ErrorView({ error }: { error: string | null }) {
  // Log the technical error for debugging, but don't show it to the user
  if (error) console.error("[RadarMail] Scan error details:", error);

  // Determine a friendly message based on the error type
  let friendlyMessage = "Something went wrong during the scan. Please try again.";
  if (error?.includes("Failed to fetch") || error?.includes("NetworkError")) {
    friendlyMessage = "Could not connect to the RadarMail server. Please make sure the backend is running.";
  } else if (error?.includes("API error 4")) {
    friendlyMessage = "The server could not process this email. It may have an unsupported format.";
  } else if (error?.includes("API error 5")) {
    friendlyMessage = "The server encountered an internal error. Please try again in a moment.";
  }

  return (
    <div className="radar-card flex flex-col items-center gap-4 py-8">
      <div className="w-12 h-12 rounded-full bg-red-500/10 flex items-center justify-center">
        <svg className="w-6 h-6 text-red-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m9-.75a9 9 0 11-18 0 9 9 0 0118 0zm-9 3.75h.008v.008H12v-.008z" />
        </svg>
      </div>
      <div className="text-center">
        <p className="text-sm font-semibold text-red-400">Scan Failed</p>
        <p className="text-xs text-[var(--rm-text-muted)] mt-1 max-w-[280px]">
          {friendlyMessage}
        </p>
        <p className="text-[10px] text-[var(--rm-text-muted)] mt-2">
          Make sure the FastAPI backend is running on localhost:8000
        </p>
        {error && (
          <div className="mt-4 p-2 bg-black/40 rounded border border-red-500/30 w-full text-left overflow-x-auto">
            <p className="text-[9px] font-mono text-red-300 whitespace-pre-wrap">
              {error}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
