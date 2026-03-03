/**
 * RadarMail Background Service Worker
 * ────────────────────────────────────
 * Receives email payloads from the content script, POSTs them to the
 * FastAPI backend, and stores results for the popup to display.
 */

import type {
  ExtensionMessage,
  ScanEmailPayload,
  ScanResponse,
} from "../types/messages";

const API_BASE = "http://localhost:8000";

// ---------------------------------------------------------------------------
// State management via chrome.storage.local
// ---------------------------------------------------------------------------

interface StoredState {
  status: "idle" | "loading" | "success" | "error";
  result: ScanResponse | null;
  error: string | null;
  lastScanTime: string | null;
}

const DEFAULT_STATE: StoredState = {
  status: "idle",
  result: null,
  error: null,
  lastScanTime: null,
};

async function setState(partial: Partial<StoredState>): Promise<void> {
  const current = await getState();
  const updated = { ...current, ...partial };
  await chrome.storage.local.set({ radarmail: updated });
}

async function getState(): Promise<StoredState> {
  const data = await chrome.storage.local.get("radarmail");
  return (data.radarmail as StoredState) ?? { ...DEFAULT_STATE };
}

// ---------------------------------------------------------------------------
// API call
// ---------------------------------------------------------------------------

async function scanEmail(payload: ScanEmailPayload): Promise<ScanResponse> {
  const response = await fetch(`${API_BASE}/api/v1/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`API error ${response.status}: ${text}`);
  }

  return response.json();
}

// ---------------------------------------------------------------------------
// Message handler
// ---------------------------------------------------------------------------

chrome.runtime.onMessage.addListener(
  (message: ExtensionMessage, _sender, sendResponse) => {
    if (message.type === "SCAN_EMAIL") {
      console.log("[RadarMail BG] Received scan request:", message.payload.email_subject);

      // Immediately set loading state in storage
      setState({ status: "loading", result: null, error: null });

      // Await API call so service worker stays alive
      scanEmail(message.payload)
        .then(async (result) => {
          console.log("[RadarMail BG] Scan complete:", result.verdict, result.threat_risk_score);
          await setState({
            status: "success",
            result,
            error: null,
            lastScanTime: new Date().toISOString(),
          });
          sendResponse({ acknowledged: true });
        })
        .catch(async (err) => {
          const errorMsg = err instanceof Error ? err.message : String(err);
          console.error("[RadarMail BG] Scan failed:", errorMsg);
          await setState({
            status: "error",
            result: null,
            error: errorMsg,
          });
          sendResponse({ acknowledged: false, error: errorMsg });
        });

      return true;
    }

    if (message.type === "GET_SCAN_RESULT") {
      getState().then((state) => {
        sendResponse(state);
      });
      return true;
    }

    if (message.type === "CLEAR_STATE") {
      setState(DEFAULT_STATE);
      sendResponse({ success: true });
      return true;
    }

    return false;
  }
);

console.log("[RadarMail BG] Service worker started.");
