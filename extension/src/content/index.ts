/**
 * RadarMail Content Script
 * ────────────────────────
 * Injected into Gmail. Extracts email data from the DOM and sends
 * it to the background service worker for analysis.
 *
 * Gmail DOM selectors (as of 2024-2025):
 *   - Email body:    .a3s.aiL
 *   - Subject line:  h2.hP
 *   - Sender:        span.gO [email], span.go (name)
 */

import type { ScanEmailPayload, ScanEmailMessage } from "../types/messages";

// ---------------------------------------------------------------------------
// Shadow DOM Scanning Overlay System
// ---------------------------------------------------------------------------

type ScanState = "scanning" | "safe" | "suspicious" | "malicious" | "error";

const OVERLAY_STYLES = `
  :host {
    all: initial;
    display: block;
    position: absolute;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    z-index: 99999;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }

  /* ── Tinted overlay ─────────────────────────────────── */
  .scan-overlay {
    position: absolute;
    inset: 0;
    border-radius: 8px;
    transition: background 0.6s ease, opacity 0.5s ease;
    opacity: 1;
  }
  .scan-overlay[data-state="scanning"]   { background: rgba(0, 120, 255, 0.04); }
  .scan-overlay[data-state="safe"]       { background: rgba(16, 185, 129, 0.06); }
  .scan-overlay[data-state="suspicious"] { background: rgba(234, 179, 8, 0.06); }
  .scan-overlay[data-state="malicious"]  { background: rgba(239, 68, 68, 0.06); }
  .scan-overlay[data-state="error"]      { background: transparent; }
  .scan-overlay.fade-out                 { opacity: 0; }

  /* ── Laser sweep line ───────────────────────────────── */
  .sweep-line {
    position: absolute;
    left: 0;
    width: 100%;
    height: 2px;
    border-radius: 1px;
    pointer-events: none;
    opacity: 0;
  }
  .sweep-line[data-state="scanning"] {
    background: linear-gradient(90deg, transparent 0%, #00d4ff 20%, #00d4ff 80%, transparent 100%);
    box-shadow: 0 0 12px 3px rgba(0, 212, 255, 0.5), 0 0 30px 5px rgba(0, 212, 255, 0.2);
    animation: scanning-sweep 2.5s ease-in-out infinite;
  }
  .sweep-line[data-state="safe"] {
    background: linear-gradient(90deg, transparent 0%, #10b981 20%, #10b981 80%, transparent 100%);
    box-shadow: 0 0 12px 3px rgba(16, 185, 129, 0.5);
    animation: flash-sweep 0.8s ease-out forwards;
  }
  .sweep-line[data-state="suspicious"] {
    background: linear-gradient(90deg, transparent 0%, #eab308 20%, #eab308 80%, transparent 100%);
    box-shadow: 0 0 12px 3px rgba(234, 179, 8, 0.5);
    animation: flash-sweep 0.8s ease-out forwards;
  }
  .sweep-line[data-state="malicious"] {
    background: linear-gradient(90deg, transparent 0%, #ef4444 20%, #ef4444 80%, transparent 100%);
    box-shadow: 0 0 12px 3px rgba(239, 68, 68, 0.5);
    animation: flash-sweep 0.8s ease-out forwards;
  }
  .sweep-line[data-state="error"] {
    animation: none;
    opacity: 0;
  }

  /* ── Badge pill ─────────────────────────────────────── */
  .scan-badge {
    position: absolute;
    top: 8px;
    right: 8px;
    padding: 6px 14px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.3px;
    white-space: nowrap;
    pointer-events: auto;
    cursor: default;
    transition: all 0.4s ease;
    opacity: 0;
    transform: translateY(-8px);
    animation: badge-in 0.4s 0.2s ease forwards;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .scan-badge[data-state="scanning"] {
    background: rgba(0, 20, 50, 0.85);
    color: #00d4ff;
    border: 1px solid rgba(0, 212, 255, 0.3);
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.2), 0 0 20px rgba(0, 212, 255, 0.1);
  }
  .scan-badge[data-state="safe"] {
    background: rgba(5, 46, 22, 0.9);
    color: #34d399;
    border: 1px solid rgba(52, 211, 153, 0.3);
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.2);
  }
  .scan-badge[data-state="suspicious"] {
    background: rgba(60, 40, 0, 0.9);
    color: #fbbf24;
    border: 1px solid rgba(251, 191, 36, 0.3);
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.2);
  }
  .scan-badge[data-state="malicious"] {
    background: rgba(60, 10, 10, 0.9);
    color: #f87171;
    border: 1px solid rgba(248, 113, 113, 0.3);
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.2);
  }
  .scan-badge[data-state="error"] {
    background: rgba(30, 30, 30, 0.85);
    color: #9ca3af;
    border: 1px solid rgba(156, 163, 175, 0.3);
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.2);
  }
  .scan-badge.fade-out {
    opacity: 0 !important;
    transform: translateY(-8px) !important;
  }

  /* Spinner dot for scanning state */
  .scan-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: #00d4ff;
    animation: pulse-dot 1s ease-in-out infinite;
  }

  /* ── Keyframes ──────────────────────────────────────── */
  @keyframes scanning-sweep {
    0%   { top: 0%; opacity: 0; }
    5%   { opacity: 1; }
    90%  { opacity: 1; }
    100% { top: 98%; opacity: 0; }
  }

  @keyframes flash-sweep {
    0%   { top: 0%; opacity: 1; height: 3px; }
    50%  { opacity: 0.8; height: 4px; }
    100% { top: 100%; opacity: 0; height: 2px; }
  }

  @keyframes badge-in {
    to { opacity: 1; transform: translateY(0); }
  }

  @keyframes pulse-dot {
    0%, 100% { opacity: 0.4; transform: scale(0.8); }
    50%      { opacity: 1; transform: scale(1.2); }
  }
`;

let overlayHost: HTMLElement | null = null;
let shadowRoot: ShadowRoot | null = null;
let overlayEl: HTMLDivElement | null = null;
let sweepEl: HTMLDivElement | null = null;
let badgeEl: HTMLDivElement | null = null;
let autoDismissTimer: number | null = null;
let positionRAF: number | null = null;

function getEmailBodyElement(): HTMLElement | null {
  return document.querySelector<HTMLElement>(".a3s.aiL");
}

function createScanOverlay(): void {
  const emailBody = getEmailBodyElement();
  if (!emailBody) return;

  // Clean up any existing overlay
  removeScanOverlay();

  // Ensure the email body parent is positioned
  const parent = emailBody.parentElement;
  if (parent) {
    const parentPos = getComputedStyle(parent).position;
    if (parentPos === "static") {
      parent.style.position = "relative";
    }
  }

  // Create Shadow DOM host
  overlayHost = document.createElement("div");
  overlayHost.id = "radarmail-scan-host";
  overlayHost.style.cssText = "position:absolute;top:0;left:0;width:100%;height:100%;pointer-events:none;z-index:99999;";

  // Attach closed shadow root for complete CSS isolation
  shadowRoot = overlayHost.attachShadow({ mode: "closed" });

  // Inject styles
  const styleEl = document.createElement("style");
  styleEl.textContent = OVERLAY_STYLES;
  shadowRoot.appendChild(styleEl);

  // Create overlay container
  overlayEl = document.createElement("div");
  overlayEl.className = "scan-overlay";
  overlayEl.setAttribute("data-state", "scanning");
  shadowRoot.appendChild(overlayEl);

  // Create sweep line
  sweepEl = document.createElement("div");
  sweepEl.className = "sweep-line";
  sweepEl.setAttribute("data-state", "scanning");
  shadowRoot.appendChild(sweepEl);

  // Create badge
  badgeEl = document.createElement("div");
  badgeEl.className = "scan-badge";
  badgeEl.setAttribute("data-state", "scanning");
  badgeEl.innerHTML = `<span class="scan-dot"></span> RadarMail: Scanning...`;
  shadowRoot.appendChild(badgeEl);

  // Insert into the email body's parent
  if (parent) {
    parent.appendChild(overlayHost);
  } else {
    emailBody.appendChild(overlayHost);
  }

  // Keep overlay sized to the email body
  updateOverlayPosition();
}

function updateOverlayPosition(): void {
  if (!overlayHost) return;
  const emailBody = getEmailBodyElement();
  if (!emailBody || !overlayHost.parentElement) return;

  const bodyRect = emailBody.getBoundingClientRect();

  overlayHost.style.top = `${emailBody.offsetTop}px`;
  overlayHost.style.left = `${emailBody.offsetLeft}px`;
  overlayHost.style.width = `${bodyRect.width}px`;
  overlayHost.style.height = `${bodyRect.height}px`;

  positionRAF = requestAnimationFrame(updateOverlayPosition);
}

function updateScanState(state: ScanState, score?: number): void {
  if (!overlayEl || !sweepEl || !badgeEl) return;

  if (autoDismissTimer) {
    clearTimeout(autoDismissTimer);
    autoDismissTimer = null;
  }

  overlayEl.setAttribute("data-state", state);
  sweepEl.setAttribute("data-state", state);
  badgeEl.setAttribute("data-state", state);

  // Update badge text
  switch (state) {
    case "scanning":
      badgeEl.innerHTML = `<span class="scan-dot"></span> RadarMail: Scanning...`;
      break;
    case "safe":
      badgeEl.innerHTML = `✓ RadarMail: Safe`;
      // Auto-dismiss after 3 seconds
      autoDismissTimer = window.setTimeout(() => {
        if (overlayEl) overlayEl.classList.add("fade-out");
        if (badgeEl) badgeEl.classList.add("fade-out");
        setTimeout(() => removeScanOverlay(), 500);
      }, 3000);
      break;
    case "suspicious":
      badgeEl.innerHTML = `⚠ Suspicious — Score: ${score ?? "?"}/100`;
      break;
    case "malicious":
      badgeEl.innerHTML = `🚨 Threat Detected — Score: ${score ?? "?"}/100`;
      break;
    case "error":
      badgeEl.innerHTML = `✕ Scan Failed`;
      // Auto-dismiss after 3 seconds
      autoDismissTimer = window.setTimeout(() => {
        if (overlayEl) overlayEl.classList.add("fade-out");
        if (badgeEl) badgeEl.classList.add("fade-out");
        setTimeout(() => removeScanOverlay(), 500);
      }, 3000);
      break;
  }
}

function removeScanOverlay(): void {
  if (autoDismissTimer) {
    clearTimeout(autoDismissTimer);
    autoDismissTimer = null;
  }
  if (positionRAF) {
    cancelAnimationFrame(positionRAF);
    positionRAF = null;
  }
  if (overlayHost) {
    overlayHost.remove();
    overlayHost = null;
    shadowRoot = null;
    overlayEl = null;
    sweepEl = null;
    badgeEl = null;
  }
}

// ---------------------------------------------------------------------------
// DOM selectors (Gmail)
// ---------------------------------------------------------------------------

// Resilient fallback selector chains
const BODY_SELECTORS = [
  ".a3s.aiL",                            // Gmail primary
  "[role='main'] [role='listitem'] div",  // Gmail structural
  "div[data-message-id]",                // Gmail data attribute
  ".ii.gt",                              // Gmail alternate class
  "[role='article']",                    // Outlook / generic
];

const SUBJECT_SELECTORS = [
  "h2.hP",                              // Gmail primary
  "h2[data-thread-perm-id]",            // Gmail alternate
  "[role='main'] h2",                   // structural fallback
];

const SENDER_SELECTORS = [
  "span.gD",                            // Gmail primary
  "[email]",                            // any element with email attr
  "span[data-hovercard-id]",           // Gmail alternate
];

// ---------------------------------------------------------------------------
// Safe DOM query — never throws
// ---------------------------------------------------------------------------

function safeQuery<T extends Element>(selectors: string[]): T | null {
  for (const sel of selectors) {
    try {
      const el = document.querySelector<T>(sel);
      if (el) return el;
    } catch {
      // Invalid selector or DOM error — skip silently
    }
  }
  return null;
}

function safeQueryAll<T extends Element>(selectors: string[]): T[] {
  for (const sel of selectors) {
    try {
      const els = document.querySelectorAll<T>(sel);
      if (els.length > 0) return Array.from(els);
    } catch {
      // skip
    }
  }
  return [];
}

// ---------------------------------------------------------------------------
// Extraction helpers (resilient)
// ---------------------------------------------------------------------------

function getEmailSubject(): string {
  const el = safeQuery<HTMLElement>(SUBJECT_SELECTORS);
  return el?.textContent?.trim() ?? "Unknown Subject";
}

function getEmailSender(): string {
  const el = safeQuery<HTMLElement>(SENDER_SELECTORS);
  if (el) {
    return el.getAttribute("email") ?? el.textContent?.trim() ?? "unknown@sender";
  }
  return "unknown@sender";
}

function getEmailBodyText(): string {
  const el = safeQuery<HTMLElement>(BODY_SELECTORS);
  return el?.textContent?.trim() ?? "";
}

function getEmailBodyHTML(): string | null {
  const el = safeQuery<HTMLElement>(BODY_SELECTORS);
  return el?.innerHTML ?? null;
}

async function getEmailImages(): Promise<string[]> {
  // Try to find images inside the email body
  const bodyEl = safeQuery<HTMLElement>(BODY_SELECTORS);
  const imgs = bodyEl
    ? bodyEl.querySelectorAll<HTMLImageElement>("img")
    : safeQueryAll<HTMLImageElement>(BODY_SELECTORS.map(s => `${s} img`));

  const base64Images: string[] = [];

  for (const img of imgs) {
    // Skip tiny tracking pixels
    if (img.naturalWidth < 20 || img.naturalHeight < 20) continue;

    try {
      const canvas = document.createElement("canvas");
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.drawImage(img, 0, 0);
        const dataUrl = canvas.toDataURL("image/png");
        const b64 = dataUrl.split(",")[1];
        if (b64) base64Images.push(b64);
      }
    } catch {
      console.debug("[RadarMail] Skipped cross-origin image:", img.src);
    }
  }

  return base64Images;
}

// ---------------------------------------------------------------------------
// Main extraction + send (MV3 lifecycle-safe)
// ---------------------------------------------------------------------------

async function extractAndSend(): Promise<void> {
  const bodyText = getEmailBodyText();
  if (!bodyText) {
    console.debug("[RadarMail] No email body found — skipping extraction.");
    return;
  }

  console.log("[RadarMail] Extracting email data...");

  const images = await getEmailImages();

  const payload: ScanEmailPayload = {
    email_subject: getEmailSubject(),
    email_sender: getEmailSender(),
    email_body_text: bodyText,
    email_body_html: getEmailBodyHTML(),
    images,
    user_id: null,
  };

  console.log("[RadarMail] Payload ready:", {
    subject: payload.email_subject,
    sender: payload.email_sender,
    bodyLength: payload.email_body_text.length,
    imageCount: payload.images.length,
  });

  // Show overlay immediately
  createScanOverlay();

  // Fire-and-forget: send to background, don't depend on sendResponse
  const message: ScanEmailMessage = {
    type: "SCAN_EMAIL",
    payload,
  };

  chrome.runtime.sendMessage(message, () => {
    // Just acknowledge — overlay updates come via storage listener
    if (chrome.runtime.lastError) {
      console.error("[RadarMail] Message send error:", chrome.runtime.lastError.message);
      updateScanState("error");
    }
  });
}

// ---------------------------------------------------------------------------
// Storage change listener — decoupled from service worker lifetime
// ---------------------------------------------------------------------------

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local" || !changes.radarmail?.newValue) return;

  const state = changes.radarmail.newValue as {
    status: string;
    result?: { verdict: string; threat_risk_score: number } | null;
  };

  if (state.status === "success" && state.result) {
    const verdict = state.result.verdict as ScanState;
    updateScanState(verdict, state.result.threat_risk_score);
  } else if (state.status === "error") {
    updateScanState("error");
  }
  // "loading" state is already handled by createScanOverlay()
});

// ---------------------------------------------------------------------------
// MutationObserver — watch for Gmail SPA navigation
// ---------------------------------------------------------------------------

let lastObservedURL = "";

function onDOMMutation(): void {
  const currentURL = window.location.href;
  if (currentURL === lastObservedURL) return;
  lastObservedURL = currentURL;

  // Clear popup state instantly on any navigation so old data doesn't persist
  chrome.runtime.sendMessage({ type: "CLEAR_STATE" }, () => {
    if (chrome.runtime.lastError) {
       console.debug("Background script not ready yet.");
    }
  });

  // Always remove the overlay when navigating to a new page or back to inbox
  removeScanOverlay();

  // Gmail email view URLs contain a message ID hash
  if (
    currentURL.includes("#inbox/") || 
    currentURL.includes("#sent/") || 
    currentURL.includes("#all/") ||
    currentURL.includes("#trash/") ||
    currentURL.includes("#spam/")
  ) {
    // Delay slightly to let Gmail render the new email content into the DOM
    setTimeout(() => extractAndSend(), 1500);
  }
}

const observer = new MutationObserver(onDOMMutation);
observer.observe(document.body, { childList: true, subtree: true });

// Also try an initial extraction in case we loaded directly into an email
setTimeout(() => extractAndSend(), 2000);

console.log("[RadarMail] Content script loaded — watching for email navigation.");
