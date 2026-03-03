/**
 * Shared message types for communication between
 * content script ↔ background worker ↔ popup.
 */

export interface ScanEmailPayload {
  email_subject: string;
  email_sender: string;
  email_body_text: string;
  email_body_html: string | null;
  images: string[];        // base64-encoded
  user_id: number | null;
}

export interface FlagOut {
  id: number | null;
  description: string;
  severity: string;
  confidence: number;
  details: string | null;
  flagged_at: string | null;
}

export interface SandboxResult {
  url: string;
  final_url: string;
  redirect_chain: string[];
  redirect_count: number;
  page_title: string | null;
  status_code: number | null;
  screenshot_b64: string | null;
  error: string | null;
}

export interface ScanResponse {
  analysis_id: number;
  threat_risk_score: number;
  verdict: string;
  trust_note: string | null;
  semantic_flags: FlagOut[];
  visual_flags: FlagOut[];
  url_flags: FlagOut[];
  sandbox_results: SandboxResult[];
}

// --- Chrome message protocol ---

export type MessageType =
  | "SCAN_EMAIL"
  | "GET_SCAN_RESULT"
  | "SCAN_RESULT"
  | "SCAN_ERROR"
  | "SCAN_STARTED";

export interface ScanEmailMessage {
  type: "SCAN_EMAIL";
  payload: ScanEmailPayload;
}

export interface GetScanResultMessage {
  type: "GET_SCAN_RESULT";
}

export interface ScanResultMessage {
  type: "SCAN_RESULT";
  payload: ScanResponse;
}

export interface ScanErrorMessage {
  type: "SCAN_ERROR";
  error: string;
}

export interface ScanStartedMessage {
  type: "SCAN_STARTED";
}

export interface ClearStateMessage {
  type: "CLEAR_STATE";
}

export type ExtensionMessage =
  | ScanEmailMessage
  | GetScanResultMessage
  | ScanResultMessage
  | ScanErrorMessage
  | ScanStartedMessage
  | ClearStateMessage;
