"""Quick Phase 11 VT verification script — scoring consensus overrides."""
import sys
sys.path.insert(0, ".")

from app.services.scoring import calculate

# --- 1. VT Malicious Override: >= 2 vendors → auto 95+ ---
score1, verdict1 = calculate(
    semantic_flags=[],
    visual_flags=[],
    url_flags=[{
        "description": "VirusTotal: 5 vendors flagged malicious",
        "severity": "critical",
        "confidence": 0.75,
        "details": "URL: https://evil.com — 5 malicious",
        "vt_malicious_count": 5,
        "vt_harmless_count": 20,
    }],
    sandbox_results=[],
)
assert score1 >= 95, f"FAIL: VT critical should auto-95+, got {score1}"
assert verdict1 == "malicious", f"FAIL: expected malicious, got {verdict1}"
print(f"[PASS] VT malicious override: {score1}/{verdict1}")

# --- 2. VT Safe Override: harmless > 50, malicious == 0 → 0.3x ---
score2, verdict2 = calculate(
    semantic_flags=[
        {"description": "Urgency detected", "severity": "high", "confidence": 0.9, "details": ""},
    ],
    visual_flags=[],
    url_flags=[{
        "description": "VirusTotal: clean (65 vendors)",
        "severity": "low",
        "confidence": 0.3,
        "details": "URL: https://safe.com — 65 harmless",
        "vt_malicious_count": 0,
        "vt_harmless_count": 65,
    }],
    sandbox_results=[],
)
assert score2 < 40, f"FAIL: VT safe override should reduce score, got {score2}"
assert verdict2 == "safe", f"FAIL: expected safe, got {verdict2}"
print(f"[PASS] VT safe override: {score2}/{verdict2}")

# --- 3. VT + Trust combined: trusted sender + VT safe → very low ---
score3, verdict3 = calculate(
    semantic_flags=[
        {"description": "Urgency detected", "severity": "medium", "confidence": 0.6, "details": ""},
    ],
    visual_flags=[],
    url_flags=[{
        "description": "VirusTotal: clean (70 vendors)",
        "severity": "low",
        "confidence": 0.3,
        "details": "",
        "vt_malicious_count": 0,
        "vt_harmless_count": 70,
    }],
    sandbox_results=[],
    sender_trusted=True,
    trust_modifier=0.1,
    domain_alignment_modifier=0.2,
)
assert score3 < 10, f"FAIL: VT safe + trust should be very low, got {score3}"
assert verdict3 == "safe", f"FAIL: expected safe, got {verdict3}"
print(f"[PASS] VT safe + trust: {score3}/{verdict3}")

# --- 4. No VT data → existing scoring works normally ---
score4, verdict4 = calculate(
    semantic_flags=[
        {"description": "Urgency", "severity": "high", "confidence": 0.8, "details": ""},
    ],
    visual_flags=[],
    url_flags=[
        {"description": "Suspicious TLD", "severity": "medium", "confidence": 0.7, "details": ""},
    ],
    sandbox_results=[],
)
assert score4 > 10, f"FAIL: normal scoring should produce a score, got {score4}"
print(f"[PASS] No VT data, normal scoring: {score4}/{verdict4}")

# --- 5. VT 1 malicious → high but not critical ---
score5, verdict5 = calculate(
    semantic_flags=[],
    visual_flags=[],
    url_flags=[{
        "description": "CheckPhish: clean",
        "severity": "low",
        "confidence": 0.1,
        "details": "",
    }, {
        "description": "VirusTotal: 1 vendor flagged malicious",
        "severity": "high",
        "confidence": 0.6,
        "details": "",
        "vt_malicious_count": 1,
        "vt_harmless_count": 40,
    }],
    sandbox_results=[],
)
assert score5 < 95, f"FAIL: 1 VT vendor should NOT trigger critical, got {score5}"
print(f"[PASS] VT 1 malicious (not critical): {score5}/{verdict5}")

# --- 6. Module imports ---
from app.services.virustotal import scan_url, scan_urls_batch
from app.models.flags import URLFlag
assert hasattr(URLFlag, "vt_malicious_count")
assert hasattr(URLFlag, "vt_harmless_count")
print("[PASS] All Phase 11 VT modules import and schema verified")

print("\n" + "=" * 50)
print("ALL PHASE 11 VT TESTS PASSED!")
print("=" * 50)
