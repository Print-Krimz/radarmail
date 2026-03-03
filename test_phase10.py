"""Quick Phase 10 verification script."""
import sys
sys.path.insert(0, ".")

# --- 1. Trust Service ---
from app.services.trust import (
    _extract_domain,
    _domain_matches,
    check_domain_alignment,
    _is_common_infra_domain,
)

# Domain extraction
assert _extract_domain("test@microsoft.com") == "microsoft.com"
assert _extract_domain("user@mail.google.com") == "mail.google.com"
assert _extract_domain("https://example.com/page") == "example.com"
print("[PASS] _extract_domain works correctly")

# Domain matching
assert _domain_matches("microsoft.com", "microsoft.com") is True
assert _domain_matches("mail.google.com", "google.com") is True
assert _domain_matches("evil.com", "microsoft.com") is False
print("[PASS] _domain_matches works correctly")

# Common infra domains
assert _is_common_infra_domain("cdn.googleapis.com") is True
assert _is_common_infra_domain("evil-site.com") is False
print("[PASS] _is_common_infra_domain works correctly")

# Domain alignment
# Full alignment: sender=@bpi.com.ph, links all to bpi.com.ph
mod1 = check_domain_alignment("user@bpi.com.ph", ["https://bpi.com.ph/login"])
assert mod1 == 0.2, f"FAIL: expected 0.2, got {mod1}"
print(f"[PASS] Full alignment modifier: {mod1}")

# Mismatch: sender=@bpi.com.ph, links to evil.com
mod2 = check_domain_alignment("user@bpi.com.ph", ["https://evil.com/phishing"])
assert mod2 == 1.0, f"FAIL: expected 1.0, got {mod2}"
print(f"[PASS] Mismatch modifier: {mod2}")

# No links: sender=@microsoft.com, no links
mod3 = check_domain_alignment("user@microsoft.com", [])
assert mod3 == 0.2, f"FAIL: expected 0.2, got {mod3}"
print(f"[PASS] No-link alignment modifier: {mod3}")

# Infra domains should not cause mismatch
mod4 = check_domain_alignment("user@google.com", ["https://cdn.googleapis.com/file.js", "https://google.com/page"])
assert mod4 == 0.2, f"FAIL: expected 0.2, got {mod4}"
print(f"[PASS] Infra domain filter: {mod4}")


# --- 2. Scoring with Trust ---
from app.services.scoring import calculate

# Trusted sender, no malicious URLs → trust modifier reduces score
score1, verdict1 = calculate(
    semantic_flags=[{"description": "Urgency detected", "severity": "medium", "confidence": 0.5, "details": ""}],
    visual_flags=[],
    url_flags=[],
    sandbox_results=[],
    sender_trusted=True,
    trust_modifier=0.1,
    domain_alignment_modifier=0.2,
)
assert score1 < 30, f"FAIL: trusted sender should be safe, got score={score1}"
assert verdict1 == "safe", f"FAIL: expected safe, got {verdict1}"
print(f"[PASS] Trusted sender score: {score1}/{verdict1}")

# Untrusted sender with urgency → no trust reduction
score2, verdict2 = calculate(
    semantic_flags=[{"description": "Urgency detected", "severity": "high", "confidence": 0.9, "details": ""}],
    visual_flags=[],
    url_flags=[],
    sandbox_results=[],
    sender_trusted=False,
)
assert score2 >= 10, f"FAIL: untrusted should not get a trust boost, got {score2}"
print(f"[PASS] Untrusted sender score: {score2}/{verdict2}")

# Critical URL → trust NEVER overrides
score3, verdict3 = calculate(
    semantic_flags=[],
    visual_flags=[],
    url_flags=[{"description": "CheckPhish: phishing detected", "severity": "critical", "confidence": 0.95, "details": ""}],
    sandbox_results=[],
    sender_trusted=True,
    trust_modifier=0.1,
    domain_alignment_modifier=0.2,
)
assert score3 >= 95, f"FAIL: trust should not override malicious URLs, got {score3}"
assert verdict3 == "malicious", f"FAIL: expected malicious, got {verdict3}"
print(f"[PASS] Trust does NOT override critical URLs: {score3}/{verdict3}")

# --- 3. New thresholds ---
# Score 35 → safe (was suspicious before)
score4, verdict4 = calculate(
    semantic_flags=[{"description": "Minor flag", "severity": "low", "confidence": 0.3, "details": ""}],
    visual_flags=[],
    url_flags=[],
    sandbox_results=[],
)
assert verdict4 == "safe", f"FAIL: score {score4} should be safe, got {verdict4}"
print(f"[PASS] New threshold: score {score4} → {verdict4}")

# --- 4. Module imports ---
from app.services import trust
from app.models.trusted_domain import TrustedDomain
print("[PASS] All Phase 10 modules import successfully")

print("\n" + "=" * 50)
print("ALL PHASE 10 TESTS PASSED!")
print("=" * 50)
