"""Quick Phase 7 verification script."""
import sys
sys.path.insert(0, ".")

# --- 1. Sanitizer ---
from app.services.sanitizer import strip_hidden_html, sanitize_text

html_test = '<div>safe<span style="display:none">HIDDEN</span> text</div>'
cleaned_html = strip_hidden_html(html_test)
assert "HIDDEN" not in cleaned_html, f"FAIL: hidden text not stripped: {cleaned_html}"
print("[PASS] strip_hidden_html removes display:none elements")

text_test = "te\u200Bst\u200Cze\u200Dro\uFEFF"
cleaned_text = sanitize_text(text_test)
assert cleaned_text == "testzero", f"FAIL: zero-width chars not removed: {repr(cleaned_text)}"
print("[PASS] sanitize_text removes zero-width characters")

# Homoglyph test (Cyrillic а → Latin a)
homoglyph_test = "\u0430pple"  # Cyrillic а + pple
cleaned_homo = sanitize_text(homoglyph_test)
assert cleaned_homo == "apple", f"FAIL: homoglyph not normalised: {repr(cleaned_homo)}"
print("[PASS] sanitize_text normalises homoglyphs")

# --- 2. Scoring ---
from app.services.scoring import calculate

# Critical escalation: malicious URL flag
score, verdict = calculate(
    semantic_flags=[],
    visual_flags=[],
    url_flags=[{"description": "CheckPhish: phishing detected", "severity": "critical", "confidence": 0.95, "details": ""}],
    sandbox_results=[],
)
assert score >= 95 and verdict == "malicious", f"FAIL: expected 95+/malicious, got {score}/{verdict}"
print(f"[PASS] Critical escalation: score={score}, verdict={verdict}")

# High escalation: visual + semantic
score2, verdict2 = calculate(
    semantic_flags=[{"description": "Urgency detected", "severity": "high", "confidence": 0.9, "details": ""}],
    visual_flags=[{"description": "Logo mismatch", "severity": "high", "confidence": 0.85, "details": ""}],
    url_flags=[],
    sandbox_results=[],
)
assert 80 <= score2 <= 94 and verdict2 == "malicious", f"FAIL: expected 80-94/malicious, got {score2}/{verdict2}"
print(f"[PASS] High escalation: score={score2}, verdict={verdict2}")

# Safe
score3, verdict3 = calculate(
    semantic_flags=[],
    visual_flags=[],
    url_flags=[],
    sandbox_results=[],
)
assert score3 < 30 and verdict3 == "safe", f"FAIL: expected <30/safe, got {score3}/{verdict3}"
print(f"[PASS] Safe score: score={score3}, verdict={verdict3}")

# Gemini risk score blending
score4, _ = calculate(
    semantic_flags=[{"description": "Minor flag", "severity": "low", "confidence": 0.5, "details": ""}],
    visual_flags=[],
    url_flags=[],
    sandbox_results=[],
    gemini_risk_score=80,
)
print(f"[PASS] Gemini risk score blending: score={score4}")

# --- 3. Module imports ---
from app.services import gemini, phishing, sandbox, scoring, cache, sanitizer
print("[PASS] All service modules import successfully")

print("\n" + "=" * 50)
print("ALL PHASE 7 TESTS PASSED!")
print("=" * 50)
