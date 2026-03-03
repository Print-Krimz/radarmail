"""Quick Phase 11 verification script — PII sanitization."""
import sys
sys.path.insert(0, ".")

from app.services.pii import sanitize_pii

# Phone numbers
assert "[REDACTED_PHONE]" in sanitize_pii("Call me at 555-123-4567")
print("[PASS] Phone numbers masked")

# SSN
assert "[REDACTED_SSN]" in sanitize_pii("My SSN is 123-45-6789")
print("[PASS] SSN masked")

# Credit cards
result_cc = sanitize_pii("Card: 4111-1111-1111-1111")
assert "[REDACTED" in result_cc
print(f"[PASS] Credit card masked: {result_cc}")

# Email addresses (keep domain)
result_email = sanitize_pii("Contact john.doe@example.com for info")
assert "john.doe" not in result_email
assert "example.com" in result_email
print(f"[PASS] Email local part masked, domain kept: {result_email}")

# Normal text unchanged
normal = "The quick brown fox jumps over the lazy dog"
assert sanitize_pii(normal) == normal
print("[PASS] Normal text unchanged")

# Empty input
assert sanitize_pii("") == ""
assert sanitize_pii(None) == ""
print("[PASS] Empty/None input handled")

print("\n" + "=" * 50)
print("ALL PHASE 11 PII TESTS PASSED!")
print("=" * 50)
