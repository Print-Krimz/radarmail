import asyncio
import time
import httpx
import json

API_URL = "http://localhost:8000/api/v1/scan"

# A dummy email payload that will hash to the same value
payload_a = {
    "email_sender": "test@example.com",
    "email_subject": "Urgent Action Required",
    "email_body_text": "Please verify your account immediately at https://fake-verify.com.",
    "email_body_html": "<p>Please verify your account immediately at <a href='https://fake-verify.com'>https://fake-verify.com</a>.</p>",
    "images": [],
    "user_id": None
}

# A slightly different payload that should produce a cache miss
payload_b = {
    "email_sender": "test@example.com",
    "email_subject": "Urgent Action Required - UPDATE",
    "email_body_text": "Please verify your account immediately at https://fake-verify2.com.",
    "email_body_html": "<p>Please verify your account immediately at <a href='https://fake-verify2.com'>https://fake-verify2.com</a>.</p>",
    "images": [],
    "user_id": None
}

async def test_duplicate_email():
    print("--- 1. Testing Duplicate Email (Cache Miss then Hit) ---")
    async with httpx.AsyncClient(timeout=60.0) as client:
        # First request (expect MISS, full analysis)
        print("Sending Request 1 (should take a few seconds)...")
        start = time.time()
        resp1 = await client.post(API_URL, json=payload_a)
        resp1.raise_for_status()
        time1 = time.time() - start
        assert resp1.status_code == 201
        print(f"Request 1 completed in {time1:.2f}s. Score: {resp1.json()['threat_risk_score']}")
        
        # Immediate second request (expect HIT, instant)
        print("\nSending Request 2 with IDENTICAL payload (should be instant)...")
        start = time.time()
        resp2 = await client.post(API_URL, json=payload_a)
        resp2.raise_for_status()
        time2 = time.time() - start
        assert resp2.status_code == 201
        print(f"Request 2 completed in {time2:.2f}s. Score: {resp2.json()['threat_risk_score']}")
        
        if time2 < (time1 / 2):
            print("✅ Duplicate Email test PASSED - Cache Hit was significantly faster.")
        else:
            print("❌ Validation Failed - Request 2 wasn't faster.")

async def test_hash_collision():
    print("\n--- 2. Testing Hash Collision (Different Content) ---")
    async with httpx.AsyncClient(timeout=60.0) as client:
        print("Sending Request 3 with MODIFIED payload (should take a few seconds)...")
        start = time.time()
        resp3 = await client.post(API_URL, json=payload_b)
        resp3.raise_for_status()
        time3 = time.time() - start
        print(f"Request 3 completed in {time3:.2f}s. Score: {resp3.json()['threat_risk_score']}")
        if time3 > 1.0:
             print("✅ Hash Collision test PASSED - Different payload triggered full analysis.")
        else:
             print("❌ Validation Failed - Request 3 was served from cache erroneously.")

if __name__ == "__main__":
    asyncio.run(test_duplicate_email())
    asyncio.run(test_hash_collision())
