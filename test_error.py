import asyncio
import httpx

API_URL = "http://localhost:8000/api/v1/scan"

# A dummy email payload that will hash to the same value
payload = {
    "email_sender": "test@example.com",
    "email_subject": "Urgent Action Required",
    "email_body_text": "Please verify your account immediately at https://fake-verify.com.",
    "email_body_html": "<p>Please verify your account immediately at <a href='https://fake-verify.com'>https://fake-verify.com</a>.</p>",
    "images": [],
    "user_id": 1
}

async def trigger_error():
    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            resp = await client.post(API_URL, json=payload)
            if resp.status_code == 400:
                with open("trace.md", "w") as f:
                    f.write(resp.json().get("detail", "No detail"))
            else:
                print("Status:", resp.status_code)
        except Exception as e:
            print("ERROR CAUGHT:")
            print(e)
            
if __name__ == "__main__":
    asyncio.run(trigger_error())
