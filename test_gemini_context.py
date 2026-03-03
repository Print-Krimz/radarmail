import asyncio
import json
from app.services import gemini

async def test_gemini():
    print("Testing Gemini Contextual Analysis (Sender vs Link Mismatch)...")
    
    sender = "security-update@paypal-support-alert.com"
    subject = "URGENT: Your account has been restricted"
    body_text = "Dear customer, we have detected unauthorized activity. Please verify your identity immediately to restore full access. Failure to do so will result in permanent suspension. Click the link below to verify."
    images = []
    urls = [
        "https://paypal.com.login-update-auth-gateway.xyz/login?token=abc1234"
    ]
    
    result = await gemini.analyze(
        sender=sender,
        subject=subject,
        body_text=body_text,
        images_b64=images,
        extracted_urls=urls
    )
    
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    asyncio.run(test_gemini())
