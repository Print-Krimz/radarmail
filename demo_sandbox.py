import asyncio
import sys
import base64
import json
from app.services.sandbox import analyze

async def main():
    print("Running sandbox on https://google.com...")
    urls = ["https://google.com"]
    results = await analyze(urls)
    
    with open("sandbox_demo_result.json", "w") as f:
        json.dump(results, f, indent=2)
        
    for res in results:
        b64 = res.get("screenshot_b64")
        if b64:
            img_data = base64.b64decode(b64)
            with open("google_preview.png", "wb") as f:
                f.write(img_data)
            print("Saved google_preview.png")
            # Remove base64 string from json for readability
            res["screenshot_b64"] = "<base64_hidden>"
            
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    asyncio.run(main())
