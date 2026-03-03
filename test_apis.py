import asyncio
import sys
sys.path.insert(0, ".")

from app.services.virustotal import scan_url
from app.services.phishing import _checkphish_scan
from app.core.config import settings

async def main():
    test_url = "https://www.google.com"

    print(f"--- Testing VirusTotal API ---")
    if not settings.VIRUSTOTAL_API_KEY:
        print("VIRUSTOTAL_API_KEY not set in config.")
    else:
        print(f"Submitting {test_url} to VirusTotal...")
        vt_result = await scan_url(test_url)
        if vt_result:
            print("SUCCESS: VirusTotal API is working!")
            print(f"VT Result: {vt_result}")
        else:
            print("FAILED: VirusTotal returned None or errored. Check your API key and logs.")

    print(f"\n--- Testing CheckPhish API ---")
    if not settings.CHECKPHISH_API_KEY:
        print("CHECKPHISH_API_KEY not set in config. Mock API will be used.")
    else:
        print(f"Submitting {test_url} to CheckPhish...")
        cp_result = await _checkphish_scan(test_url)
        if cp_result:
            print("SUCCESS: CheckPhish API is working!")
            print(f"CP Result: {cp_result}")
        else:
            print("FAILED: CheckPhish returned None or errored. Check your API key and logs.")

if __name__ == "__main__":
    asyncio.run(main())
