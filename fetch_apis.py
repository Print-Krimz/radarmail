import asyncio
import sys
import json
sys.path.insert(0, ".")

from app.services.virustotal import scan_url
from app.services.phishing import _checkphish_scan

async def main():
    vt = await scan_url('https://www.google.com')
    cp = await _checkphish_scan('https://www.google.com')
    
    with open('api_results.json', 'w', encoding='utf-8') as f:
        json.dump({"vt": vt, "cp": cp}, f, indent=2)

if __name__ == "__main__":
    asyncio.run(main())
