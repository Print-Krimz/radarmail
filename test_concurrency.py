import asyncio
import time
import sys
sys.path.insert(0, ".")

from app.services.phishing import analyze

async def main():
    html = '<a href="https://example.com/1">1</a><a href="https://example.com/2">2</a><a href="https://example.com/3">3</a><a href="https://example.com/4">4</a><a href="https://example.com/5">5</a>'
    
    t0 = time.time()
    res = await analyze(html_body=html, plain_text='')
    elapsed = time.time() - t0
    
    print(f"Scanned {len(res)} flags from 5 URLs in {elapsed:.2f} seconds.")
    if elapsed > 15:
        print("FAIL: Still too slow (sequential?)")
    else:
        print("PASS: Concurrency working!")

if __name__ == "__main__":
    asyncio.run(main())
