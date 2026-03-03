import asyncio
import time
import sys
sys.path.insert(0, ".")

from app.services.phishing import analyze, extract_urls

async def main():
    html = '''
    <a href="https://play.google.com/log1">1</a>
    <a href="https://play.google.com/log2">2</a>
    <a href="https://mail-ads.google.com/3">3</a>
    <a href="https://ci3.googleusercontent.com/4">4</a>
    <a href="https://bubble.io/login">5</a>
    <a href="https://tracker.bubble.io/123">6</a>
    <a href="https://example.com/verify">7</a>
    <a href="https://example.com/random">8</a>
    '''
    
    urls = extract_urls(html_body=html, plain_text='')
    print(f"Extracted {len(urls)} unique domains from 8 tracking links:", urls)

    t0 = time.time()
    res = await analyze(html_body=html, plain_text='')
    elapsed = time.time() - t0
    
    print(f"Scanned {len(res)} flags in {elapsed:.2f} seconds.")

if __name__ == "__main__":
    asyncio.run(main())
