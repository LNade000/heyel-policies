"""Compare exact, allowlisted HTTPS responses with the artifacts from this run."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import sys
import time


TARGETS = {
    'github': ('lnade000.github.io', '/heyel-policies/', ('guide.html', 'index.html', 'privacy.html')),
    'cloudflare': ('docs.bylnade.com', '/', ('guide.html', 'terms.html', 'privacy.html')),
}


def targets():
    return [f'{site}/{name}' for site, (_, _, names) in TARGETS.items() for name in names]


def manifest(root):
    return {key: sha256((root / key).read_bytes()).hexdigest() for key in targets()}


def fetch(key, expected):
    site, name = key.split('/')
    host, prefix, names = TARGETS[site]
    if name not in names:
        raise ValueError("Unknown page")
    path = prefix + (name.removesuffix('.html') if site == 'cloudflare' else name)
    conn = HTTPSConnection(host, timeout=8)
    try:
        conn.request("GET", path, headers={"User-Agent": "HEYEL-docs-check/1.0", "Accept": "text/html"})
        with conn.getresponse() as res:
            if res.status != 200 or res.headers.get_content_type() != 'text/html':
                return f'HTTP {res.status}'
            if site == 'cloudflare' and (
                "frame-ancestors 'none'" not in res.getheader('Content-Security-Policy', '')
                or res.getheader('X-Content-Type-Options') != 'nosniff'
                or 'no-transform' not in res.getheader('Cache-Control', '')
            ):
                return 'missing security headers'
            body = res.read(1_001_000)
            if sha256(body).hexdigest() != expected:
                return 'content hash differs'
            return 'ok'
    except (OSError, HTTPException) as exc:
        return type(exc).__name__
    finally:
        conn.close()


def verify(expected):
    if set(expected) != set(targets()) or not all(
        re.fullmatch('[0-9a-f]{64}', value) for value in expected.values()
    ):
        raise ValueError("Invalid release manifest")
    pending = targets()
    with ThreadPoolExecutor(max_workers=6) as pool:
        for interval in (0, 4, 8, 15, 30, 45, 60):
            time.sleep(interval)
            tasks = {key: pool.submit(fetch, key, expected[key]) for key in pending}
            for key, task in tasks.items():
                status = task.result()
                print(key, status, flush=True)
                if status == 'ok':
                    pending.remove(key)
            if not pending:
                return
    raise SystemExit("Deployment not confirmed for " + ", ".join(pending))


if __name__ == '__main__':
    if sys.argv[1] == 'manifest':
        print(json.dumps(manifest(Path(sys.argv[2])), separators=(',', ':')))
    elif sys.argv[1] == 'live':
        verify(json.loads(os.environ['EXPECTED_HASHES']))
    else:
        raise SystemExit('Expected manifest or live')
