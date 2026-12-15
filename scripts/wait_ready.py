#!/usr/bin/env python3
"""Wait until every service the demo needs answers. Standard library only.

    python3 scripts/wait_ready.py [--timeout 300]

Exits 0 when all are ready, 1 with the services still down after the timeout.
"""
import argparse
import json
import sys
import time
import urllib.request

CHECKS = {
    "keycloak": "http://localhost:8180/realms/demo/.well-known/openid-configuration",
    "opa": "http://localhost:8181/health",
    "trino": "http://localhost:8082/v1/info",
    "broker": "http://localhost:8081/jwks",
}
OPTIONAL = {"trino-open (baseline, for latency)": "http://localhost:8083/v1/info"}


def ready(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            body = r.read()
            if url.endswith("/v1/info"):
                return not json.loads(body).get("starting", True)
            return r.status == 200
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args()
    deadline = time.time() + a.timeout
    pending = dict(CHECKS)
    while pending and time.time() < deadline:
        for name, url in list(pending.items()):
            if ready(url):
                print(f"ready: {name}")
                del pending[name]
        if pending:
            time.sleep(2)
    for name, url in OPTIONAL.items():
        print(f"{'ready' if ready(url) else 'not running'}: {name}")
    if pending:
        print("NOT READY after %ds: %s" % (a.timeout, ", ".join(pending)), file=sys.stderr)
        print("Look at: docker compose logs <service>", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
