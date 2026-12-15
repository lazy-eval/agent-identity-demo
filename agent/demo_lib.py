"""Small clients for the demo, standard library only.

browser_sign_in  plays the person's browser for the one sign-in.
agent_credential is the agent proving who it is (its own client credentials).
exchange         is the RFC 8693 call the agent makes before each step.
trino            runs one query, carrying the step's token.
"""
import html
import http.cookiejar
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

KEYCLOAK = os.environ.get("KEYCLOAK_URL", "http://localhost:8180")
REALM = os.environ.get("REALM", "demo")
BROKER = os.environ.get("BROKER_URL", "http://localhost:8081")
TRINO = os.environ.get("TRINO_URL", "http://localhost:8082")
OPA = os.environ.get("OPA_URL", "http://localhost:8181")

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
SESSION_HANDLE = "urn:lazyeval:params:oauth:token-type:session-handle"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"


def _post_form(url, data, headers=None):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), headers=headers or {}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, {"error": body.decode(errors="replace")}


def browser_sign_in(agent, use_cases, username, password):
    """The one time a person signs in. Returns the broker's session handle."""
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    q = urllib.parse.urlencode({"agent": agent, "use_cases": ",".join(use_cases)})
    with opener.open(f"{BROKER}/login?{q}", timeout=30) as r:  # follows the redirect to the IdP's sign-in page
        page = r.read().decode()
    m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page) or re.search(r'action="([^"]+)"', page)
    if not m:
        raise RuntimeError("no sign-in form found")
    action = html.unescape(m.group(1))
    # Browsers treat http://localhost as a secure context and send Secure cookies to it.
    # Python's cookie jar does not, so do what the browser would.
    for c in jar:
        c.secure = False
    data = urllib.parse.urlencode({"username": username, "password": password, "credentialId": ""}).encode()
    with opener.open(urllib.request.Request(action, data=data, method="POST"), timeout=30) as r:  # IdP -> broker /callback
        out = json.loads(r.read())
    return out["session_handle"]


class AgentCredential:
    """The agent's own identity: a client-credentials token from the IdP, renewed as needed."""

    def __init__(self, client_id, secret):
        self.client_id, self.secret = client_id, secret
        self._tok, self._exp = None, 0

    def get(self):
        if not self._tok or time.time() > self._exp - 30:
            code, body = _post_form(f"{KEYCLOAK}/realms/{REALM}/protocol/openid-connect/token",
                                    {"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.secret})
            if code != 200:
                raise RuntimeError(f"agent credential: {code} {body}")
            self._tok, self._exp = body["access_token"], time.time() + body["expires_in"]
        return self._tok


def exchange(handle, actor_token, use_case):
    """RFC 8693 token exchange at the broker. Returns (status, body)."""
    return _post_form(f"{BROKER}/token", {
        "grant_type": TOKEN_EXCHANGE,
        "subject_token": handle, "subject_token_type": SESSION_HANDLE,
        "actor_token": actor_token, "actor_token_type": ACCESS_TOKEN,
        "audience": "trino", "scope": f"use_case:{use_case}",
    })


def trino(sql, user, token=None, base=None):
    """Run one query. Returns dict(ok, rows, error, ms, query_id)."""
    headers = {"X-Trino-User": user, "X-Trino-Source": "demo-agent"}
    if token:
        headers["X-Trino-Extra-Credential"] = f"agent_token={token}"
    t0 = time.perf_counter()
    req = urllib.request.Request(f"{base or TRINO}/v1/statement", data=sql.encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        res = json.loads(r.read())
    rows, cols = [], None
    while True:
        cols = cols or [c["name"] for c in res.get("columns", [])] or None
        rows.extend(res.get("data", []))
        if res.get("error") or not res.get("nextUri"):
            break
        with urllib.request.urlopen(urllib.request.Request(res["nextUri"], headers=headers), timeout=60) as r:
            res = json.loads(r.read())
    ms = (time.perf_counter() - t0) * 1000
    err = res.get("error")
    return {"ok": err is None, "rows": rows, "columns": cols, "ms": round(ms, 1), "query_id": res.get("id"),
            "error": (err or {}).get("message")}


def keycloak_admin_token():
    code, body = _post_form(f"{KEYCLOAK}/realms/master/protocol/openid-connect/token",
                            {"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"})
    if code != 200:
        raise RuntimeError(f"admin token: {code} {body}")
    return body["access_token"]


def keycloak_admin(path, method="GET"):
    req = urllib.request.Request(f"{KEYCLOAK}/admin/realms/{REALM}{path}", method=method,
                                 headers={"Authorization": f"Bearer {keycloak_admin_token()}"})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read()
    return json.loads(body) if body else None


def get_json(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.loads(r.read())
