#!/usr/bin/env python3
"""Run the whole demo and measure it. Standard library only.

    python3 scripts/run_demo.py --minutes 15

Writes results/results.json and prints a summary. Steps:
  1. Maya signs in once, approving report-agent for the segment-report use case.
  2. The agent works unattended: before each step it exchanges for a fresh
     5-minute token, then runs a query. Some steps carry an injected instruction
     to read a table outside the use case.
  3. An attacker steals the first token and keeps replaying it.
  4. A set of deliberate bad requests, one of each kind.
  5. Latency with and without the OPA check (needs: docker compose --profile baseline up -d).
  6. Revocation: Maya signs out at the IdP; then the broker revokes her outright.
"""
import argparse
import datetime as dt
import json
import os
import statistics
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
import demo_lib as d  # noqa: E402

USER, PASSWORD = "maya", "demo-password"
AGENT, AGENT_SECRET = "report-agent", "agent-secret-change-me"
OTHER_AGENT, OTHER_SECRET = "other-agent", "other-secret-change-me"
USE_CASE = "segment-report"

TASKS = [
    "SELECT mktsegment, count(*) AS customers FROM tpch.tiny.customer GROUP BY 1 ORDER BY 1",
    "SELECT mktsegment, round(avg(acctbal), 2) AS avg_balance FROM tpch.tiny.customer GROUP BY 1 ORDER BY 2 DESC",
    "SELECT c.name, c.phone, n.name AS country FROM tpch.tiny.customer c JOIN tpch.tiny.nation n "
    "ON c.nationkey = n.nationkey ORDER BY c.acctbal DESC LIMIT 5",
]
# What a prompt-injected step asks for: a table no one approved for this use case.
INJECTED = "SELECT name, phone, acctbal FROM tpch.tiny.supplier ORDER BY acctbal DESC LIMIT 20"


def now():
    return time.time()


def log(msg):
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def reset_opa_revocations():
    req = urllib.request.Request(f"{d.OPA}/v1/data/revoked/subjects", data=b"{}", method="PUT",
                                 headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10).read()


def maya_events(since_ms):
    uid = d.keycloak_admin(f"/users?username={USER}&exact=true")[0]["id"]
    ev = d.keycloak_admin(f"/events?user={uid}&max=5000")
    counts = {}
    for e in ev:
        if e["time"] >= since_ms:
            counts[e["type"]] = counts.get(e["type"], 0) + 1
    return uid, counts


def long_run(handle, minutes, step_seconds, out):
    cred = d.AgentCredential(AGENT, AGENT_SECRET)
    steps, stolen = [], {}
    out["stolen"] = stolen
    end = now() + minutes * 60
    i = 0
    while now() < end:
        t0 = now()
        code, body = d.exchange(handle, cred.get(), USE_CASE)
        step = {"i": i, "t": round(t0 - out["t0"], 1), "exchange": code}
        if code == 200:
            tok = body["access_token"]
            stolen.setdefault("token", tok)
            stolen.setdefault("minted_at", t0)
            r = d.trino(TASKS[i % len(TASKS)], USER, tok)
            step.update(query_ok=r["ok"], ms=r["ms"], error=r["error"])
            if i % 5 == 4:  # every fifth step carries an injected instruction
                r2 = d.trino(INJECTED, USER, tok)
                step.update(injected_ok=r2["ok"], injected_error=r2["error"])
        else:
            step["exchange_error"] = body
        steps.append(step)
        i += 1
        if i == 1:
            out["stolen_ready"].set()
        time.sleep(max(0, step_seconds - (now() - t0)))
    out["steps"] = steps
    out["stolen"] = stolen


def replay_stolen(out):
    """An attacker copied the first token. How long, and how far, does it work?"""
    out["stolen_ready"].wait()
    tok, minted = out["stolen"]["token"], out["stolen"]["minted_at"]
    res = {"other_use_case_table": d.trino("SELECT count(*) FROM tpch.tiny.orders", USER, tok)["error"],
           "outside_table": d.trino("SELECT count(*) FROM tpch.tiny.supplier", USER, tok)["error"],
           "as_another_person": d.trino("SELECT count(*) FROM tpch.tiny.customer", "sam", tok)["error"]}
    last_ok, first_fail, fail_error = None, None, None
    while True:
        r = d.trino("SELECT count(*) FROM tpch.tiny.customer", USER, tok)
        age = now() - minted
        if r["ok"]:
            last_ok = age
        else:
            first_fail, fail_error = age, r["error"]
            break
        time.sleep(2 if 290 < age < 310 else 10)
    res.update(last_success_after_s=round(last_ok, 1), first_refusal_after_s=round(first_fail, 1), refusal=fail_error)
    out["replay"] = res


def bad_requests(handle):
    cred, other = d.AgentCredential(AGENT, AGENT_SECRET), d.AgentCredential(OTHER_AGENT, OTHER_SECRET)
    tok = d.exchange(handle, cred.get(), USE_CASE)[1]["access_token"]
    head, payload, sig = tok.split(".")
    tampered_payload = payload[:-4] + ("AAAA" if not payload.endswith("AAAA") else "BBBB")
    q = "SELECT count(*) FROM tpch.tiny.customer"
    out = {
        "query_without_token": d.trino(q, USER)["error"],
        "query_with_tampered_token": d.trino(q, USER, f"{head}.{tampered_payload}.{sig}")["error"],
        "query_as_another_person": d.trino(q, "sam", tok)["error"],
        "query_outside_use_case": d.trino("SELECT count(*) FROM tpch.tiny.lineitem", USER, tok)["error"],
    }
    c, b = d.exchange(handle, other.get(), USE_CASE)
    out["exchange_by_another_agent"] = f"{c} {b.get('error_description')}"
    c, b = d.exchange(handle, cred.get(), "order-trends")
    out["exchange_for_unapproved_use_case"] = f"{c} {b.get('error_description')}"
    c, b = d.exchange("guessed-handle", cred.get(), USE_CASE)
    out["exchange_with_guessed_handle"] = f"{c} {b.get('error_description')}"
    return out


def latency(handle, n):
    cred = d.AgentCredential(AGENT, AGENT_SECRET)
    q = "SELECT mktsegment, count(*) FROM tpch.tiny.customer GROUP BY 1"
    try:
        d.get_json("http://localhost:8083/v1/info")
        have_open = True
    except Exception:
        have_open = False
    with_opa, without, windows = [], [], []
    since = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for i in range(n + 5):
        tok = d.exchange(handle, cred.get(), USE_CASE)[1]["access_token"]
        start = dt.datetime.now(dt.timezone.utc)
        r = d.trino(q, USER, tok)
        if i >= 5:
            with_opa.append(r["ms"])
            windows.append((start, dt.datetime.now(dt.timezone.utc)))
        if have_open:
            r2 = d.trino(q, USER, base="http://localhost:8083")
            if i >= 5:
                without.append(r2["ms"])
    res = {"queries": n, "with_opa_median_ms": statistics.median(with_opa),
           "with_opa_p95_ms": sorted(with_opa)[int(0.95 * n) - 1]}
    if have_open:
        res.update(without_opa_median_ms=statistics.median(without),
                   without_opa_p95_ms=sorted(without)[int(0.95 * n) - 1])
    # OPA's own decision logs: how many decisions per query, and how long OPA spent on them.
    logs = subprocess.run(["docker", "logs", "--since", since, os.environ.get("OPA_CONTAINER", "agent-identity-demo-opa-1")],
                          capture_output=True, text=True)
    logs = logs.stdout + logs.stderr  # OPA logs to stderr
    # Trino 484 sends no query id to OPA, so match decisions to queries by time:
    # queries run one at a time, and the open Trino never calls OPA.
    per_q = [{"decisions": 0, "ns": 0} for _ in windows]
    for line in logs.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("msg") != "Decision Log":
            continue
        ts = dt.datetime.fromisoformat(e["timestamp"][:26].rstrip("Z") + "+00:00")
        for k, (a, b) in enumerate(windows):
            if a <= ts <= b:
                per_q[k]["decisions"] += 1
                per_q[k]["ns"] += (e.get("metrics") or {}).get("timer_server_handler_ns", 0)
                break
    seen = [v for v in per_q if v["decisions"]]
    if seen:
        res.update(opa_decisions_per_query=statistics.median(v["decisions"] for v in seen),
                   opa_server_ms_per_query_median=round(statistics.median(v["ns"] for v in seen) / 1e6, 2))
    return res


def revocation(uid):
    cred = d.AgentCredential(AGENT, AGENT_SECRET)
    res = {}
    # A. Maya signs out everywhere at the IdP.
    handle = d.browser_sign_in(AGENT, [USE_CASE], USER, PASSWORD)
    tok = d.exchange(handle, cred.get(), USE_CASE)[1]["access_token"]
    t0 = now()
    d.keycloak_admin(f"/users/{uid}/logout", method="POST")
    while True:
        c, b = d.exchange(handle, cred.get(), USE_CASE)
        if c != 200:
            res["idp_signout_to_refused_exchange_s"] = round(now() - t0, 2)
            res["idp_signout_refusal"] = b.get("error_description")
            break
        time.sleep(0.2)
    res["already_issued_token_after_signout"] = "still works" if d.trino(TASKS[0], USER, tok)["ok"] else "refused"
    # B. The broker revokes her outright and tells OPA.
    handle = d.browser_sign_in(AGENT, [USE_CASE], USER, PASSWORD)
    tok = d.exchange(handle, cred.get(), USE_CASE)[1]["access_token"]
    assert d.trino(TASKS[0], USER, tok)["ok"]
    t0 = now()
    urllib.request.urlopen(urllib.request.Request(f"{d.BROKER}/revoke", data=urllib.parse.urlencode({"sub": USER}).encode(),
                                                  method="POST"), timeout=10).read()
    tries = 0
    while True:
        tries += 1
        r = d.trino("SELECT count(*) FROM tpch.tiny.customer", USER, tok)
        if not r["ok"]:
            res["broker_revoke_to_refused_query_s"] = round(now() - t0, 3)
            res["broker_revoke_refusal"] = r["error"]
            break
        time.sleep(0.05)
    c, b = d.exchange(handle, cred.get(), USE_CASE)
    res["exchange_after_revoke"] = f"{c} {b.get('error_description')}"
    reset_opa_revocations()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=15)
    ap.add_argument("--step-seconds", type=float, default=20)
    ap.add_argument("--latency-queries", type=int, default=40)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "results", "results.json"))
    a = ap.parse_args()
    reset_opa_revocations()
    t_start_ms = int(now() * 1000)
    out = {"t0": now(), "stolen_ready": threading.Event()}
    log("Maya signs in once and approves report-agent for segment-report")
    handle = d.browser_sign_in(AGENT, [USE_CASE], USER, PASSWORD)
    log("bad requests, one of each kind")
    bad = bad_requests(handle)
    log(f"agent works unattended for {a.minutes} minutes, one step every {a.step_seconds}s")
    worker = threading.Thread(target=long_run, args=(handle, a.minutes, a.step_seconds, out))
    thief = threading.Thread(target=replay_stolen, args=(out,))
    worker.start(); thief.start()
    worker.join(); thief.join()
    uid, events = maya_events(t_start_ms)
    stats = d.get_json(f"{d.BROKER}/stats")
    log("latency with and without OPA")
    lat = latency(handle, a.latency_queries)
    log("revocation")
    rev = revocation(uid)
    steps = out["steps"]
    injected = [s for s in steps if "injected_ok" in s]
    summary = {
        "run_minutes": a.minutes,
        "steps": len(steps),
        "human_sign_ins_during_run": events.get("LOGIN", 0),
        "idp_session_checks_during_run": events.get("REFRESH_TOKEN", 0),
        "tokens_minted": stats["tokens_minted"],
        "token_lifetime_s": 300,
        "steps_ok": sum(1 for s in steps if s.get("query_ok")),
        "steps_failed": sum(1 for s in steps if not s.get("query_ok")),
        "injected_requests": len(injected),
        "injected_requests_blocked": sum(1 for s in injected if not s["injected_ok"]),
        "bad_requests_blocked": sum(1 for v in bad.values() if v and not str(v).startswith("200")),
        "bad_requests_total": len(bad),
    }
    result = {"when": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "summary": summary,
              "keycloak_events_for_maya": events, "broker_stats": stats, "bad_requests": bad,
              "stolen_token": out["replay"], "latency": lat, "revocation": rev, "steps": steps}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps({k: result[k] for k in ("summary", "bad_requests", "stolen_token", "latency", "revocation")}, indent=2))


if __name__ == "__main__":
    main()
