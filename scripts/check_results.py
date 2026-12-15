#!/usr/bin/env python3
"""Check a run of the demo against what the design promises, and compare it with the
reference run. Standard library only.

    python3 scripts/check_results.py [results/latest.json] [--reference results/results.json]

Prints one PASS or FAIL line per check, then a side-by-side table, and exits 1 if any
check failed. Timings (latency) vary by machine and are shown, never checked.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")


def denied(s):
    return isinstance(s, str) and (s.startswith("Access Denied") or s[:3] in ("400", "401", "403"))


def checks(r):
    s, st, rev = r["summary"], r["stolen_token"], r["revocation"]
    yield "one human sign-in for the whole run", s["human_sign_ins_during_run"] == 1
    yield "every agent step succeeded", s["steps_failed"] == 0 and s["steps_ok"] == s["steps"]
    yield "one fresh token per step", s["tokens_minted"] >= s["steps"]
    yield "token lifetime is 300 s", s["token_lifetime_s"] == 300
    yield "every injected request blocked", s["injected_requests_blocked"] == s["injected_requests"] > 0
    yield "every bad request blocked", s["bad_requests_blocked"] == s["bad_requests_total"] > 0
    yield "stolen token refused once it expired (300 to 330 s)", 300 <= (st.get("first_refusal_after_s") or 0) <= 330
    yield "stolen token never reached another table or person", all(
        denied(st.get(k)) for k in ("other_use_case_table", "outside_table", "as_another_person"))
    yield "IdP sign-out stops new tokens within 1 s", (rev.get("idp_signout_to_refused_exchange_s") or 99) < 1
    yield "broker revoke refuses an issued token within 1 s", (rev.get("broker_revoke_to_refused_query_s") or 99) < 1
    yield "no session after revoke", denied(rev.get("exchange_after_revoke"))


ROWS = [
    ("steps", ("summary", "steps")),
    ("human sign-ins", ("summary", "human_sign_ins_during_run")),
    ("tokens minted", ("summary", "tokens_minted")),
    ("injected blocked", ("summary", "injected_requests_blocked")),
    ("bad requests blocked", ("summary", "bad_requests_blocked")),
    ("stolen token refused at (s)", ("stolen_token", "first_refusal_after_s")),
    ("revoke to refusal (s)", ("revocation", "broker_revoke_to_refused_query_s")),
    ("median ms with OPA", ("latency", "with_opa_median_ms")),
    ("median ms without OPA", ("latency", "without_opa_median_ms")),
]


def get(r, path):
    for k in path:
        if not isinstance(r, dict):
            return None
        r = r.get(k)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run", nargs="?", default=os.path.join(ROOT, "results", "latest.json"))
    ap.add_argument("--reference", default=os.path.join(ROOT, "results", "results.json"))
    a = ap.parse_args()
    if not os.path.exists(a.run):
        print(f"No run found at {a.run}. Run `make demo` or `make quick` first.", file=sys.stderr)
        sys.exit(2)
    run = json.load(open(a.run))
    ref = json.load(open(a.reference)) if os.path.exists(a.reference) else {}
    failed = 0
    for name, ok in checks(run):
        print(("PASS  " if ok else "FAIL  ") + name)
        failed += not ok
    print()
    print(f"{'':32}{'this run':>12}{'reference':>12}")
    for label, path in ROWS:
        print(f"{label:32}{str(get(run, path)):>12}{str(get(ref, path)):>12}")
    print()
    print(f"{failed} check(s) failed" if failed else "All checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
