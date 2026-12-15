# Guide for coding agents

This repository is a runnable demo: an AI agent works for a long, unattended task on one
human sign-in, and every query it sends carries the person's name, the agent's name and the
one use case it is working on. Read `README.md` for the design. This file tells you how to run,
test and judge it.

## What you need

- Docker with Compose v2 (`docker compose version`), about 4 GB of free memory for Trino.
- Python 3.10 or later. The scripts use the standard library only; install nothing.
- Free ports: 8180 (Keycloak), 8181 (OPA), 8081 (broker), 8082 (Trino), 8083 (Trino with no checks).
- Go is optional: `make test-broker` uses a container when Go is missing.

## Commands

| Goal | Command | Takes |
|---|---|---|
| See every target | `make help` | |
| Unit tests, no services | `make test` | 1 to 2 minutes |
| Quick end-to-end run | `make quick` | about 12 minutes |
| Full run, as in the essay | `make demo` | about 22 minutes |
| Check the last run again | `make check` | seconds |
| Logs when something fails | `make logs` | |
| Stop everything | `make down` | |
| Clean start | `make reset` | |

Run `make test` first. If it passes, run `make quick`. A run shorter than 6 minutes is not
useful, because the stolen-token test needs a token to expire at 300 seconds.

The run writes `results/latest.json`. `results/results.json` is the reference run from the
essay; do not overwrite it.

## What a good run looks like

`make check` prints one line per check. A good run passes all of them:

- 1 human sign-in for the whole run, and every agent step succeeds
- one fresh 300-second token per step
- every injected request and every bad request is refused
- the stolen token is refused between 300 and 330 seconds, and never reaches another table or person
- an identity-provider sign-out stops new tokens within 1 second
- a revocation from the broker refuses an already issued token within 1 second

Latency is printed beside the reference run but never checked: it depends on the machine.
On the reference machine (4 cores, 15 GB) the policy check added about 7 ms to the median query.

## When it fails

| Symptom | Likely cause | What to do |
|---|---|---|
| `make wait` times out on `trino` | Trino needs more memory or more time to start | `make logs`; give Docker at least 4 GB; run `make wait` again |
| `make wait` times out on `keycloak` | First start imports the realm, which is slow on small machines | Wait and run `make wait` again |
| A port is already allocated | Another service uses 8081, 8082, 8083, 8180 or 8181 | Stop it, or change the left side of the port in `docker-compose.yml` and the matching URL in `agent/demo_lib.py` and `scripts/` |
| Latency shows `None` | The no-check Trino on 8083 is not running | `make up` starts it; `make check` still passes without it |
| Every step fails with "Access Denied" | The broker's keys did not reach OPA | `make logs`, look for the broker's "published signing key" line; `docker compose restart broker` |

## Rules for changes

- Keep the scripts on the Python standard library and the broker on the Go standard library.
- After changing `opa/policy.rego`, run `make test-policy`. After changing `broker/`, run `make test-broker`.
- The users, client secrets and admin password are demo values on localhost. Never reuse them, and never
  point this demo at a real identity provider or real data.
