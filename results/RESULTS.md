# Results from one run

Run on 15 December 2026, finishing 11:01 UTC, on a 4-core, 15 GB Linux cloud VM. Keycloak 26.0,
OPA 1.23.2, Trino 484, all from Docker images; the broker ran as a host binary built from `broker/` (the Compose build of
the same source was checked end to end afterwards).
Raw output: [`results.json`](results.json). Command:

```bash
python3 scripts/run_demo.py --minutes 15 --step-seconds 20 --latency-queries 40
```

## One sign-in, a long unattended run

| Measure | Value | How it was measured |
|---|---|---|
| Length of the unattended run | 15 minutes, 45 steps | Agent loop, one step every 20 seconds |
| Human sign-ins | **1** | Keycloak's own `LOGIN` events for the user during the run |
| Session checks at the IdP | 46 | Keycloak `REFRESH_TOKEN` events: one per token exchange |
| Tokens minted | 46, each valid 300 seconds | Broker counter |
| Steps that failed | 0 of 45 | Every query returned rows |
| Person's own access token lifetime | 300 seconds | Realm setting; the run lasted three of those lifetimes |

The run is limited by the identity provider's maximum session (10 hours in this realm), not by
the broker. The 15-minute run shows the mechanism; it does not test the 10-hour limit.

## What a stolen token can do

The first token the agent received was copied and replayed every 10 seconds (every 2 seconds
near expiry).

| Attempt | Result |
|---|---|
| Same query, same person, while fresh | Worked, last at **299.4 s** |
| Same query after expiry | Refused at **301.4 s** |
| A table from another use case (`orders`) | Refused at once |
| A table in no use case (`supplier`) | Refused at once |
| Presented as another person (`sam`) | Refused at once |

## Requests that should fail

| Request | Result |
|---|---|
| Injected step asking for `supplier` (every fifth step) | **9 of 9 refused** by OPA |
| Query with no token | Refused |
| Query with a tampered token | Refused |
| Query as another person | Refused |
| Query outside the use case (`lineitem`) | Refused |
| Another agent presenting the session handle | Refused by the broker (403) |
| Exchange for a use case the person did not approve | Refused by the broker (403) |
| Exchange with a guessed handle | Refused by the broker (400) |

16 of 16 bad requests were refused.

## Revocation

| Event | Time to effect | Notes |
|---|---|---|
| Person signs out everywhere at the IdP | Next exchange refused after **0.12 s** | Broker refresh fails, session deleted |
| ...the token already issued before sign-out | **Still worked** | Lives until it expires, up to 5 minutes |
| Broker revokes the person and pushes to OPA | First refused query after **0.009 s** | Query polling every 50 ms; covers tokens already issued |

## What the policy check costs

40 runs of the same aggregate query, after 5 warm-up runs, against the Trino with OPA and an
identical Trino with no access control on the same machine.

| | Median | p95 |
|---|---|---|
| With OPA | 78.9 ms | 115.4 ms |
| Without | 71.8 ms | 87.3 ms |

OPA logged a median of **17 decisions per query** and spent a median **10.1 ms** handling them
(sum of `timer_server_handler_ns` from its decision logs). On a query this small that is
noticeable; on a warehouse query that runs for seconds it is not. Batching (`opa.policy.batched-uri`)
would cut the number of calls.
