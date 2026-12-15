# agent-identity-demo

An AI agent that works for hours on one human sign-in, where every query carries the
person's name, the agent's name and the one use case it is working on, and a stolen
token is worth five minutes and one use case.

Companion code for the essay [Your data platform works because people compensate for it. Agents won't.](https://lazyeval.ai/writing/agent-ready-data-platform/), where it is the example for Level 1: every query runs, and is recorded, as the person who asked.

## What's in it

| Part | Role | Here |
|---|---|---|
| Keycloak | Stands in for your corporate identity provider (Okta, Entra ID) | `keycloak/realm.json` |
| Token broker | Keeps the person's refresh token out of the agent's reach; mints a 5-minute token per step with OAuth 2.0 Token Exchange (RFC 8693) | `broker/` (Go, standard library only) |
| OPA | Checks every Trino request: signature, expiry, person, revocation, use case; filters rows, masks columns | `opa/policy.rego`, `opa/data.json` |
| Trino | The data platform, with the built-in TPC-H sample data | `trino/` |
| Agent | A scripted agent that runs a long, unattended task | `agent/`, `scripts/run_demo.py` |

## The flow

1. **One sign-in.** Maya opens `http://localhost:8081/login?agent=report-agent&use_cases=segment-report`,
   signs in at the identity provider and approves one agent for one use case. The broker keeps
   her refresh token, encrypted. The agent gets an opaque session handle that is useless on its own.
2. **A token per step.** Before each step the agent calls the broker's `/token` endpoint
   (RFC 8693 token exchange) with the handle, its own client-credentials token as the actor,
   and the use case. The broker refreshes Maya's session at the identity provider (so a
   sign-out or a disabled account stops the agent at the next step) and mints a JWT:
   ```json
   {"sub": "maya", "act": {"sub": "report-agent"}, "use_case": "segment-report",
    "aud": "trino", "exp": "<now + 300s>", "country": "FRANCE"}
   ```
3. **A check on every query.** The agent sends the token to Trino as an extra credential.
   Trino's OPA plugin asks the policy about every query, table and column. The policy
   verifies the token with the broker's public key, checks it names the same person Trino
   sees, limits tables to the use case, filters customers to Maya's country and masks
   phone numbers and addresses.
4. **Revocation.** `POST /revoke sub=maya` at the broker removes her sessions and pushes
   the revocation into OPA, so tokens already issued stop working at once.

## Run it

Needs Docker (with Compose) and Python 3.10+ (standard library only). Coding agents: read [`AGENTS.md`](AGENTS.md).

```bash
make test      # broker and policy unit tests, no services needed
make quick     # start everything, run the agent for 6 minutes, check the results (about 12 minutes)
make demo      # the full 15-minute run from the essay (about 22 minutes)
make check     # check the last run again and compare it with the reference run
make down      # stop everything
```

`make help` lists every target. Without make:

```bash
docker compose --profile baseline up -d --build
python3 scripts/wait_ready.py
python3 scripts/run_demo.py --minutes 15 --out results/latest.json
python3 scripts/check_results.py results/latest.json
```

The users, client secrets and admin password are demo values. Change them before you
point this at anything real.

## Results from one run

See [`results/RESULTS.md`](results/RESULTS.md) for the numbers, the method and the machine they came from.

## What this does not solve

- **The broker is the crown jewel.** It holds a refresh token for every person who signed
  in. In production that store belongs in a KMS or HSM, the broker gets its own threat
  model, and its issuance is logged and alerted on. Here the vault key lives in memory.
- **A compromised agent host can keep minting.** Whoever controls the agent's process has
  its session handle and its own credential, so they can get fresh tokens until the session
  is revoked or ends. They stay inside one use case, under the person's name and the agent's,
  so the activity is visible and can be cut off; but this is why revocation has to be fast.
- **The identity provider's session limit still caps the chain.** No broker should stretch
  a session past the IdP's maximum; that is where the human check belongs. The demo realm
  sets 10 hours.
- **Signing out at the IdP does not reach tokens already issued.** The broker stops minting
  at the next step, but a token in flight lives until it expires (5 minutes at most) unless
  something pushes the event. In production that push is the OpenID Shared Signals
  Framework and CAEP; here it is the broker's `/revoke`.
- **Every exchange calls the IdP.** That gives fast revocation and costs one refresh per step.
  Caching the person's access token for its lifetime trades revocation speed for load.
- **Keycloak is not your IdP.** Okta and Entra ID differ in detail. The broker does the token
  exchange itself so the pattern does not depend on one vendor's features.
- **Agent credentials are client secrets here.** In production prefer workload identity
  (for example SPIFFE or your cloud's) or private-key JWT client authentication.
- **Where the numbers came from.** The measured run used the broker as a host binary built from
  the same source. The Compose build of the broker was then checked end to end (sign-in,
  exchange, query) on the same machine.

## License

MIT
