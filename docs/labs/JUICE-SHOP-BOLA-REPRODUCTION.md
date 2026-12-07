# Local OWASP Juice Shop — BOLA Demonstration Plan

**Status:** Reproduction procedure and secure local runner implemented; not yet executed against the operator's local instance  
**Target:** Operator-owned Juice Shop at `http://localhost:3000` only  
**Toolkit scope:** `configs/active-lab.example.yaml`

## Why this endpoint

The current OWASP Juice Shop source exposes `GET /rest/basket/:id`. Its `retrieveBasket` handler reads the requested identifier from `req.params.id` and queries the basket by that ID. The challenge logic checks whether the authenticated user's basket ID differs from the requested ID and marks the basket-access challenge accordingly.

Relevant upstream source references (verify against the exact local Juice Shop version before running):

- Route/middleware registration: https://github.com/juice-shop/juice-shop/blob/master/server.ts
- Basket retrieval and challenge condition: https://github.com/juice-shop/juice-shop/blob/master/routes/basket.ts
- API integration tests: https://github.com/juice-shop/juice-shop/blob/master/test/api/basket.test.ts

This is a deliberately vulnerable training-lab scenario. Do not generalise the result to other applications or versions.

## Test design

Create two ordinary test accounts in the local Juice Shop UI:

- **Account A:** owns the basket being tested.
- **Account B:** is the other identity.

Use the browser's developer tools / Network panel while signed in as each account to record:

1. The Bearer token for that account's authenticated session.
2. The basket ID in the successful `GET /rest/basket/<id>` request for that account.

Do not paste tokens into command arguments, source files, reports, or chat. Do not use real accounts or personal data.

**Important baseline check:** before running WASP, sign in as Account A and confirm in the browser Network panel that `GET /rest/basket/<ACCOUNT_A_BASKET_ID>` returns HTTP 200 for a non-empty response. Record that exact basket ID and copy the fresh Authorization token from that same successful request (remove only the `Bearer ` prefix). A token from an old session, another account, or another basket can produce HTTP 401 or an invalid baseline. Never share the token with anyone.

For the cross-identity comparison, use Account A's basket ID and compare:

- Owner token: Account A
- Other token: Account B
- Exact URL: `http://localhost:3000/rest/basket/<ACCOUNT_A_BASKET_ID>`

The owner request must first establish a successful non-empty baseline. The second request uses the same URL with Account B's token. If the two successful response bodies are identical and non-empty, WASP emits only a low-confidence potential cross-identity exposure candidate. It does not print or persist either response body.

## Run procedure

A consolidated Bash runner is provided at `scripts/labs/run-juice-shop-bola-check.sh`. From the repository root:

```bash
chmod +x scripts/labs/run-juice-shop-bola-check.sh
./scripts/labs/run-juice-shop-bola-check.sh
```

The script validates the active scope offline, asks for Account A's observed basket ID, then securely prompts for the two raw Bearer token values without echoing them. Do not include the `Bearer ` prefix. It fixes the target host and route to `localhost:3000/rest/basket/<id>`, passes credentials only through environment variables, and clears those variables after the comparison.

The script invokes the existing two-request, GET-only WASP command and writes Markdown and JSON reports under `~/Downloads`. Evidence metadata and finding snapshots remain isolated under `.wasp/labs/juice-shop-bola/`. The reports do not include response bodies or credentials. The script does not enumerate IDs or make state-changing requests.

If you use a non-default scope path, set `WASP_SCOPE_FILE` before launching the script. Do not change the scope to include any non-local target.

## Expected outcomes

- **Potential cross-identity exposure:** both identities receive successful, matching, non-empty representations. This is a candidate only.
- **Access denied:** the second identity receives 401, 403, or 404. No BOLA candidate is emitted by this comparison.
- **Inconclusive:** baseline failure, differing representations, redirect, response cap, timeout, or transport/policy failure.

A matching representation alone does not establish that the basket is private, belongs to Account A, or contains sensitive data. Confirm the account-to-basket ownership mapping independently in the lab and retain the evidence reference. Never label the finding validated solely from this automated comparison.

## Safety limits

- Only `localhost:3000`, HTTP, and GET are permitted by the example scope.
- The client request budget is two requests; no redirect is permitted by the example scope, and credential-bearing redirects are never followed.
- No basket IDs are enumerated, incremented, or guessed. The operator supplies the exact ID observed for Account A.
- No basket mutation, checkout, coupon, order, or other state-changing operation is performed.
- Response bodies, Bearer tokens, cookies, and identity labels are not persisted.

## Not yet completed

This document is a researched procedure, not a claim of a successful local reproduction. The integration slice still needs a controlled local run, redacted evidence review, a finding record, and a post-remediation retest.
