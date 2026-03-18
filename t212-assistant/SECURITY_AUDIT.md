# Security Audit Report

Date: 2026-03-18

Scope audited:
- `t212-assistant/server.js`
- `t212-assistant/package.json`
- `t212-assistant/.env` and ignore rules
- Root plugin/config files in the repository

Out of scope / not present in this repository:
- Database code
- File uploads
- CI/CD workflows
- Deployment manifests / reverse-proxy config

Dependency status:
- `npm audit --json` in `t212-assistant/` reported `0` known vulnerabilities on 2026-03-18.

## Critical

### 1. Missing application-layer authentication on the trading assistant
- Issue: The assistant exposed account reads and trade/cancel flows through `/chat` without any app auth.
- Where: Original exposure was in `t212-assistant/server.js` around the `/chat` route and tool execution path. Fixed by the auth gate at `server.js:8-43`, token extraction at `server.js:332-376`, and protected routes at `server.js:2132-2218`.
- Why dangerous: If the service is reachable on a LAN, tunnel, VPS, or reverse proxy, any unauthenticated caller can read balances/positions and submit `CONFIRM:` trade or cancel requests.
- Realistic attack scenario: A public or accidentally exposed demo assistant is indexed or hit by a bot. The attacker sends `CONFIRM: sell 10 shares of PLTR_US_EQ` and the service forwards the order.
- Exact fix: Added secure-by-default host binding (`HOST=127.0.0.1`), optional app auth for local use, mandatory app auth for non-loopback deployments, constant-time token comparison, and auth middleware for `/` and `/chat`. Public browser use now works through HTTP Basic auth or bearer token when `APP_AUTH_TOKEN` is configured.
- Status: Fixed in code.

## High

### 2. No abuse throttling on expensive and destructive routes
- Issue: `/chat` could be called without rate limits, allowing quota exhaustion against OpenAI, Trading 212, Alpha Vantage, and Twelve Data.
- Where: Fixed with the in-memory limiter at `server.js:142-194` and enforcement in `server.js:2146-2160`.
- Why dangerous: Attackers can burn paid API credits, exhaust third-party rate limits, or repeatedly hammer order execution attempts.
- Realistic attack scenario: A script loops requests to `/chat` and drains OpenAI usage or repeatedly sends `CONFIRM:` messages until an order lands.
- Exact fix: Added configurable per-client chat and execution rate limits, `Retry-After` support, and rate-limit response headers. Defaults are exposed in `.env.example:24-27`.
- Status: Fixed in code.

### 3. Real secrets are stored locally in `t212-assistant/.env`
- Issue: A real `.env` file exists in the app directory and contains credentials for OpenAI and market/trading providers.
- Where: `t212-assistant/.env` (local file, not committed).
- Why dangerous: If that file is copied, backed up insecurely, or ever committed, an attacker can directly access OpenAI billing and trading/data APIs.
- Realistic attack scenario: The folder is zipped, screen-shared, synced to an untrusted service, or accidentally force-added to git; the attacker reuses the keys immediately.
- Exact fix: Added a sanitized template at `.env.example:1-31`, kept `.env` ignored, and documented the need to rotate secrets if that file has ever left a trusted machine. Secret rotation itself must be done manually with each provider.
- Status: Needs manual follow-through.

## Medium

### 4. Weak validation on trade/cancel tool arguments
- Issue: Tool arguments for `ticker`, `quantity`, and `orderId` were forwarded with minimal validation, and cancel IDs were interpolated directly into a path.
- Where: Validation now lives at `server.js:205-302`; tool enforcement is at `server.js:1791-1826`; Trading 212 path handling is at `server.js:1662-1684`.
- Why dangerous: Malformed inputs can cause bad orders, unexpected API requests, or path manipulation against the fixed Trading 212 endpoint path.
- Realistic attack scenario: A malicious or confused prompt causes the model to emit `../../1234` as an `orderId` or an extreme/zero quantity, creating malformed destructive requests.
- Exact fix: Added strict validators for message payloads, trading tickers, order IDs, and quantities; encoded cancel order IDs; rejected non-object tool arguments before execution.
- Status: Fixed in code.

### 5. Missing browser hardening headers and cache controls
- Issue: The assistant UI was served without CSP, anti-framing headers, or no-store controls.
- Where: Fixed by the security middleware at `server.js:82-105` and nonce-based CSP generation at `server.js:318-329`, applied in `server.js:2132-2136`.
- Why dangerous: Missing headers increase the blast radius of any future XSS bug, allow clickjacking, and can leave sensitive responses cached by browsers or intermediaries.
- Realistic attack scenario: A browser extension or injected script gets more room to exfiltrate data from a page without CSP; an attacker embeds the app in a hidden frame to trick a user into clicks.
- Exact fix: Added CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, cross-origin isolation headers, cache disabling, and HSTS when served over HTTPS.
- Status: Fixed in code.

### 6. Verbose internal error leakage
- Issue: The route returned raw `err.message` on 500 responses, and JSON/body-parser failures were not normalized.
- Where: Safe error helpers are at `server.js:393-397`; `/chat` now uses them at `server.js:2215-2216`; the global error handler is at `server.js:2220-2233`.
- Why dangerous: Raw internal errors can expose stack-adjacent details, upstream provider messages, configuration assumptions, or parsing behavior to an attacker.
- Realistic attack scenario: An attacker intentionally sends malformed requests or triggers upstream failures to learn exactly how the service is wired and what providers are configured.
- Exact fix: Replaced raw 500 messages with a stable `Internal server error` response plus request ID, and normalized invalid JSON / oversized body failures into safe JSON responses.
- Status: Fixed in code.

### 7. Unbounded third-party response caches
- Issue: Market data caches grew by URL without a max entry cap.
- Where: Bounded cache helper at `server.js:304-311`; cache writes fixed at `server.js:773-824`.
- Why dangerous: An attacker can send many unique ticker/date combinations and slowly grow process memory.
- Realistic attack scenario: Repeated analysis requests for many unique symbols create many cache keys until the process is memory-pressured.
- Exact fix: Added capped cache insertion with FIFO eviction and kept the existing TTL behavior.
- Status: Fixed in code.

## Low

### 8. Health endpoint exposed unnecessary operational detail
- Issue: `/health` returned environment and provider-readiness information to any caller.
- Where: Fixed at `server.js:1833-1850`.
- Why dangerous: The leak is not directly exploitable, but it helps attackers profile available integrations and runtime mode.
- Realistic attack scenario: An attacker polls `/health` and learns the service has Alpha Vantage and Twelve Data wired up, which helps tune quota-abuse attempts.
- Exact fix: Public health is now minimal; detailed provider/environment state is only returned when the request is authorized.
- Status: Fixed in code.

## No Confirmed Finding

These areas were checked and no concrete vulnerability was found in the current code:
- SQL / NoSQL injection: no database code exists in this repo.
- Command injection: no shell execution from request data exists in app code.
- File upload handling: no upload endpoints exist.
- Unsafe deserialization: not present.
- SSRF: outbound requests are to fixed provider hosts; no user-controlled host or protocol was found.
- XSS in the current UI: message rendering uses `textContent`, not `innerHTML`.
- Overly permissive CORS: no CORS middleware is enabled.
- Dependency CVEs: `npm audit --json` returned zero known issues on the installed dependency set.

## Needs Manual Review

- Reverse proxy / TLS / WAF settings are not in this repository. If you deploy behind Nginx, Caddy, Cloudflare, Railway, Render, etc., validate HTTPS enforcement, proxy auth header forwarding, and IP logging.
- If you deploy behind a proxy, set `TRUST_PROXY=true` intentionally and confirm rate limiting keys and `req.secure` behave correctly.
- If you expose the app publicly, set `HOST=0.0.0.0`, `REQUIRE_APP_AUTH=true`, a strong `APP_AUTH_TOKEN`, and `APP_ORIGIN` to the exact browser origin you serve.
- Rotate the secrets currently present in `t212-assistant/.env` if that file has ever been shared, copied, committed, or synced outside a trusted machine.

## Files Changed To Harden The App

- `t212-assistant/server.js`
  Added app auth, rate limiting, safer validation, bounded caches, secure headers/CSP, safer health output, and normalized error handling.
- `t212-assistant/package.json`
  Corrected the entry point, added a working test script, and declared the supported Node baseline.
- `t212-assistant/.env.example`
  Added a safe template for required secrets and production hardening settings.
- `t212-assistant/server.test.js`
  Added regression coverage for auth, headers, content-type enforcement, rate limiting, and trading argument validation.
