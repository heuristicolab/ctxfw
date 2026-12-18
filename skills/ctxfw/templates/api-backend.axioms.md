<!-- manifest_hash: 202727598d7b08a5cd0e2c639fc138317365d2658346678625d7ab5082d09471 -->
# Starter Specification Brief: Authenticated API Backend

> Copy to `SPEC.axioms.md`, adjust bounds for your service, and verify offline with `ctxfw spec verify SPEC.axioms.md`.

## 1. Domain Entities & Bounded Variables
Deterministic runtime bounds governing HTTP request handling and authentication:
- Variable `request_timeout_ms`: integer bounded >= 100 and <= 15000 milliseconds.
- Variable `max_request_body_bytes`: integer bounded >= 1024 and <= 1048576 bytes (1 MB).
- Variable `max_page_size`: integer bounded >= 1 and <= 100 records per paginated query.
- Variable `rate_limit_rpm`: integer bounded >= 10 and <= 600 requests per minute per principal.
- Variable `db_query_timeout_ms`: integer bounded >= 50 and <= 5000 milliseconds.
- Variable `jwt_clock_skew_sec`: integer bounded >= 0 and <= 30 seconds.
Bounds: 6 / 6

## 2. Deterministic State Machine (FSM)
Lifecycle states and explicit transition map delta(S, E) for every API request:
- States: `RECEIVED`, `AUTHENTICATED`, `AUTHORIZED`, `PROCESSED`, `REJECTED`
- State transition delta(RECEIVED, TOKEN_VALID) -> AUTHENTICATED
- State transition delta(RECEIVED, TOKEN_INVALID_OR_OVERSIZED) -> REJECTED
- State transition delta(AUTHENTICATED, POLICY_ALLOW) -> AUTHORIZED
- State transition delta(AUTHENTICATED, POLICY_DENY) -> REJECTED
- State transition delta(AUTHORIZED, HANDLER_OK) -> PROCESSED
- State transition delta(AUTHORIZED, HANDLER_FAULT) -> REJECTED
- Terminal States: `PROCESSED` and `REJECTED` are terminal; no handler may mutate state after returning a response.

## 3. Error Taxonomy & Quarantine
Formal error taxonomy isolating 4 discrete fault domains:
- Class 1 (Transient Fault): Upstream timeout, database connection pool exhaustion -> Return HTTP 503 with `Retry-After` and bounded retry on idempotent reads only.
- Class 2 (Deterministic Input Fault): Schema validation error, malformed JSON, body > `max_request_body_bytes` -> Reject deterministically with HTTP 400/422 before hitting persistence.
- Class 3 (Business Violation): Duplicate resource, invalid workflow transition, quota exceeded -> Reject cleanly with HTTP 409/429 without partial writes.
- Class 4 (Security & Isolation Violation): Invalid signature, cross-tenant resource access (IDOR), SQL/command injection attempt -> Immediate HTTP 401/403 quarantine, structured audit log, zero internal detail leaked.

## 4. Formal Proof & Cryptographic Attestation
Formal proof included: Request lifecycle transitions guarantee that no unauthenticated or unauthorized request can reach `PROCESSED`. Running `ctxfw spec verify` emits a deterministic SHA-256 attestation manifest over the sorted negative invariants below.

## 5. Negative Invariants (Floor of 5 Required)
- API handlers shall never interpolate raw user input into SQL queries, ORM raw fragments, or subprocess shell commands.
- Protected endpoints shall never trust client-supplied tenant or user identifiers without verifying ownership against the authenticated session principal.
- HTTP error responses shall never expose stack traces, SQL error messages, internal file paths, or secret environment variables to clients.
- Write endpoints shall never persist payloads that exceed `max_request_body_bytes` or fail strict schema validation.
- Authentication middleware shall never accept unsigned tokens, expired credentials beyond `jwt_clock_skew_sec`, or wildcard CORS (`*`) combined with credentials.
- Application logs shall never emit plaintext passwords, bearer tokens, API keys, or session cookies to stdout, stderr, or disk.
