<!-- manifest_hash: 202727598d7b08a5cd0e2c639fc138317365d2658346678625d7ab5082d09471 -->
# Starter Specification Brief: Payments & Double-Entry Ledger

> Copy to `SPEC.axioms.md`, adjust bounds for your currency and processor limits, and verify offline with `ctxfw spec verify SPEC.axioms.md`.

## 1. Domain Entities & Bounded Variables
Deterministic runtime bounds governing monetary postings and settlement webhooks:
- Variable `amount_minor_units`: integer bounded >= 1 and <= 10000000000 minor currency units (exact integer cents; binary floating point forbidden).
- Variable `currency_iso_len`: integer bounded >= 3 and <= 3 uppercase ISO-4217 characters.
- Variable `idempotency_key_len`: integer bounded >= 16 and <= 128 ASCII characters.
- Variable `idempotency_ttl_hours`: integer bounded >= 24 and <= 168 hours retention window.
- Variable `reconciliation_tolerance_minor`: integer bounded >= 0 and <= 0 minor units (exact zero-cent double-entry balance).
- Variable `max_webhook_skew_sec`: integer bounded >= 0 and <= 300 seconds replay window.
Bounds: 6 / 6

## 2. Deterministic State Machine (FSM)
Lifecycle states and explicit transition map delta(S, E) for every ledger transaction:
- States: `PENDING`, `AUTHORIZED`, `POSTED`, `REVERSED`, `QUARANTINED`
- State transition delta(PENDING, FUNDS_RESERVED) -> AUTHORIZED
- State transition delta(PENDING, VALIDATION_OR_BALANCE_FAIL) -> QUARANTINED
- State transition delta(AUTHORIZED, DOUBLE_ENTRY_COMMITTED) -> POSTED
- State transition delta(AUTHORIZED, VOID_OR_EXPIRE) -> REVERSED
- State transition delta(POSTED, COMPENSATING_ENTRY_COMMITTED) -> REVERSED
- State transition delta(POSTED, DIRECT_MUTATION_ATTEMPT) -> QUARANTINED
- Terminal States: `REVERSED` and `QUARANTINED` are immutable; `POSTED` entries may only be offset by a new compensating entry.

## 3. Error Taxonomy & Quarantine
Formal error taxonomy isolating 4 discrete fault domains:
- Class 1 (Transient Fault): Payment processor timeout, database serialization conflict -> Safe retry using the identical caller idempotency key.
- Class 2 (Deterministic Input Fault): Floating-point amount, invalid ISO-4217 code, missing or malformed idempotency key -> Immediate HTTP 400 rejection before ledger lock.
- Class 3 (Business Violation): Unbalanced debit/credit legs (`sum(debits) != sum(credits)`), insufficient funds, idempotency payload mismatch -> Atomic rollback and quarantine record.
- Class 4 (Security & Isolation Violation): Invalid webhook HMAC signature, replay outside `max_webhook_skew_sec`, direct `UPDATE`/`DELETE` attempt on posted rows -> Immediate abort, quarantine sink, forensic alert.

## 4. Formal Proof & Cryptographic Attestation
Formal proof included: Double-entry conservation guarantees `sum(debits) - sum(credits) == 0` across every committed journal batch, and append-only transitions prevent retroactive balance mutation. Running `ctxfw spec verify` seals the sorted negative invariants with a deterministic SHA-256 attestation hash.

## 5. Negative Invariants (Floor of 5 Required)
- Monetary calculations and stored ledger amounts shall never use binary floating-point types (`float`); all values must use integer minor units or fixed-precision decimal arithmetic.
- The ledger repository shall never execute `UPDATE` or `DELETE` statements against posted journal rows; corrections must be appended as compensating reversal entries.
- The posting engine shall never commit a transaction whose sum of debits does not equal its sum of credits (`reconciliation_tolerance_minor == 0`).
- Charge, transfer, and payout handlers shall never execute without a unique idempotency key persisted inside the same atomic database transaction.
- Webhook processors shall never transition payment state without verifying the provider HMAC signature and checking the timestamp within `max_webhook_skew_sec`.
- Application logs, metrics, and audit exports shall never record raw card numbers (PAN), CVV codes, bank secrets, or unredacted customer PII.
