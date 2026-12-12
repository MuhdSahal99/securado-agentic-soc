# ADR-0002: Prefixed ULIDs and injected time

- Status: Accepted
- Date: 2026-12-12

## Context
Records must have stable, sortable ids, be traceable by eye in logs, and be
deterministic in tests and replays. RiskPulse has its own ids, which may
change format.

## Decision
- Our ids are `<prefix>_<ULID>`, e.g. `run_01J...`. Prefixes live in
  `common/ids.IdPrefix`, and contracts check the prefix on every id field.
- Ids come from an injected `IdFactory` (`UlidFactory` in production,
  `SequentialIdFactory` in tests). Time comes from an injected `Clock`
  (`SystemClock`, `FrozenClock`). No code calls `datetime.now()` or `ULID()`
  directly outside these classes.
- All datetimes are timezone-aware UTC; naive datetimes are rejected.
- External ids (RiskPulse) are opaque strings (`ExternalRef`), never parsed
  and never reused as ours. Field-name mapping happens only in
  `riskpulse_client/`.

## Consequences
- Tests and replays are deterministic.
- A RiskPulse id or field rename touches one package only.
- Every constructor that creates records needs `ids` and `clock` passed in;
  `Envelope.new(ctx, ids, clock, ...)` keeps that short.
