# Implementation Plan: CLI-First Recon Automation & Change Detection

**Branch**: `003-build-a-cli` | **Date**: 2025-09-30 | **Spec**: [/home/khalaf/The-BBTool/specs/003-build-a-cli/spec.md]
**Input**: Feature specification from `/specs/003-build-a-cli/spec.md`

## Execution Flow (/plan command scope)
```
1. Load feature spec from Input path
   → If not found: ERROR "No feature spec at {path}"
2. Fill Technical Context (scan for NEEDS CLARIFICATION)
   → Detect Project Type from file system structure or context (web=frontend+backend, mobile=app+api)
   → Set Structure Decision based on project type
3. Fill the Constitution Check section based on the content of the constitution document.
4. Evaluate Constitution Check section below
   → If violations exist: Document in Complexity Tracking
   → If no justification possible: ERROR "Simplify approach first"
   → Update Progress Tracking: Initial Constitution Check
5. Execute Phase 0 → research.md
   → If NEEDS CLARIFICATION remain: ERROR "Resolve unknowns"
6. Execute Phase 1 → contracts, data-model.md, quickstart.md, agent-specific template file
7. Re-evaluate Constitution Check section
   → If new violations: Refactor design, return to Phase 1
   → Update Progress Tracking: Post-Design Constitution Check
8. Plan Phase 2 → Describe task generation approach (DO NOT create tasks.md)
9. STOP - Ready for /tasks command
```

**IMPORTANT**: The /plan command STOPS at step 7. Phases 2-4 are executed by other commands.

## Summary
Continuous CLI-first recon orchestrator producing structured discovery, diff-based change events, and Telegram notifications with low-noise scoring. Implements clarified retention, scoring, suppression, authorization, and safety model.

## Technical Context
**Language/Version**: Rust (stable, target musl static)  
**Primary Dependencies**: tokio (async runtime), clap (CLI), serde (serialization), sqlx (DB), reqwest (HTTP), tracing (structured logging)  
**Storage**: SQLite (PoC) → PostgreSQL (production); filesystem artifacts (optional S3/MinIO)  
**Testing**: cargo test + integration tests (diff engine, scheduler, notifier)  
**Target Platform**: Linux x86_64 (static binary), container optional  
**Project Type**: single  
**Performance Goals**: p95 command latency <200ms (constitution), 100 ports/sec/host scan, 30 HTTP req/min/host, startup <800ms  
**Constraints**: Single binary; low memory overhead (<150MB steady-state), safe-mode passive enforcement, rate limits, 6h notification suppression  
**Scale/Scope**: Up to 5,000 domains per org; artifacts retention (screenshots 90d); raw outputs purge 30d

## Constitution Check
Principle Mapping:
- Code Quality: Enforce lint (clippy) clean, cyclomatic complexity ≤10 (monitor via coverage/metrics), strong typing inherent.
- Testing Discipline: Plan includes unit + integration + contract-style tests for CLI commands & diff engine before implementation.
- UX Consistency: CLI naming: kebab-case flags, JSON output stable schemas, --verbose for expanded diagnostics.
- Performance & Efficiency: Explicit budgets + rate limits defined; snapshot diff optimized after profiling.

Constitution Gates (enforced in this feature):
- G1 Code Quality: clippy --deny warnings; complexity budget doc; duplicate logic scan in PR review.
- G2 Test Discipline: All new modules preceded by failing unit/integration tests; coverage targets: core (scoring, diff, suppression) 100% line/branch; overall crate ≥90% line, ≥85% branch before merge of implementation PR.
- G3 UX Consistency: CLI flag naming audit, stable JSON schema versioned (schema version field in output header). --verbose expands diagnostics only.
- G4 Performance: Baseline benchmarks for diff engine & scheduler before optimization; performance regression CI job fails if >10% latency or memory growth. Startup time measured in quickstart test.
- G5 Safety & Legal: Active scans hard blocked without unexpired consent JSON; safe-mode integration test asserts no active tool wrapper invocation.

Compliance Gates (initial): PASS (no violations).  

## Project Structure
```
src/
├── cli/              # CLI entry & command parsers
├── core/             # Core domain: scheduler, diff engine, scoring
├── ingest/           # Passive & active tool wrappers
├── models/           # Data structs & DB mapping
├── persistence/      # Repos (sqlite/postgres abstraction)
├── notify/           # Telegram notifier & suppression logic
├── config/           # Config parsing & consent handling
├── audit/            # Audit logging
├── historic_diff/    # Historical diff logic
├── fail_safe/        # Fail-safe mechanisms
└── utils/            # Shared helpers

tests/
├── integration/
│   ├── scheduler_tests.rs
│   ├── diff_engine_tests.rs
│   ├── notifier_tests.rs
│   ├── consent_safety_tests.rs
│   ├── historic_diff_tests.rs
│   ├── audit_tests.rs
│   └── fail_safe_tests.rs
├── contract/
│   └── cli_contract_tests.rs
└── unit/
    ├── scoring_tests.rs
    ├── suppression_tests.rs
    ├── retention_tests.rs
    ├── audit_unit_tests.rs
    ├── historic_diff_unit_tests.rs
    └── fail_safe_unit_tests.rs

contracts/            # (Phase 1) CLI command interface schema docs
```
**Structure Decision**: Single-project Rust crate with layered folders for clarity; aligns with simplicity & testability principles.

## Phase 0: Outline & Research
Research Focus Items:
1. Scoring formula precision (rounding, capping severity 1–5) → finalize.
2. Diff algorithm efficiency for large domain sets (naive vs indexed).
3. Snapshot storage schema (normalized tables vs document blobs) for sqlx portability.
4. Tool wrapper sandboxing (time limits & resource constraints) best practices.
5. Rate limit enforcement mechanisms (token bucket vs leaky bucket) in async context.
6. Telegram notification resilience patterns (retry, backoff, batching).
7. Retention configurable overrides and secure purge verification.
8. Secret detection pattern false positive mitigation strategy.
9. Org expansion management (batch discovery vs streaming ingest).
10. Static musl build performance & size optimization (linker flags, stripping).
11. Artifact storage abstraction (local FS vs S3 compatibility boundaries).
12. Event suppression window implementation (time-indexed store vs TTL cache).

Risk & Mitigation (linked to research items):
| Risk | Impact | Mitigation | Research Ref |
|------|--------|-----------|--------------|
| Diff inefficiency at scale | High CPU & latency | Evaluate indexed vs hash-set diff; benchmark prototype | #2 |
| Tool wrapper timeouts inconsistent | Stalled scans | Standard timeout contract + test harness | #4 |
| Notification flood | Operator fatigue | Suppression window + aggregation design validation | #12 |
| Secret false positives | Noise / trust loss | Confidence scoring + pattern tuning iteration | #8 |
| DB migration complexity | Data loss risk | Abstract repository + migration test suite | #3 |
| Rate limit misconfiguration | Legal / service issues | Config validation + simulation tests | #5 |
| Retention purge errors | Disk bloat | Purge dry-run mode + checksum verification | #7 |
| Org expansion overload | Memory spikes | Hard cap + streaming ingest + backpressure | #9 |
| Static build size large | Distribution friction | Link-time optimization + strip symbols | #10 |

research.md Outline:
- Decision / Rationale / Alternatives for each item above.
- All unresolved risks flagged; must reach zero NEEDS CLARIFICATION.

## Phase 1: Design & Contracts
Planned Outputs:
- data-model.md: Tables/entities: Target, ReconPolicy, DiscoveryRecord, BaselineSnapshot, ChangeEvent, Artifact, IgnoreRule, AuthorizationConsent, Notification, AuditLogEntry.
- contracts/: CLI command matrix (add-target, list-targets, run-cycle, ack-event, show-event, export-report, digest, health, consent-add, safe-mode flag behaviors) documented in markdown.
- quickstart.md: Installation, consent setup, add target, run passive cycle, simulate change, view notification path.
- Integration Tests: Derived from acceptance scenarios & suppression logic.
Design Notes:
- Abstract DB interface to allow SQLite→Postgres migration without breaking contract tests.
- Scoring module pure & test-first; no side effects.
- Scheduler pluggable strategy for round-robin & priority weighting.

### Preliminary Data Model Sketch
| Entity | Key Fields (conceptual) | Notes |
|--------|-------------------------|-------|
| Target | id, identifier, type(domain|org), policy_id, created_at | type drives expansion rules |
| ReconPolicy | id, active_enabled, scan_windows(json), rate_limits(json), ignore_set(json) | json sections validated |
| DiscoveryRecord | id, target_id, kind(host|port|url|tech|secret), key(composite), first_seen, last_seen, sources(array), artifact_id? | key ensures uniqueness |
| BaselineSnapshot | id, target_id, created_at, record_count, hash | hash for diff optimization |
| ChangeEvent | id, target_id, snapshot_id, type, severity, confidence, final_score, state_hash, suppressed(bool), acknowledged(bool) | state_hash to detect material change |
| Artifact | id, kind(screenshot|raw|json), path/ref, sha256, expires_at | retention enforcer scans expires_at |
| IgnoreRule | id, scope(target|global), pattern, reason, expires_at? | compiled cache in memory |
| AuthorizationConsent | id, target_id, authorized_by, date, expires | validated at scheduler start |
| Notification | id, event_id, sent_at, transport, status, attempt_count, aggregated(bool) | aggregated flag for rollups |
| AuditLogEntry | id, ts, category(consent|safety|suppression|error), detail | append-only |

### CLI Command Contract Outline (contracts/cli.md)
| Command | Purpose | Inputs | Output Schema (JSON root keys) |
|---------|---------|--------|-------------------------------|
| add-target | Register target & policy | identifier, flags (policy file / inline) | {id, identifier, policy} |
| list-targets | List targets & status | filters | [{id, identifier, active_enabled, next_scan}] |
| consent-add | Add/renew consent file | path/json inline | {target, expires} |
| run-cycle | Force immediate cycle | target? | {cycle_id, started_at, queued_jobs} |
| ack-event | Acknowledge change event | event_id | {event_id, acknowledged: true} |
| show-event | View event details | event_id | {event, artifacts, diff_summary} |
| export-report | Generate summary report | target, format | {report_type, generated_at, data/ref} |
| digest | Weekly or on-demand digest | [--now] | {digest_id, counts} |
| historic-diff | Diff historical snapshot vs current | snapshot_id | {baseline, current, events} |
| health | System health snapshot | none | {scheduler, queues, sources, last_cycle} |
| safe-mode (flag) | Passive-only mode | global flag | affects behavior only |

### Test Matrix (initial)
| Area | Test Type | Coverage |
|------|-----------|----------|
| Scoring formula | Unit | All factor combinations boundary tests + severity cap |
| Diff engine | Integration | Added/removed/changed tech; performance bench harness |
| Historic diff rerun | Integration | Re-diff prior snapshot produces consistent event set |
| Suppression logic | Unit + Integration | Duplicate within window, after window, aggregated summary |
| Scheduler | Integration | Round-robin fairness, priority slots, rate limiting simulation |
| Policy validation | Unit | Invalid windows, passive target with active window error |
| Consent enforcement | Integration | Expiry path, missing consent, renewal |
| Audit logging | Unit + Integration | Consent add/renew; blocked action logged |
| Retention purge | Unit | Expired artifact deletion, dry-run no-op |
| Artifact integrity | Unit | Hash mismatch handling |
| CLI contracts | Contract | Help output stable flags, JSON schema keys |
| Secret detection | Unit | Pattern match + confidence tagging |
| Safety mode | Integration | Active tools blocked, logs contain reason |
| Notification | Integration | Aggregation, retry/backoff on failure |
| Notifier outage | Integration | Retry/backoff queue flush |
| Flood suppression | Integration | Burst events aggregated |
| Weekly digest schedule | Integration | Sunday trigger + manual --now |
| Rate limits | Integration | Enforced throughput caps |
| Tracing correlation | Integration | Spans contain target & event_type fields |
| Startup performance | Performance | <800ms measurement |

## Phase 2: Task Planning Approach
Task Generation Strategy Enhancements:
- Each CLI command contract → contract test task before implementation.
- Each entity → model + migration task.
- Each research decision requiring code (e.g., retention purge) → dedicated implementation + test tasks.
- Parallelization: Independent modules (scoring, parsing, notifier) flagged [P].
- Reference to constitution in tasks.

Ordering:
1. Setup crate & dependencies.
2. Define models/schema & migrations.
3. Write scoring & suppression tests (fail first).
4. Implement scoring & suppression modules.
5. CLI command contracts & failing tests.
6. Scheduler & diff engine tests.
7. Implement scheduler, diff engine.
8. Tool wrapper interface abstractions (stubs) + tests.
9. Notifier tests then notifier implementation.
10. Retention + purge logic tests & implementation.
11. Integration tests finalize.
Expected Tasks: ~30.

Additional Task Categories:
- Benchmarks: diff engine baseline + scoring performance.
- Migration Preparation: abstract repository interface & placeholder Postgres DSN config.
- Observability: structured tracing init + correlation id injection in notifier path.
- Observability tests mention.

## Phase 3+: Future Implementation
(No action in /plan.)

## Observability & Logging Strategy
- tracing spans: scheduler.cycle, ingest.tool.<name>, diff.compute, scoring.apply, notify.dispatch, historic.diff, digest.run
- Structured fields: target, event_type, suppression, latency_ms
- Metrics (future extension): counts of events by type, suppression ratio, notification latency
- Log levels: INFO (state transitions), WARN (suppressed risk), ERROR (unexpected failure) – no secrets logged.

## Performance Validation Strategy
- Benchmark harness (criterion or custom) for diff engine (target scales: 1k, 2.5k, 5k domains)
- Port scan & HTTP probe rate limit simulation to assert compliance (<1% variance)
- Memory monitoring test under synthetic load (simulate 24h ingestion) ensuring <5% hourly growth
- Startup time measurement: run binary with --version (sub-800ms target)

## Migration Strategy
| Phase | Change | Safeguard |
|-------|--------|-----------|
| PoC | SQLite file DB | Simple schema migrations via sqlx migration folder |
| Phase 1 scale | Introduce repository trait | Dual-run tests: mock + sqlite |
| Phase 2 prod | Add Postgres backend | Migration dry-run & checksum validation |
| Queue scale | Replace in-process queue w/ Redis | Feature flag, parallel shadow processing |
| Artifact remote | Add S3/MinIO layer | Config validation + signed URL test |

## Security & Safety Considerations
- Consent validation mandatory before active scheduling; failing test ensures kill-switch.
- Secrets: never output raw value in notification; artifact redaction step.
- Tool subprocess sandbox: enforce CPU time & wall-clock timeouts; kill on exceed.
- Path traversal prevention when writing artifacts (canonicalize & whitelist directories).
- Rate limit enforcement prevents accidental DoS of targets.
- Integrity: sha256 for artifacts; mismatch triggers re-fetch or mark corrupted.

## Release & Versioning Strategy
- Application SemVer: MAJOR (breaking CLI flags/schema), MINOR (new commands), PATCH (bug fixes/perf internal).
- Schema version embedded in JSON output root: { "schema_version": "1" }.
- Backward compatibility: deprecated flags maintained 1 MINOR with warning.

## Future Roadmap (Post-MVP)
1. Multi-tenant operator roles & RBAC.
2. Web dashboard read-only summary.
3. ML-based anomaly scoring augmentation.
4. Distributed worker nodes (Redis queue full adoption).
5. Encrypted artifact storage at rest.
6. Additional notification channels (Slack, email) with adapter pattern.

## Assumptions
- Operator can provide consent JSON per target.
- Network environment allows outbound to recon tool endpoints.
- Telegram bot token configured securely via environment variable.

## Out of Scope (MVP)
- Web UI.
- Real-time streaming updates (polling acceptable).
- Automatic exploit validation of discovered services.
- Full multi-node orchestration (beyond initial abstraction hooks).

## Complexity Tracking
| Violation | Why Needed | Simpler Alternative Rejected Because |
|-----------|------------|--------------------------------------|
| (none) |  |  |

## Progress Tracking
**Phase Status**:
- [x] Phase 0: Research complete (/plan command) *outline prepared; decisions pending execution*
- [x] Phase 1: Design complete (/plan command) *artifacts outlined*
- [x] Phase 2: Task planning complete (/plan command - approach only)
- [ ] Phase 3: Tasks generated (/tasks command)
- [ ] Phase 4: Implementation complete
- [ ] Phase 5: Validation passed

**Gate Status**:
- [x] Initial Constitution Check: PASS
- [x] Post-Design Constitution Check: PASS
- [x] All NEEDS CLARIFICATION resolved
- [ ] Complexity deviations documented

---
*Based on Constitution v1.0.0 - See `/memory/constitution.md`*
