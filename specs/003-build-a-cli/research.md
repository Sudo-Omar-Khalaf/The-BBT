# Research Decisions Summary

**Project**: CLI-First Recon Automation & Change Detection  
**Date**: 2025-09-30  
**Status**: Design Phase Complete

## Key Research Areas & Decisions

### 1. Technology Stack

**Decision**: Rust + tokio + SQLite → PostgreSQL  
**Rationale**: 
- Rust provides memory safety, performance, and excellent async support
- Single binary deployment simplifies operations  
- SQLite for development/PoC, PostgreSQL for production scale
- tokio ecosystem mature and well-documented

**Alternatives Considered**:
- Go: Good performance but less type safety
- Python: Rapid development but performance concerns
- Node.js: Good for rapid prototyping but memory overhead

### 2. CLI Framework

**Decision**: clap v4 with derive macros  
**Rationale**:
- Mature, well-maintained CLI library
- Derive macros reduce boilerplate
- Built-in help generation and validation
- JSON output support for automation

### 3. Database Strategy

**Decision**: Start with SQLite, optional PostgreSQL feature  
**Rationale**:
- SQLite: Zero-configuration, perfect for single-user scenarios
- PostgreSQL: Production scale, concurrent access, advanced features
- Feature flags allow easy switching
- Both use same SQL interface via sqlx

### 4. Notification Strategy

**Decision**: Telegram bot API as primary channel  
**Rationale**:
- Reliable delivery, mobile-friendly
- Rich formatting support (Markdown)
- No SMS costs or email deliverability issues
- Easy setup with bot tokens

**Future**: Webhook support for integration with other systems

### 5. Tool Integration Approach

**Decision**: External process wrapper with timeout/retry  
**Rationale**:
- Avoid native bindings complexity
- Easy to add new tools without code changes
- Isolation and error handling
- Version independence

### 6. Change Detection Algorithm

**Decision**: Content hashing + structured diff + scoring  
**Rationale**:
- SHA256 hashing for fast change detection
- Line-by-line diff for meaningful changes
- Weighted scoring to reduce noise
- Configurable thresholds per tool type

### 7. Rate Limiting Strategy

**Decision**: Token bucket per target + global limiter  
**Rationale**:
- Respects target resources
- Prevents runaway scanning
- Configurable per tool type
- Graceful degradation under load

### 8. Storage Architecture

**Decision**: Database for metadata, filesystem for artifacts  
**Rationale**:
- Fast queries on structured data
- Large binary artifacts (screenshots) on disk
- Optional S3 backend for distributed scenarios
- Retention policies easier to implement

### 9. Consent Model

**Decision**: Explicit opt-in with scope validation  
**Rationale**:
- Legal compliance for security research
- Granular permissions (passive vs active)
- Audit trail for all actions
- Safe-mode enforcement

### 10. Configuration Management

**Decision**: TOML files + environment variables + CLI flags  
**Rationale**:
- TOML: Human-readable, comments supported
- ENV vars: Container/CI-friendly
- CLI flags: Override precedence
- Validation and fail-safe defaults

## Outstanding Research Items

### 1. Performance Benchmarking
- **Status**: Planned for implementation phase
- **Goal**: <200ms p95 latency, <800ms startup
- **Method**: Criterion benchmarks + CI tracking

### 2. Tool Integration Testing
- **Status**: Stubs planned, full integration post-MVP
- **Tools**: subfinder, httpx, nuclei, gobuster, etc.
- **Method**: Contract tests with tool mocks

### 3. Scale Testing
- **Status**: Post-MVP
- **Target**: 5,000 domains, concurrent execution
- **Method**: Load testing with synthetic data

## Decision Log

| Date | Decision | Rationale | Status |
|------|----------|-----------|--------|
| 2025-09-30 | Use Rust instead of Python | Performance + type safety requirements | ✅ Final |
| 2025-09-30 | SQLite → PostgreSQL migration path | Development simplicity + production scale | ✅ Final |
| 2025-09-30 | Telegram over email/SMS | Reliability + rich formatting | ✅ Final |
| 2025-09-30 | External tool wrappers | Simplicity + tool independence | ✅ Final |
| 2025-09-30 | Feature-gated dependencies | Optional components + binary size | ✅ Final |

## Risk Mitigation

### 1. Tool Dependency Risk
- **Risk**: External tools change interfaces
- **Mitigation**: Version pinning + contract tests

### 2. Performance Risk  
- **Risk**: Latency degrades with scale
- **Mitigation**: Benchmarks + profiling + optimization

### 3. Rate Limiting Risk
- **Risk**: Target blocking or legal issues
- **Mitigation**: Conservative defaults + consent model

### 4. Data Loss Risk
- **Risk**: Corruption or accidental deletion
- **Mitigation**: Backup strategy + integrity checks
