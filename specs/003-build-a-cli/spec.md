# Feature Specification: CLI-First Recon Automation & Change Detection

**Feature Branch**: `003-build-a-cli`  
**Created**: 2025-09-30  
**Status**: Draft  
**Input**: User description: "Build a CLI-first recon automation application for bug bounty and security research that continuously performs passive and scheduled active reconnaissance on one or more targets, detects meaningful changes, and notifies the operator via a Telegram bot. Purpose p a single researcher or small team maintain near-real-time situational awareness of an assigned attack surface by automating discovery, verification, change-detection, and compact alerting so new subdomains, services, endpoints, and exposed secrets/features are discovered quickly and with low noise. Accept targets (single domain, list of domains, or organization identifier) and per-target policy (passive-only, active-enabled, scan windows, allowed-scope). Continuously run passive recon feeds (CT logs, OSINT tools, wayback/gau outputs, public DNS sources) and ingest results into a canonical dataset. Schedule and run active probes (port discovery → service enumeration, HTTP probing, content discovery and fuzzing, screenshots) according to target policy and rate limits. Normalize and store every discovery as structured records (host/subdomain, IP, open ports, URLs/endpoints, headers, tech fingerprints, artifacts, timestamps, source tooling). Compare each new snapshot against the previous baseline to generate change events (new-subdomain, new-open-port, new-endpoint, new-secret-found, changed-tech, removed-service). Assign a confidence and severity score to each event (based on source type, validation level, frequency) and apply ignore-lists elists to reduce noise. Deliver concise, actionable notifications to the operator via Telegram with links to artifacts (screenshot, raw JSON, evidence) and a small human-readable summary. Archive raw tool output and parsed data for reproducibility; provide CLI commands to view history, query findings, export reports, and re-run investigations on-demand. Enforce safety/legal gate: remind and require operator to confirm authorization for active modules for each target (config flag / signed consent file) and provide a --safe-mode that restricts toolset to passive modules only."

## Execution Flow (main)
``` 
1. Parse user description from Input
   → If empty: ERROR "No feature description provided"
2. Extract key concepts from description
   → Identify: actors, actions, data, constraints
3. For each unclear aspect:
   → Mark with [NEEDS CLARIFICATION: specific question]
4. Fill User Scenarios & Testing section
   → If no clear user flow: ERROR "Cannot determine user scenarios"
5. Generate Functional Requirements
   → Each requirement must be testable
   → Mark ambiguous requirements
6. Identify Key Entities (if data involved)
7. Run Review Checklist
   → If any [NEEDS CLARIFICATION]: WARN "Spec has uncertainties"
   → If implementation details found: ERROR "Remove tech details"
8. Return: SUCCESS (spec ready for planning)
```

---

## ⚡ Quick Guidelines
- ✅ Focus on WHAT users need and WHY
- ❌ Avoid HOW to implement (no tech stack, APIs, code structure)
- 👥 Written for business stakeholders, not developers

### Section Requirements
- **Mandatory sections**: Must be completed for every feature
- **Optional sections**: Include only when relevant to the feature
- When a section doesn't apply, remove it entirely (don't leave as "N/A")

### For AI Generation
When creating this spec from a user prompt:
1. **Mark all ambiguities**: Use [NEEDS CLARIFICATION: specific question] for any assumption you'd need to make
2. **Don't guess**: If the prompt doesn't specify something (e.g., "login system" without auth method), mark it
3. **Think like a tester**: Every vague requirement should fail the "testable and unambiguous" checklist item
4. **Common underspecified areas**:
   - User types and permissions
   - Data retention/deletion policies  
   - Performance targets and scale
   - Error handling behaviors
   - Integration requirements
   - Security/compliance needs

---

## User Scenarios & Testing *(mandatory)*

### Primary User Story
A security researcher configures one or more targets with policies (passive-only or active-enabled with allowed scan windows). The system continuously ingests passive recon data and schedules active probes within permitted windows. When a new subdomain and an exposed endpoint with potential secret-bearing response appear, the system detects and classifies these changes, assigns severity & confidence, and sends a concise Telegram notification containing summary and artifact references. The researcher queries historical findings and exports a report for a weekly review.

### Acceptance Scenarios
1. **Given** a target added with passive-only policy, **When** passive feeds yield a new subdomain, **Then** a change event (type=new-subdomain) is created and a Telegram notification is sent.
2. **Given** a target with active-enabled policy and a defined scan window, **When** the window opens, **Then** active probes execute only within that window and produce discoveries stored as structured records.
3. **Given** an existing baseline snapshot, **When** an open port appears on a previously known host, **Then** a new-open-port event is generated with severity & confidence scores and baseline updated.
4. **Given** ignore rules matching a previously noisy endpoint pattern, **When** a matching discovery recurs, **Then** no notification is sent and the event is tagged suppressed-noise with audit trace retained.
5. **Given** operator starts the system in --safe-mode, **When** an active module attempts to run, **Then** it is skipped with a logged safety warning and no active probing occurs.
6. **Given** operator has not confirmed authorization for a target requiring active scans, **When** active scanning would begin, **Then** execution is blocked and a confirmation requirement is surfaced.
7. **Given** a change event referencing a screenshot artifact, **When** the operator requests details via CLI, **Then** the system returns structured JSON summary and artifact link references.
8. **Given** a large backlog of targets, **When** scheduling runs, **Then** round-robin distribution with priority slots for active-enabled targets is applied.

### Edge Cases
- Passive source temporarily unreachable → system backoff & marks source-degraded without halting others.
- Duplicate discoveries arriving from multiple feeds → unified record with merged source provenance.
- Large target set causing backlog → resolved via round-robin + per-target max concurrency.
- Rapid flapping (service appears/disappears) → 24-hour debounce window prevents duplicate event emissions.
- Telegram API outage → queue notifications and retry with exponential backoff; on recovery, send backlog summary.
- Policy change mid-cycle (passive-only → active-enabled) → active modules start only after next scheduling boundary.
- Organization identifier expansion >5,000 domains → require explicit operator override before inclusion.
- Unauthorized active attempt (missing or expired consent file) → hard block & audit entry.
- High event flood (e.g., domain takeover) → rate limit notifications, aggregate digest after suppression window.
- Secret detection pattern match with low confidence → notification uses reduced confidence flag; raw secret not included.

## Clarifications
### Session 1
1. Prioritization: Round-robin scheduling; active-enabled targets receive priority slots; passive-only run continuously at low weight.
2. Event Consolidation: 24-hour debounce window for identical flapping events.
3. Org Expansion Cap: Hard limit 5,000 domains per org identifier; manual override required beyond.
4. Scoring: Confidence = min(1.0, sources*0.3 + dns_validation*0.4 + http_validation*0.3). Severity base factors: new exposed service (+2), sensitive keyword in path (+1), secret found (+3), high-risk port (+2). Final score = Confidence (0–1) × Severity (1–5 capped).
5. Duplicate Notification Suppression: 6-hour suppression window for identical events; duplicates aggregated.
6. Rate Limits: Active ports: 100 ports/sec/host. HTTP endpoints: 30 requests/minute/host.
7. Retention: Structured records indefinite; raw tool outputs 30 days; screenshots 90 days.
8. Secret Patterns: AWS/GCP/Azure keys, JWT, Slack/Discord tokens, DB connection strings, SSH/private keys; false positives flagged low confidence.
9. Weekly Digest: Auto Sunday 00:00 UTC + on-demand via `bbtool digest --now`.
10. Acknowledged Events: Re-notify only on material state change (new IP, banner change, status change).
11. Artifact vs Raw Output: Artifacts 90 days configurable; raw outputs pruned 30 days; parsed metadata retained.
12. Safety Consent: JSON file with target, authorized_by, date, expires (default 90-day expiry); renewal required after expiry for active scans.

## Requirements *(mandatory)*

### Functional Requirements
- **FR-001**: System MUST allow operator to add targets individually or via list with associated policy (passive-only or active-enabled + scan windows + allowed-scope definition).
- **FR-002**: System MUST validate operator authorization for each target before enabling active modules (consent JSON with non-expired 90-day window) and block active actions if absent or expired.
- **FR-003**: System MUST provide a --safe-mode flag that enforces passive-only operation regardless of target policy.
- **FR-004**: System MUST continuously ingest passive recon sources (certificate transparency, historical URL sources, public DNS feeds, OSINT enumerations) and normalize outputs into structured discovery records.
- **FR-005**: System MUST schedule active probe cycles (port discovery → service enumeration → HTTP probing → content discovery/fuzzing → screenshots) within defined scan windows for active-enabled targets only.
- **FR-006**: System MUST maintain a canonical dataset of unique discovery records with provenance (source list + timestamps + tool category) and deduplicate identical findings.
- **FR-007**: System MUST generate baseline snapshots per target and compute change events by diffing latest discoveries against previous baseline.
- **FR-008**: System MUST classify change events by type: new-subdomain, new-open-port, new-endpoint, new-secret-found, changed-tech, removed-service.
- **FR-009**: System MUST compute confidence & severity scores using clarified formula and persist final score.
- **FR-010**: System MUST apply ignore rules (patterns, explicit identifiers) prior to notification, tagging suppressed events with rationale.
- **FR-011**: System MUST deliver Telegram notifications containing: event type, target, concise summary (<300 chars), severity, confidence, and artifact reference links (no raw secret strings).
- **FR-012**: System MUST enforce a 6-hour suppression window preventing duplicate notifications for identical events while aggregating duplicates.
- **FR-013**: System MUST allow CLI queries: list targets, show target policy, list discoveries (filters by time/type), show change events, export report (JSON, markdown summary), view artifact metadata.
- **FR-014**: System MUST archive raw tool outputs and link them to parsed structured records for reproducibility, pruning raw outputs after 30 days.
- **FR-015**: System MUST permit re-run of investigation on a prior snapshot producing a new diff against that historical state.
- **FR-016**: System MUST enforce rate limits: <=100 ports/sec/host (active port scanning) and <=30 HTTP requests/minute/host.
- **FR-017**: System MUST log all blocked or suppressed operations (safety, authorization, ignore list) with timestamp and reason.
- **FR-018**: System MUST retain structured records indefinitely and screenshots 90 days (configurable) applying the purge & verification mechanics defined in FR-014 (retention overrides supported).
- **FR-019**: System MUST provide configuration validation and emit errors for inconsistent policies (e.g., scan window defined for passive-only target).
- **FR-020**: System MUST detect and tag potential secret exposure using defined pattern set and mark low-confidence candidates for review.
- **FR-021**: System MUST allow operator to acknowledge events to prevent repeat notifications unless state changes materially.
- **FR-022**: System MUST produce an automatic weekly digest every Sunday 00:00 UTC and on-demand digest via CLI (`digest` command with optional `--now` flag).
- **FR-023**: System MUST persist an audit log of consent confirmations (who/when) for active scans including expiry date.
- **FR-024**: System MUST fail safe (abort active probes) on configuration corruption or partial load.
- **FR-025**: System MUST expose a health status command summarizing source ingestion status, scheduler backlog, and last scan times.

### Key Entities *(include if feature involves data)*
- **Target**: Logical scope element (domain, domain list, organization identifier) with policy, scan windows, allowed scope notes, authorization status, retention overrides.
- **ReconPolicy**: Structured policy defining passive/active flags, time windows, rate limits, ignore rules, safety constraints.
- **DiscoveryRecord**: Normalized unit (host/subdomain, IP, ports, URL/endpoint, headers, tech fingerprints, artifacts, timestamps, sources).
- **BaselineSnapshot**: Immutable checkpoint set of discovery records at a time reference for diff computation.
- **ChangeEvent**: Derived diff object with type, severity, confidence, final score, linked artifacts, suppressed flag, notification status.
- **Artifact**: Evidence object (screenshot reference, raw output pointer, JSON payload, hash, retention_expiry).
- **IgnoreRule**: Filter criteria with scope (target/global), pattern, reason, expiry (optional).
- **AuthorizationConsent**: Record of operator confirmation for active scanning (target identifier, timestamp, expires date).
- **Notification**: Sent message metadata (channel, timestamp, delivery status, retry count, aggregate flag).
- **AuditLogEntry**: Governance record of safety, suppression, consent, or blocked action.

---

## Review & Acceptance Checklist
*GATE: Automated checks run during main() execution*

### Content Quality
- [ ] No implementation details (languages, frameworks, APIs)
- [ ] Focused on user value and business needs
- [ ] Written for non-technical stakeholders
- [ ] All mandatory sections completed

### Requirement Completeness
- [ ] No [NEEDS CLARIFICATION] markers remain
- [ ] Requirements are testable and unambiguous  
- [ ] Success criteria are measurable
- [ ] Scope is clearly bounded
- [ ] Dependencies and assumptions identified

---

## Execution Status
*Updated by main() during processing*

- [ ] User description parsed
- [ ] Key concepts extracted
- [ ] Ambiguities marked
- [ ] User scenarios defined
- [ ] Requirements generated
- [ ] Entities identified
- [ ] Review checklist passed

---
