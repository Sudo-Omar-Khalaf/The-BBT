# Data Model: Entity Field Definitions

**Project**: CLI-First Recon Automation & Change Detection  
**Date**: 2025-09-30  
**Version**: 1.0  

## Core Entities

### 1. Target
**Purpose**: Represents a domain or IP address under reconnaissance  
**Storage**: `targets` table

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `id` | UUID | PRIMARY KEY, NOT NULL | Unique target identifier |
| `domain` | String | UNIQUE, NOT NULL, max 253 chars | Domain name (e.g., "example.com") |
| `ip_address` | String | NULLABLE, IPv4/IPv6 format | Optional IP address |
| `priority` | Enum | NOT NULL, DEFAULT 'medium' | Priority: low, medium, high, critical |
| `status` | Enum | NOT NULL, DEFAULT 'active' | Status: active, paused, archived |
| `created_at` | DateTime | NOT NULL, UTC | Creation timestamp |
| `updated_at` | DateTime | NOT NULL, UTC | Last modification timestamp |
| `last_scan_at` | DateTime | NULLABLE, UTC | Last successful scan timestamp |
| `scan_interval_hours` | Integer | NOT NULL, DEFAULT 24, range 1-168 | Hours between scans |
| `metadata` | JSON | NULLABLE | Additional target-specific data |

**Indexes**: `domain`, `priority`, `status`, `last_scan_at`

### 2. Consent
**Purpose**: Tracks explicit authorization for reconnaissance activities  
**Storage**: `consents` table

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `id` | UUID | PRIMARY KEY, NOT NULL | Unique consent identifier |
| `target_pattern` | String | NOT NULL, max 100 chars | Glob pattern (e.g., "*.example.com") |
| `scope` | Enum | NOT NULL | Scope: passive, active, full |
| `granted_by` | String | NOT NULL, max 100 chars | Person/entity granting consent |
| `granted_at` | DateTime | NOT NULL, UTC | When consent was granted |
| `expires_at` | DateTime | NULLABLE, UTC | Optional expiration date |
| `revoked_at` | DateTime | NULLABLE, UTC | If/when consent was revoked |
| `notes` | String | NULLABLE, max 1000 chars | Additional context |

**Indexes**: `target_pattern`, `scope`, `granted_at`, `expires_at`

### 3. Snapshot
**Purpose**: Point-in-time capture of reconnaissance data  
**Storage**: `snapshots` table

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `id` | UUID | PRIMARY KEY, NOT NULL | Unique snapshot identifier |
| `target_id` | UUID | FOREIGN KEY targets(id), NOT NULL | Associated target |
| `tool_name` | String | NOT NULL, max 50 chars | Tool used (e.g., "subfinder") |
| `tool_version` | String | NULLABLE, max 20 chars | Tool version for compatibility |
| `execution_id` | UUID | NOT NULL | Groups related snapshots |
| `content_hash` | String | NOT NULL, 64 chars | SHA256 hash of raw output |
| `raw_output_path` | String | NULLABLE, max 500 chars | Path to raw output file |
| `parsed_data` | JSON | NULLABLE | Structured/parsed output |
| `exit_code` | Integer | NULLABLE | Tool exit code |
| `execution_time_ms` | Integer | NOT NULL | Execution duration |
| `created_at` | DateTime | NOT NULL, UTC | Snapshot timestamp |
| `metadata` | JSON | NULLABLE | Tool-specific metadata |

**Indexes**: `target_id`, `tool_name`, `execution_id`, `content_hash`, `created_at`

### 4. Event
**Purpose**: Represents significant changes detected between snapshots  
**Storage**: `events` table

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `id` | UUID | PRIMARY KEY, NOT NULL | Unique event identifier |
| `target_id` | UUID | FOREIGN KEY targets(id), NOT NULL | Associated target |
| `event_type` | Enum | NOT NULL | Type: new_subdomain, new_port, tech_change, etc. |
| `severity` | Enum | NOT NULL | Severity: low, medium, high, critical |
| `score` | Integer | NOT NULL, range 0-100 | Computed importance score |
| `title` | String | NOT NULL, max 200 chars | Human-readable event title |
| `description` | String | NULLABLE, max 2000 chars | Detailed description |
| `old_snapshot_id` | UUID | FOREIGN KEY snapshots(id), NULLABLE | Previous snapshot |
| `new_snapshot_id` | UUID | FOREIGN KEY snapshots(id), NOT NULL | Current snapshot |
| `diff_data` | JSON | NULLABLE | Structured difference data |
| `acknowledged_at` | DateTime | NULLABLE, UTC | When operator acknowledged |
| `acknowledged_by` | String | NULLABLE, max 100 chars | Who acknowledged the event |
| `suppressed_until` | DateTime | NULLABLE, UTC | Temporary suppression end |
| `created_at` | DateTime | NOT NULL, UTC | Event detection timestamp |

**Indexes**: `target_id`, `event_type`, `severity`, `score`, `acknowledged_at`, `created_at`

### 5. Notification
**Purpose**: Tracks outbound notifications sent to operators  
**Storage**: `notifications` table

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `id` | UUID | PRIMARY KEY, NOT NULL | Unique notification identifier |
| `event_id` | UUID | FOREIGN KEY events(id), NOT NULL | Associated event |
| `channel` | Enum | NOT NULL | Channel: telegram, webhook, email |
| `destination` | String | NOT NULL, max 200 chars | Channel-specific destination |
| `message_content` | String | NOT NULL, max 4000 chars | Formatted message content |
| `sent_at` | DateTime | NULLABLE, UTC | When notification was sent |
| `delivered_at` | DateTime | NULLABLE, UTC | When delivery was confirmed |
| `failed_at` | DateTime | NULLABLE, UTC | When delivery failed |
| `failure_reason` | String | NULLABLE, max 500 chars | Failure reason if applicable |
| `retry_count` | Integer | NOT NULL, DEFAULT 0 | Number of retry attempts |
| `created_at` | DateTime | NOT NULL, UTC | Notification creation timestamp |

**Indexes**: `event_id`, `channel`, `sent_at`, `delivered_at`, `failed_at`

### 6. AuditLog
**Purpose**: Immutable log of all system actions for compliance  
**Storage**: `audit_logs` table

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `id` | UUID | PRIMARY KEY, NOT NULL | Unique log entry identifier |
| `action` | String | NOT NULL, max 100 chars | Action performed (e.g., "add_target") |
| `actor` | String | NOT NULL, max 100 chars | Who performed the action |
| `target_resource` | String | NULLABLE, max 200 chars | Resource affected |
| `old_values` | JSON | NULLABLE | Previous state (for updates) |
| `new_values` | JSON | NULLABLE | New state (for creates/updates) |
| `success` | Boolean | NOT NULL | Whether action succeeded |
| `error_message` | String | NULLABLE, max 1000 chars | Error if action failed |
| `session_id` | String | NULLABLE, max 100 chars | Session/request identifier |
| `ip_address` | String | NULLABLE, max 45 chars | Source IP address |
| `user_agent` | String | NULLABLE, max 500 chars | Client user agent |
| `created_at` | DateTime | NOT NULL, UTC | Action timestamp |

**Indexes**: `action`, `actor`, `target_resource`, `success`, `created_at`

## Relationships

### Target → Snapshots (1:N)
- One target can have many snapshots over time
- Foreign key: `snapshots.target_id → targets.id`
- Cascade delete: ON DELETE CASCADE

### Snapshot → Events (1:N)  
- One snapshot (as new_snapshot) can trigger multiple events
- Foreign key: `events.new_snapshot_id → snapshots.id`
- Cascade delete: ON DELETE SET NULL

### Event → Notifications (1:N)
- One event can generate multiple notifications (different channels)
- Foreign key: `notifications.event_id → events.id`  
- Cascade delete: ON DELETE CASCADE

### Target ← Consent (N:M via pattern matching)
- Consents use glob patterns to match multiple targets
- Resolved at runtime, not via foreign keys
- No direct database relationship

## Enums

### Priority
- `low`: Non-critical targets, scan every 7 days
- `medium`: Standard targets, scan every 24 hours
- `high`: Important targets, scan every 6 hours  
- `critical`: High-value targets, scan every 1 hour

### TargetStatus
- `active`: Target is being scanned
- `paused`: Temporarily disabled
- `archived`: Permanently disabled but kept for history

### ConsentScope
- `passive`: Only passive reconnaissance (DNS, certificates, etc.)
- `active`: Includes active scanning (port scans, directory brute force)
- `full`: All reconnaissance techniques allowed

### EventType
- `new_subdomain`: New subdomain discovered
- `new_port`: New open port detected
- `new_service`: New service/technology detected
- `cert_change`: TLS certificate changed
- `dns_change`: DNS records changed
- `content_change`: Web content significantly changed
- `vuln_found`: Potential vulnerability detected

### Severity
- `low`: Informational, no immediate action needed
- `medium`: Worth investigating when convenient
- `high`: Should be investigated soon
- `critical`: Requires immediate attention

### Channel
- `telegram`: Telegram bot message
- `webhook`: HTTP POST to configured endpoint
- `email`: Email notification (future)

## Data Retention

### Snapshots
- Raw output files: 30 days (configurable)
- Metadata records: 90 days (configurable)
- Compressed archives: 1 year

### Events
- All events: 1 year minimum
- Critical events: 2 years
- Acknowledged events: Can be purged after 90 days

### Audit Logs
- All entries: 7 years (compliance requirement)
- Immutable once written
- Archived to cold storage after 2 years

### Notifications
- Delivery records: 30 days
- Failed notifications: 90 days for debugging

## Indexes Strategy

### Query Patterns
1. **Active targets for scanning**: `(status = 'active' AND next_scan <= NOW())`
2. **Recent events by severity**: `(severity >= 'medium' AND created_at >= DATE)`
3. **Unacknowledged events**: `(acknowledged_at IS NULL)`
4. **Event history for target**: `(target_id = ? ORDER BY created_at DESC)`
5. **Audit trail for resource**: `(target_resource = ? ORDER BY created_at DESC)`

### Composite Indexes
- `targets`: `(status, last_scan_at, priority)`
- `events`: `(target_id, acknowledged_at, created_at)`
- `snapshots`: `(target_id, tool_name, created_at)`
- `audit_logs`: `(target_resource, created_at)`
- `notifications`: `(event_id, channel, sent_at)`
