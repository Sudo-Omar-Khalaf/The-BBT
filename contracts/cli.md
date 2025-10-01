# CLI Command Contracts

**Project**: reconbot - CLI-first recon automation  
**Version**: 1.0  
**Date**: 2025-09-30

This document defines the exact command-line interface contracts for all CLI commands, including arguments, flags, JSON output schemas, and exit codes.

## Global Flags

All commands support these global flags:

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--config` | `-c` | String | `~/.reconbot/config.toml` | Path to configuration file |
| `--database-url` | `-d` | String | From config | Database connection URL |
| `--verbose` | `-v` | Bool | false | Enable verbose logging |
| `--quiet` | `-q` | Bool | false | Suppress non-error output |
| `--json` | `-j` | Bool | false | Output in JSON format |
| `--dry-run` | | Bool | false | Show what would be done without executing |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Command-line argument error |
| 3 | Configuration error |
| 4 | Database error |
| 5 | Permission/consent error |
| 6 | Network/external tool error |

## Commands

### 1. add-target

**Purpose**: Add a new target for reconnaissance

**Usage**:
```bash
reconbot add-target --domain <DOMAIN> [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--domain` | `-d` | String | Yes | Domain name to add |
| `--ip` | | String | No | Optional IP address |
| `--priority` | `-p` | Enum | No | Priority: low, medium, high, critical (default: medium) |
| `--scan-interval` | `-i` | Integer | No | Scan interval in hours (default: 24) |
| `--metadata` | `-m` | String | No | JSON metadata string |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "domain": "string",
    "ip_address": "string|null",
    "priority": "low|medium|high|critical",
    "status": "active",
    "scan_interval_hours": "integer",
    "created_at": "iso8601",
    "metadata": "object|null"
  },
  "message": "Target added successfully"
}
```

**Error Output Schema**:
```json
{
  "success": false,
  "error": {
    "code": "DOMAIN_EXISTS|INVALID_DOMAIN|NO_CONSENT",
    "message": "Human-readable error message",
    "details": "object|null"
  }
}
```

### 2. list-targets

**Purpose**: List all targets with optional filtering

**Usage**:
```bash
reconbot list-targets [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--status` | `-s` | Enum | No | Filter by status: active, paused, archived |
| `--priority` | `-p` | Enum | No | Filter by priority: low, medium, high, critical |
| `--limit` | `-l` | Integer | No | Maximum number of results (default: 100) |
| `--offset` | `-o` | Integer | No | Number of results to skip (default: 0) |
| `--sort` | | String | No | Sort field: domain, priority, created_at (default: domain) |
| `--order` | | Enum | No | Sort order: asc, desc (default: asc) |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "targets": [
      {
        "id": "uuid",
        "domain": "string",
        "ip_address": "string|null",
        "priority": "low|medium|high|critical",
        "status": "active|paused|archived",
        "scan_interval_hours": "integer",
        "created_at": "iso8601",
        "updated_at": "iso8601",
        "last_scan_at": "iso8601|null",
        "metadata": "object|null"
      }
    ],
    "total": "integer",
    "limit": "integer",
    "offset": "integer"
  }
}
```

### 3. consent-add

**Purpose**: Add consent authorization for reconnaissance activities

**Usage**:
```bash
reconbot consent-add --scope <SCOPE> --targets <PATTERN> [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--scope` | `-s` | Enum | Yes | Consent scope: passive, active, full |
| `--targets` | `-t` | String | Yes | Target pattern (glob syntax) |
| `--granted-by` | `-g` | String | Yes | Person/entity granting consent |
| `--expires` | `-e` | String | No | Expiration date (ISO8601) |
| `--notes` | `-n` | String | No | Additional notes |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "target_pattern": "string",
    "scope": "passive|active|full",
    "granted_by": "string",
    "granted_at": "iso8601",
    "expires_at": "iso8601|null",
    "notes": "string|null"
  },
  "message": "Consent added successfully"
}
```

### 4. run-cycle

**Purpose**: Execute a reconnaissance cycle on targets

**Usage**:
```bash
reconbot run-cycle [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--mode` | `-m` | Enum | No | Scan mode: passive, active, full (default: passive) |
| `--targets` | `-t` | String | No | Target filter pattern |
| `--tools` | | String | No | Comma-separated tool list |
| `--max-concurrent` | `-c` | Integer | No | Max concurrent executions (default: 5) |
| `--timeout` | | Integer | No | Per-tool timeout in seconds (default: 300) |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "execution_id": "uuid",
    "targets_scanned": "integer",
    "snapshots_created": "integer",
    "events_generated": "integer",
    "duration_ms": "integer",
    "started_at": "iso8601",
    "completed_at": "iso8601",
    "summary": {
      "tool_name": {
        "executions": "integer",
        "successes": "integer",
        "failures": "integer",
        "avg_duration_ms": "integer"
      }
    }
  }
}
```

### 5. ack-event

**Purpose**: Acknowledge one or more events

**Usage**:
```bash
reconbot ack-event --event-id <ID> [OPTIONS]
reconbot ack-event --all-unread [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--event-id` | `-e` | String | No* | Specific event ID to acknowledge |
| `--all-unread` | `-a` | Bool | No* | Acknowledge all unread events |
| `--acknowledged-by` | `-b` | String | No | Person acknowledging (default: current user) |
| `--notes` | `-n` | String | No | Acknowledgment notes |

*Either `--event-id` or `--all-unread` must be specified

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "acknowledged_count": "integer",
    "acknowledged_events": [
      {
        "id": "uuid",
        "acknowledged_at": "iso8601",
        "acknowledged_by": "string"
      }
    ]
  },
  "message": "Events acknowledged successfully"
}
```

### 6. show-event

**Purpose**: Display events with optional filtering

**Usage**:
```bash
reconbot show-event [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--status` | `-s` | Enum | No | Filter: read, unread, all (default: unread) |
| `--severity` | | Enum | No | Min severity: low, medium, high, critical |
| `--target` | `-t` | String | No | Filter by target domain |
| `--event-type` | | String | No | Filter by event type |
| `--since` | | String | No | Events since date (ISO8601) |
| `--limit` | `-l` | Integer | No | Max results (default: 50) |
| `--offset` | `-o` | Integer | No | Skip results (default: 0) |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "events": [
      {
        "id": "uuid",
        "target": {
          "id": "uuid",
          "domain": "string"
        },
        "event_type": "string",
        "severity": "low|medium|high|critical",
        "score": "integer",
        "title": "string",
        "description": "string|null",
        "created_at": "iso8601",
        "acknowledged_at": "iso8601|null",
        "acknowledged_by": "string|null",
        "diff_data": "object|null"
      }
    ],
    "total": "integer",
    "unread_count": "integer"
  }
}
```

### 7. export-report

**Purpose**: Export reconnaissance report in various formats

**Usage**:
```bash
reconbot export-report --format <FORMAT> [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--format` | `-f` | Enum | Yes | Output format: json, csv, html, markdown |
| `--output` | `-o` | String | No | Output file path (default: stdout) |
| `--target` | `-t` | String | No | Filter by target domain |
| `--since` | `-s` | String | No | Include data since date (ISO8601) |
| `--template` | | String | No | Custom template file path |
| `--include-raw` | | Bool | No | Include raw tool outputs |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "report_id": "uuid",
    "format": "json|csv|html|markdown",
    "generated_at": "iso8601",
    "targets_included": "integer",
    "events_included": "integer",
    "file_path": "string|null",
    "content": "string|null"
  }
}
```

### 8. digest

**Purpose**: Generate and optionally send digest reports

**Usage**:
```bash
reconbot digest --period <PERIOD> [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--period` | `-p` | Enum | Yes | Period: daily, weekly, monthly |
| `--format` | `-f` | Enum | No | Format: text, markdown, html (default: markdown) |
| `--send` | `-s` | Bool | No | Send via configured channels |
| `--target` | `-t` | String | No | Filter by target domain |
| `--min-severity` | | Enum | No | Min event severity to include |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "digest_id": "uuid",
    "period": "daily|weekly|monthly",
    "period_start": "iso8601",
    "period_end": "iso8601",
    "targets_covered": "integer",
    "events_included": "integer",
    "notifications_sent": "integer",
    "content": "string",
    "generated_at": "iso8601"
  }
}
```

### 9. health

**Purpose**: Check system health and configuration

**Usage**:
```bash
reconbot health [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--check-tools` | `-t` | Bool | No | Verify external tool availability |
| `--check-db` | `-d` | Bool | No | Test database connectivity |
| `--check-notify` | `-n` | Bool | No | Test notification channels |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "status": "healthy|degraded|unhealthy",
    "checks": {
      "database": {
        "status": "ok|warning|error",
        "message": "string",
        "latency_ms": "integer|null"
      },
      "tools": {
        "status": "ok|warning|error",
        "available": ["string"],
        "missing": ["string"],
        "details": {
          "tool_name": {
            "available": "boolean",
            "version": "string|null",
            "path": "string|null"
          }
        }
      },
      "notifications": {
        "status": "ok|warning|error",
        "channels": {
          "telegram": {
            "status": "ok|error",
            "message": "string"
          }
        }
      },
      "consent": {
        "status": "ok|warning|error",
        "total_consents": "integer",
        "active_consents": "integer",
        "expiring_soon": "integer"
      }
    },
    "version": "string",
    "uptime_seconds": "integer",
    "checked_at": "iso8601"
  }
}
```

### 10. historic-diff

**Purpose**: Compare historical snapshots and show changes

**Usage**:
```bash
reconbot historic-diff --target <DOMAIN> [OPTIONS]
```

**Arguments**:
| Flag | Short | Type | Required | Description |
|------|-------|------|----------|-------------|
| `--target` | `-t` | String | Yes | Target domain to analyze |
| `--tool` | | String | No | Filter by specific tool |
| `--since` | `-s` | String | No | Compare since date (ISO8601) |
| `--before` | `-b` | String | No | Compare before date (ISO8601) |
| `--limit` | `-l` | Integer | No | Max snapshots to compare (default: 10) |

**JSON Output Schema**:
```json
{
  "success": true,
  "data": {
    "target": {
      "id": "uuid",
      "domain": "string"
    },
    "comparison_period": {
      "start": "iso8601",
      "end": "iso8601"
    },
    "snapshots_compared": "integer",
    "changes": [
      {
        "tool": "string",
        "old_snapshot": {
          "id": "uuid",
          "created_at": "iso8601",
          "content_hash": "string"
        },
        "new_snapshot": {
          "id": "uuid", 
          "created_at": "iso8601",
          "content_hash": "string"
        },
        "diff": {
          "added": ["string"],
          "removed": ["string"],
          "modified": ["string"]
        },
        "score": "integer"
      }
    ]
  }
}
```

## Error Handling

### Common Error Codes

| Code | HTTP Equiv | Description |
|------|------------|-------------|
| `INVALID_ARGS` | 400 | Invalid command-line arguments |
| `CONFIG_ERROR` | 500 | Configuration file error |
| `DB_ERROR` | 503 | Database connection/query error |
| `PERMISSION_DENIED` | 403 | Insufficient permissions |
| `NOT_FOUND` | 404 | Resource not found |
| `ALREADY_EXISTS` | 409 | Resource already exists |
| `NO_CONSENT` | 403 | No valid consent for operation |
| `RATE_LIMITED` | 429 | Rate limit exceeded |
| `EXTERNAL_TOOL_ERROR` | 502 | External tool execution failed |

### Error Response Format

All error responses follow this schema:

```json
{
  "success": false,
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable error message",
    "details": {
      "field": "Additional context",
      "suggestion": "Possible resolution"
    },
    "timestamp": "iso8601"
  }
}
```

## Output Formatting

### Text Output

When `--json` is not specified, commands output human-readable text with:
- ANSI colors (unless `NO_COLOR` env var is set)
- Table formatting for list commands
- Progress indicators for long-running operations
- Clear success/error messages

### JSON Output

When `--json` is specified:
- All output is valid JSON
- No ANSI colors or formatting
- Consistent schema across all commands
- Machine-parseable structure

### Quiet Mode

When `--quiet` is specified:
- Only errors are output to stderr
- Success operations produce no output (exit code 0)
- JSON mode still outputs data structure

## Examples

### Basic Usage
```bash
# Add a target
reconbot add-target --domain example.com --priority high

# List targets
reconbot list-targets --status active --json

# Run passive scan
reconbot run-cycle --mode passive --verbose

# Check events
reconbot show-event --status unread --limit 10

# Acknowledge all unread events
reconbot ack-event --all-unread
```

### Advanced Usage
```bash
# Add consent and target
reconbot consent-add --scope passive --targets "*.example.com" --granted-by "Security Team"
reconbot add-target --domain sub.example.com

# Run scan with specific tools
reconbot run-cycle --tools subfinder,httpx --max-concurrent 3

# Export filtered report
reconbot export-report --format html --target example.com --since 2025-09-01

# Generate weekly digest
reconbot digest --period weekly --send --min-severity medium
```
