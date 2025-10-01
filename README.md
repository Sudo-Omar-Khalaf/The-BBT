# reconbot

> CLI-first recon automation and change detection for bug bounty and security research

[![CI](https://github.com/BBTool/reconbot/workflows/CI/badge.svg)](https://github.com/BBTool/reconbot/actions)
[![Coverage](https://codecov.io/gh/BBTool/reconbot/branch/main/graph/badge.svg)](https://codecov.io/gh/BBTool/reconbot)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Overview

`reconbot` is a continuous reconnaissance automation platform that performs passive and scheduled active reconnaissance on targets, detects meaningful changes, and provides low-noise alerting via Telegram. Built for bug bounty hunters and security researchers who need near-real-time situational awareness.

## Features

- **CLI-first design** - All functionality accessible via command line
- **Continuous monitoring** - Automated passive and active reconnaissance cycles
- **Change detection** - Smart diffing with configurable scoring and suppression
- **Low-noise alerting** - Telegram notifications with intelligent filtering
- **Safe by default** - Explicit consent model and rate limiting
- **Structured data** - JSON output for integration with other tools
- **Performance focused** - <200ms p95 latency, <800ms startup time

## Constitution Principles

This project follows strict development principles:

- **Code Quality**: Clippy clean, complexity ≤10, strong typing
- **Testing Discipline**: Unit + integration + contract tests before implementation
- **UX Consistency**: Kebab-case CLI, stable JSON schemas, predictable behavior
- **Performance & Efficiency**: Explicit budgets, rate limits, optimized operations

## Quick Start

```bash
# Install reconbot
cargo install reconbot

# Add a target with explicit consent
reconbot consent-add --scope passive --targets "example.com"
reconbot add-target --domain example.com --priority medium

# Run a reconnaissance cycle
reconbot run-cycle --mode passive

# List detected events
reconbot show-event --status unread --limit 10

# Generate weekly digest
reconbot digest --period weekly --format telegram
```

## Development

### Prerequisites

- Rust (latest stable)
- SQLite 3.0+ (default) or PostgreSQL 12+ (optional)

### Build

```bash
# Development build
make build

# Release build with all features
make build-release

# Static musl binary
make build-musl
```

### Testing

```bash
# Run all tests
make test

# Run specific test suites
make test-unit
make test-integration
make test-contract

# Run CI checks
make ci
```

### Project Structure

```
src/
├── main.rs           # CLI entry point
├── cli/              # Command implementations
├── core/             # Business logic (scoring, diff, scheduler)
├── models/           # Domain entities
├── persistence/      # Database adapters
├── ingest/           # Tool wrappers (passive/active)
├── notify/           # Notification backends
├── config/           # Configuration and consent
└── utils/            # Shared utilities

tests/
├── unit/             # Unit tests
├── integration/      # Integration tests
├── contract/         # CLI contract tests
└── perf/             # Performance tests
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Ensure all tests pass (`make ci`)
4. Submit a pull request

All contributions must adhere to our constitution principles and pass CI checks.
