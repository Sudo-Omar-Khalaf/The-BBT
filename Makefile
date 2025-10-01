# Makefile for reconbot - CLI-first recon automation
# Enforces constitution compliance and provides consistent development workflow

.PHONY: help lint test fmt check build clean setup ci install
.DEFAULT_GOAL := help

# Environment setup
CARGO := source ~/.cargo/env && cargo
FEATURES ?= default

help: ## Show this help message
	@echo "reconbot - CLI-first recon automation"
	@echo ""
	@echo "Available targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-15s\033[0m %s\n", $$1, $$2}'

setup: ## Install dependencies and prepare development environment
	@echo "Setting up development environment..."
	@$(CARGO) --version || (echo "Installing Rust..." && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y)
	@$(CARGO) install cargo-audit cargo-outdated cargo-tarpaulin
	@echo "Setup complete!"

lint: ## Run clippy linter (deny warnings)
	@echo "Running clippy..."
	@$(CARGO) clippy --all-targets --all-features -- -D warnings

fmt: ## Format code with rustfmt
	@echo "Formatting code..."
	@$(CARGO) fmt --all

fmt-check: ## Check code formatting without applying changes
	@echo "Checking code formatting..."
	@$(CARGO) fmt --all -- --check

test: ## Run all tests
	@echo "Running tests..."
	@$(CARGO) test --all-features

test-unit: ## Run unit tests only
	@echo "Running unit tests..."
	@$(CARGO) test --lib --all-features

test-integration: ## Run integration tests only
	@echo "Running integration tests..."
	@$(CARGO) test --test '*' --all-features

test-contract: ## Run contract tests only
	@echo "Running contract tests..."
	@$(CARGO) test --test '*contract*' --all-features

test-perf: ## Run performance tests
	@echo "Running performance tests..."
	@$(CARGO) test --test '*perf*' --all-features --release

check: ## Run basic checks (compile + clippy + fmt)
	@echo "Running basic checks..."
	@$(CARGO) check --all-targets --all-features
	@make fmt-check
	@make lint

build: ## Build the project
	@echo "Building reconbot..."
	@$(CARGO) build --all-features

build-release: ## Build optimized release version
	@echo "Building release version..."
	@$(CARGO) build --release --all-features

build-musl: ## Build static musl binary for Linux
	@echo "Building static musl binary..."
	@$(CARGO) build --release --target x86_64-unknown-linux-musl

clean: ## Clean build artifacts
	@echo "Cleaning build artifacts..."
	@$(CARGO) clean

audit: ## Run security audit
	@echo "Running security audit..."
	@$(CARGO) audit

outdated: ## Check for outdated dependencies
	@echo "Checking for outdated dependencies..."
	@$(CARGO) outdated

coverage: ## Generate test coverage report
	@echo "Generating coverage report..."
	@$(CARGO) tarpaulin --all-features --out Html --output-dir coverage

bench: ## Run benchmarks
	@echo "Running benchmarks..."
	@$(CARGO) bench --all-features

ci: check test ## Run all CI checks (formatting, linting, tests)
	@echo "All CI checks passed!"

install: build-release ## Install the binary
	@echo "Installing reconbot..."
	@$(CARGO) install --path . --force

# Development helpers
dev-watch: ## Watch for changes and rebuild
	@echo "Watching for changes..."
	@$(CARGO) watch -x 'check --all-features'

dev-test-watch: ## Watch for changes and run tests
	@echo "Watching for test changes..."
	@$(CARGO) watch -x 'test --all-features'

# Feature-specific builds
build-minimal: ## Build with minimal features (SQLite only)
	@echo "Building with minimal features..."
	@$(CARGO) build --no-default-features --features sqlite

build-postgres: ## Build with PostgreSQL support
	@echo "Building with PostgreSQL support..."
	@$(CARGO) build --no-default-features --features "sqlite,postgres"

build-full: ## Build with all features enabled
	@echo "Building with all features..."
	@$(CARGO) build --all-features

# Release preparation
release-prep: ## Prepare for release (full checks + build)
	@echo "Preparing for release..."
	@make clean
	@make ci
	@make build-musl
	@echo "Release preparation complete!"
