.PHONY: build release test test-tui-pty test-live test-live-matrix lint fmt check msrv ci-tools conformance clean install release-patch release-minor release-major update-deps

# The minimum supported Rust version, as a rustup toolchain name.
MSRV = $(shell sed -n 's/^rust-version = "\([0-9]*\.[0-9]*\)"$$/\1.0/p' Cargo.toml)
DEBUG_BINARY = $(or $(CARGO_TARGET_DIR),target)/debug/splunk-cli

build:
	cargo build

release:
	cargo build --release

test:
	cargo test --locked

# Unix-only terminal integration test with a local Splunk fixture.
test-tui-pty: build
	python3 scripts/test-tui-pty.py "$(DEBUG_BINARY)"

# Opt-in, native x86 Docker daemon; supports homelab contexts / DOCKER_HOST.
test-live:
	bash scripts/test-live.sh

test-live-matrix:
	SPLUNK_TEST_VERSION=10.6.1.1 bash scripts/test-live.sh
	SPLUNK_TEST_VERSION=9.4.9 bash scripts/test-live.sh

lint:
	cargo fmt -- --check
	cargo clippy --locked --all-targets -- -D warnings

fmt:
	cargo fmt

check: lint test

# Score the binary against The CLI Spec (clispec.dev). Requires `clispec`.
# Check that the crate builds on the declared minimum supported Rust version.
msrv:
	cargo +$(MSRV) check --locked --all-targets

# Install the pinned clispec scorer the conformance target needs.
ci-tools:
	cargo install --git https://github.com/rvben/clispec-cli --rev 78a7b645354f1049fc74a0807de2972dcb5e3db5 --locked clispec

conformance: build
	python3 scripts/score-clispec.py "$(DEBUG_BINARY)"

clean:
	cargo clean

install: release
	mkdir -p ~/.local/bin
	cp target/release/splunk-cli ~/.local/bin/splunk-cli

update-deps:
	upd --apply --max-bump minor --lang rust,actions

release-patch:
	vership bump patch --prepare

release-minor:
	vership bump minor --prepare

release-major:
	vership bump major --prepare
