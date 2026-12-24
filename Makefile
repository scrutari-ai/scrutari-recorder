CARGO ?= cargo
export CARGO_TARGET_DIR := $(CURDIR)/target/gate

.PHONY: gate vectors fmt fmt-fix lengths forbidden boundaries clippy test doc deny audit unused toolchain outdated tools hooks

gate: fmt lengths forbidden boundaries clippy test doc vectors deny audit unused toolchain outdated
	@echo "gate passed"

fmt:
	$(CARGO) fmt --all -- --check

fmt-fix:
	$(CARGO) fmt --all

lengths:
	$(CARGO) run -p xtask --quiet --locked -- file-lengths

forbidden:
	$(CARGO) run -p xtask --quiet --locked -- forbidden

boundaries:
	$(CARGO) run -p xtask --quiet --locked -- boundaries

clippy:
	$(CARGO) clippy --workspace --all-targets --all-features --locked -- -D warnings

test:
	$(CARGO) test --workspace --all-features --locked

doc:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps --all-features --locked

deny:
	$(CARGO) deny check

audit:
	$(CARGO) audit --deny warnings

unused:
	$(CARGO) machete

toolchain:
	$(CARGO) run -p xtask --quiet --locked -- toolchain

outdated:
	$(CARGO) run -p xtask --quiet --locked -- outdated

tools:
	$(CARGO) install cargo-deny cargo-audit cargo-machete scrutari-verify --locked

hooks:
	chmod +x .githooks/pre-push
	git config core.hooksPath .githooks

vectors:
	$(CARGO) run -p xtask --quiet --locked -- vectors
