export PDK_COMPATIBILITY_VERSION = 1.4.0
TARGET                	:= wasm32-wasip1
TARGET_DIR            	:= target/$(TARGET)/release
BUILD_POLICY_DIR        := target
CARGO_ANYPOINT        	:= cargo-anypoint
FLAGS                  	= 
CRATE_NAME		        = $(shell cargo anypoint get-name)
DEFINITION_GAV          = $(shell cargo anypoint get-policy-definition-gav)
DEFINITION_NAMESPACE    := default
MIN_FLEX_VERSION        := 1.12.1


ifeq ($(OS), Windows_NT)
    SHELL = powershell.exe
    .SHELLFLAGS = -NoProfile -ExecutionPolicy Bypass -Command
	POLICY_REF_NAME = $(shell $$env:PDK_COMPATIBILITY_VERSION="$(PDK_COMPATIBILITY_VERSION)"; cargo anypoint get-policy-implementation-name)
else
	POLICY_REF_NAME = $(shell export PDK_COMPATIBILITY_VERSION=$(PDK_COMPATIBILITY_VERSION); cargo anypoint get-policy-implementation-name)
endif

.PHONY: setup
setup: install-cargo-anypoint install-llvm-cov ## Setup Cargo Anypoint to build, LLVM-cov for coverage

.PHONY: build-asset-files
build-asset-files:  ## Retrieves the definition from exchange
	@anypoint-cli-v4 pdk fetch-policy --gav=$(DEFINITION_GAV)
	@cargo anypoint config-gen --output ./src/generated/config.rs
	@sed -f redact-generated-init.sed ./src/generated/config.rs > ./src/generated/config.rs.tmp && mv ./src/generated/config.rs.tmp ./src/generated/config.rs
	@! grep -q 'from_utf8_lossy(abi.get_configuration())' ./src/generated/config.rs || { echo 'ERROR: generated init still dumps the raw configuration (redact-generated-init.sed did not match)'; exit 1; }
	@! grep -q 'Failed to parse configuration (value withheld)' ./src/generated/config.rs || grep -q 'err.column()' ./src/generated/config.rs || { echo 'ERROR: partial redaction of generated init'; exit 1; }
	-@rustfmt --edition 2021 ./src/generated/config.rs 2>/dev/null

.PHONY: build
build: ## Builds the policy implementation
	@$(FLAGS) cargo build --target $(TARGET) --release
	@cargo anypoint build-policy --target=$(BUILD_POLICY_DIR) --wasm=$(TARGET_DIR)/$(CRATE_NAME).wasm --min-runtime-version=$(MIN_FLEX_VERSION)
	@anypoint-cli-v4 pdk install-policy --target $(TARGET_DIR) --path $(BUILD_POLICY_DIR)/$(CRATE_NAME)/implementation/
	@echo $(POLICY_REF_NAME) > target/policy-ref-name.txt

.PHONY: run
run: build  ## Run the policy in local flex
	@cargo anypoint patch-api -o playground/config/api.yaml -n $(POLICY_REF_NAME) -s $(DEFINITION_NAMESPACE)
	@anypoint-cli-v4 pdk install-policy --target ./playground/config/custom-policies --path $(BUILD_POLICY_DIR)/$(CRATE_NAME)/implementation/
	-docker compose -f ./playground/docker-compose.yaml down
	docker compose -f ./playground/docker-compose.yaml up

.PHONY: test
test: build ## Run integration tests
	@cargo test -- --nocapture

FORMAT     ?=
OUTPUT_PATH ?=

_COVERAGE_FORMAT = $(if $(filter json,$(FORMAT)),--json,$(if $(filter html,$(FORMAT)),--html,))
_COVERAGE_OUTPUT = $(if $(),--output-path $(OUTPUT_PATH),)

.PHONY: test-coverage
test-coverage: build ## Run tests with coverage. Opts: FORMAT=json|html, OUTPUT_PATH=/my/path
	cargo llvm-cov test $(_COVERAGE_FORMAT) $(_COVERAGE_OUTPUT) --ignore-filename-regex config.rs -- --nocapture

.PHONY: publish
publish: build-asset-files build ## Publish a development version of the policy
	@anypoint-cli-v4 pdk policy-wasm publish --wasm=$(TARGET_DIR)/$(CRATE_NAME).wasm  --target=$(BUILD_POLICY_DIR)/$(CRATE_NAME) --dev

.PHONY: release
release: build-asset-files  build ## Publish a release version
	@anypoint-cli-v4 pdk policy-wasm publish --wasm=$(TARGET_DIR)/$(CRATE_NAME).wasm  --target=$(BUILD_POLICY_DIR)/$(CRATE_NAME)

.PHONY: install-cargo-anypoint
install-cargo-anypoint:
	@cargo install cargo-anypoint@1.9.0

.PHONY: install-llvm-cov
install-llvm-cov:
	rustup component add llvm-tools-preview
	cargo install cargo-llvm-cov

.PHONY: show-policy-ref-name
show-policy-ref-name:
	@echo $(POLICY_REF_NAME)

ifneq ($(OS), Windows_NT)
all: help

.PHONY: help
help: ## Shows this help
	@echo 'Usage: make <target>'
	@echo ''
	@echo 'Available targets are:'
	@echo ''
	@grep -Eh '^\w[^:]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-6s\033[0m %s\n", $$1, $$2}' \
		| sort
endif