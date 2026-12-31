# Check if OPA CLI is installed
OPA := $(shell command -v opa 2> /dev/null)
ifeq ($(OPA),)
$(error "opa CLI not found. Please install it: https://www.openpolicyagent.org/docs/latest/cli/")
endif

##@ Help
help: ## Display this help
	@awk 'BEGIN {FS = ":.*##"; printf "\033[1mUsage\033[0m\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-30s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Policies
test: ## Test policy files
	@opa test policies/ -v

validate: ## Validate policy files
	@opa check policies/

clean: ## Cleanup build artifacts
	@rm -rf dist/

build: clean ## Build the policy bundle
	@mkdir -p dist/
	@opa build -b policies/ -o dist/bundle.tar.gz

##@ Policies with their plugin
# The plugin that gives the policies their input, at the version in scenarios/plugin.yaml. The harness is the one that the
# plugin's emulator has in its go.mod.
PLUGIN_REPO    := https://github.com/compliance-framework/plugin-k8s
PLUGIN_VERSION := $(shell sed -n 's/^version: *//p' scenarios/plugin.yaml)
PLUGIN         := .plugin/$(PLUGIN_VERSION)
HARNESS         = go -C $(PLUGIN)/emulator tool harness
FOR             = --repo $(CURDIR) --plugin $(abspath $(PLUGIN))

.plugin/%:
	@rm -rf $@.new && git init -q $@.new
	git -C $@.new fetch -q --depth 1 $(PLUGIN_REPO) $*
	@git -C $@.new -c advice.detachedHead=false checkout -q FETCH_HEAD && mv $@.new $@

.PHONY: scenarios check
scenarios: $(PLUGIN) ## Write the scenarios that a policy lacks, for you to fill in (POLICY=name)
	@$(HARNESS) init scenarios $(FOR) $(if $(SUBJECT),--subject $(SUBJECT)) $(POLICY)

check: $(PLUGIN) ## Test the policies with the plugin that gives them their input (POLICY=name)
	@$(HARNESS) policy test $(FOR) --log-level debug $(POLICY)
