STATICCHECK_VERSION := v0.8.2
GOVULNCHECK_VERSION := v1.11.0

.DEFAULT_GOAL := check
.PHONY: check build test lint vuln demo tools

check: lint test vuln ## Everything CI runs

build: ## Build ./kubeconfig-audit
	go build -trimpath -o kubeconfig-audit ./cmd/kubeconfig-audit

test: ## Run tests with the race detector
	go test -race -cover ./...

lint: tools ## gofmt, go vet, staticcheck (for this OS and for Windows)
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...
	GOOS=windows go vet ./...
	$(TOOLS)/staticcheck ./...
	GOOS=windows $(TOOLS)/staticcheck ./...

vuln: tools ## Check dependencies for known vulnerabilities (for this OS and for Windows)
	$(TOOLS)/govulncheck ./...
	GOOS=windows $(TOOLS)/govulncheck ./...

# Pinned tools are installed for the host into bin/, so GOOS=windows only
# changes what they analyze, not what they are built for.
TOOLS := $(CURDIR)/bin
tools: $(TOOLS)/staticcheck-$(STATICCHECK_VERSION) $(TOOLS)/govulncheck-$(GOVULNCHECK_VERSION)
$(TOOLS)/staticcheck-$(STATICCHECK_VERSION):
	GOBIN=$(TOOLS) go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) && touch $@
$(TOOLS)/govulncheck-$(GOVULNCHECK_VERSION):
	GOBIN=$(TOOLS) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) && touch $@

demo: build ## Audit the deliberately insecure example
	-./kubeconfig-audit examples/insecure-kubeconfig.yaml
