STATICCHECK_VERSION := v0.8.2
GOVULNCHECK_VERSION := v1.11.0

.DEFAULT_GOAL := check
.PHONY: check build test lint vuln demo

check: lint test vuln ## Everything CI runs

build: ## Build ./kubeconfig-audit
	go build -trimpath -o kubeconfig-audit ./cmd/kubeconfig-audit

test: ## Run tests with the race detector
	go test -race -cover ./...

lint: ## gofmt, go vet, staticcheck
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...

vuln: ## Check dependencies for known vulnerabilities
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

demo: build ## Audit the deliberately insecure example
	-./kubeconfig-audit examples/insecure-kubeconfig.yaml
