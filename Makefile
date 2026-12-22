.POSIX:
.PHONY: all build hooks check-deps check-hygiene test check fmt tidy install uninstall clean help

GOTOOLCHAIN ?= auto
GO          ?= go
GOFMT       ?= gofmt
INSTALL     ?= install
PREFIX      ?= /usr/local
BINDIR      ?= $(PREFIX)/bin
BINARY      ?= gorgon
LDFLAGS     ?= -s -w

TARGETS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 openbsd/amd64

all: build

hooks:
	-@if [ -d .git ] && [ -d .githooks ]; then git config --local core.hooksPath .githooks 2>/dev/null || true; fi

build: hooks
	@if [ -d ./cmd/gorgon ]; then \
		GOTOOLCHAIN="$(GOTOOLCHAIN)" GOOS="$(GOOS)" GOARCH="$(GOARCH)" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 \
			"$(GO)" build -trimpath -ldflags="$(LDFLAGS)" -o "$(BINARY)" ./cmd/gorgon; \
		chmod 0755 "$(BINARY)"; \
	else \
		GOTOOLCHAIN="$(GOTOOLCHAIN)" GOOS="$(GOOS)" GOARCH="$(GOARCH)" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 \
			"$(GO)" build -trimpath ./...; \
	fi

check-deps:
	@for target in $(TARGETS); do \
		os="$${target%/*}"; \
		arch="$${target#*/}"; \
		all_deps=$$(GOTOOLCHAIN="$(GOTOOLCHAIN)" GOOS="$$os" GOARCH="$$arch" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 \
			"$(GO)" list -f '{{.ImportPath}}' -deps ./...) || exit 1; \
		if printf '%s\n' "$$all_deps" | grep -qx 'runtime/cgo'; then \
			echo "ERROR: runtime/cgo linked into dependency graph on $$target" >&2; \
			exit 1; \
		fi; \
	done

check-hygiene:
	@pat_sops='ENC\[AES256''_GCM,data:'; \
	pat_vault='^\$$ANSIBLE''_VAULT;[0-9]'; \
	pat_pkey='^-----BEGIN [A-Z0-9 ]*''PRIVATE KEY-----'; \
	pat_age_sec='AGE-SECRET''-KEY-1'; \
	pat_age_pub='age1''[02-9ac-hj-np-z]{58}'; \
	bad=$$(find . \
		\( -name .git -o -name vendor -o -name bin -o -name dist -o -name .gorgon \) -prune \
		-o -type f ! -name "$(BINARY)" -print | \
		while IFS= read -r f; do \
			if grep -Eq "$${pat_sops}|$${pat_vault}|$${pat_pkey}|$${pat_age_sec}|$${pat_age_pub}" "$$f" 2>/dev/null; then \
				printf '  %s\n' "$$f"; \
			fi; \
		done); \
	if [ -n "$$bad" ]; then \
		echo "ERROR: secret, key, or encrypted payload detected in workspace:" >&2; \
		printf '%s\n' "$$bad" >&2; \
		exit 1; \
	fi

test:
	GOTOOLCHAIN="$(GOTOOLCHAIN)" GOFLAGS="$(GOFLAGS)" "$(GO)" test -race ./...

check:
	@echo "[1/6] Checking formatting (gofmt -l .)..."
	@if "$(GOFMT)" -l . | grep -q .; then echo "Unformatted Go files (run 'make fmt'):" >&2; "$(GOFMT)" -l . >&2; exit 1; fi
	@echo "[2/6] Verifying CGO_ENABLED=0 purity across $(TARGETS)..."
	@"$(MAKE)" check-deps
	@echo "[3/6] Verifying repository secret & hygiene guardrails..."
	@"$(MAKE)" check-hygiene
	@echo "[4/6] Running multi-target go vet ($(TARGETS))..."
	@for target in $(TARGETS); do \
		os="$${target%/*}"; \
		arch="$${target#*/}"; \
		GOTOOLCHAIN="$(GOTOOLCHAIN)" GOOS="$$os" GOARCH="$$arch" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" vet ./... || exit 1; \
	done
	@echo "[5/6] Running CGO_ENABLED=0 unit tests..."
	GOTOOLCHAIN="$(GOTOOLCHAIN)" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" test ./...
	@echo "[6/6] Running race-detector test suite..."
	GOTOOLCHAIN="$(GOTOOLCHAIN)" GOFLAGS="$(GOFLAGS)" "$(GO)" test -race ./...

fmt:
	"$(GOFMT)" -w .

tidy:
	GOTOOLCHAIN="$(GOTOOLCHAIN)" "$(GO)" mod tidy

install:
	@if [ ! -f "$(BINARY)" ]; then "$(MAKE)" build; fi
	"$(INSTALL)" -d -m 0755 "$(DESTDIR)$(BINDIR)"
	"$(INSTALL)" -m 0755 "$(BINARY)" "$(DESTDIR)$(BINDIR)/$(BINARY)"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/$(BINARY)"

clean:
	rm -f "$(BINARY)"
	rm -rf bin dist coverage.txt

help:
	@echo "Usage: make [target] [GOOS=linux|darwin|openbsd] [GOARCH=amd64|arm64] [PREFIX=/usr/local]"
