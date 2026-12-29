# Reproducible build: same source + same Go toolchain => byte-identical binary.
# The toolchain is pinned in go.mod; GOTOOLCHAIN=local refuses silent downloads.
VERSION ?= 0.0.0-dev
GOFLAGS_REPRO := -trimpath -buildvcs=false
LDFLAGS := -s -w -buildid= -X main.version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
REPRO_TMP ?= /tmp/aiaiowe-repro
export CGO_ENABLED=0
export GOTOOLCHAIN=local
export GOFLAGS=-mod=readonly

.PHONY: all test build toolchain-check dist repro-check deps-check license-check clean

all: test build

test:
	go vet ./...
	go test -count=1 -timeout 20m ./...

build:
	go build $(GOFLAGS_REPRO) -ldflags '$(LDFLAGS)' -o bin/aiaiowe-sensor ./cmd/aiaiowe-sensor
	go build $(GOFLAGS_REPRO) -ldflags '$(LDFLAGS)' -o bin/aiaiowe-run ./cmd/aiaiowe-run

# Releases must be built with exactly the Go version on go.mod's go line.
toolchain-check:
	@want="go$$(awk '$$1 == "go" { print $$2 }' go.mod)"; got="$$(go env GOVERSION)"; \
	test "$$got" = "$$want" || { echo "toolchain-check: go.mod requires exactly $$want, found '$$got'" >&2; exit 1; }

dist: toolchain-check
	mkdir -p dist
	for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
	  GOOS=$$os GOARCH=$$arch go build $(GOFLAGS_REPRO) -ldflags '$(LDFLAGS)' \
	    -o dist/aiaiowe-sensor_$(VERSION)_$${os}_$${arch}$$ext ./cmd/aiaiowe-sensor || exit 1; \
	done
	for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
	  os=$${p%/*}; arch=$${p#*/}; \
	  GOOS=$$os GOARCH=$$arch go build $(GOFLAGS_REPRO) -ldflags '$(LDFLAGS)' \
	    -o dist/aiaiowe-run_$(VERSION)_$${os}_$$arch ./cmd/aiaiowe-run || exit 1; \
	done
	cp release/install.sh release/uninstall.sh dist/
	cd dist && sha256sum aiaiowe-sensor_$(VERSION)_* aiaiowe-run_$(VERSION)_* install.sh uninstall.sh > SHA256SUMS

# Builds twice from separate copies with separate build caches, then
# compares hashes. REPRO_TMP must be a fresh, dedicated directory.
repro-check:
	mkdir -p $(REPRO_TMP)/a $(REPRO_TMP)/b
	git archive HEAD | tar -x -C $(REPRO_TMP)/a
	git archive HEAD | tar -x -C $(REPRO_TMP)/b
	cd $(REPRO_TMP)/a && GOCACHE=$(REPRO_TMP)/a/.cache $(MAKE) -s dist VERSION=$(VERSION)
	cd $(REPRO_TMP)/b && GOCACHE=$(REPRO_TMP)/b/.cache $(MAKE) -s dist VERSION=$(VERSION)
	diff $(REPRO_TMP)/a/dist/SHA256SUMS $(REPRO_TMP)/b/dist/SHA256SUMS && echo "reproducible: OK"

# SPDX header on every Go and shell file.
license-check:
	@sh scripts/license-check.sh

# Zero third-party dependencies is a security control (threat model T25).
deps-check:
	@test ! -f go.sum || (echo "go.sum present: third-party modules need a threat-model review" && exit 1)
	@test -z "$$(go list -m all | tail -n +2)" || (echo "unexpected modules:" && go list -m all && exit 1)
	@echo "deps: stdlib only"
