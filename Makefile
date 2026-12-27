GOCACHE_DIR := $(CURDIR)/.cache/go-build
COMPOSE_FILE := deploy/compose/docker-compose.yml
PROTO_FILES := api/proto/sandbox/v1/node.proto
VERSION ?= 1.0.0
CLI_LDFLAGS := -s -w -X main.cliVersion=$(VERSION)

.PHONY: proto fmt fmt-check vet test test-race test-integration test-docker redteam chaos bench-coldstart-local bench-streaming build build-cli build-cli-all compose-config compose-up compose-down k8s-validate clean

proto:
	PATH="$$(go env GOPATH)/bin:$$PATH" protoc \
		-I api/proto \
		--go_out=. --go_opt=module=github.com/kaii9/agent-sandbox \
		--go-grpc_out=. --go-grpc_opt=module=github.com/kaii9/agent-sandbox \
		$(PROTO_FILES)

fmt:
	gofmt -w .

fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

vet:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) go vet ./...
	GOCACHE=$(GOCACHE_DIR) go vet -tags integration ./...

test:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) go test ./...

test-race:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) go test -race -count=1 ./...

test-integration:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) go test -tags integration -race -count=1 ./...

test-docker:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) TEST_DOCKER_RUNTIME=1 TEST_DOCKER_OCI_RUNTIME=$${TEST_DOCKER_OCI_RUNTIME:-runc} go test -tags integration -race -count=1 -v ./internal/runtime/... ./tests/integration/...

redteam:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) TEST_DOCKER_RUNTIME=1 TEST_DOCKER_OCI_RUNTIME=$${TEST_DOCKER_OCI_RUNTIME:-runc} go test -race -count=1 -v ./tests/redteam/...

chaos:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) go test -race -count=1 -v ./tests/integration -run TestM5Chaos

bench-coldstart-local:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) go run ./tests/bench/coldstart --runtime=$${BENCH_RUNTIME:-runc} --template=$${BENCH_TEMPLATE:-bash-alpine} --iterations=$${BENCH_ITERATIONS:-5}

bench-streaming:
	mkdir -p $(GOCACHE_DIR)
	GOCACHE=$(GOCACHE_DIR) go run ./tests/bench/streaming --sessions=$${BENCH_SESSIONS:-220} --execs=$${BENCH_EXECS:-5} --chunks=$${BENCH_CHUNKS:-16} --chunk-bytes=$${BENCH_CHUNK_BYTES:-4096}

build:
	mkdir -p $(GOCACHE_DIR) bin
	GOCACHE=$(GOCACHE_DIR) go build -o bin/control-plane ./cmd/control-plane
	GOCACHE=$(GOCACHE_DIR) go build -o bin/sandbox-node ./cmd/sandbox-node
	$(MAKE) build-cli

build-cli:
	mkdir -p $(GOCACHE_DIR) bin
	GOCACHE=$(GOCACHE_DIR) CGO_ENABLED=0 go build -trimpath -ldflags="$(CLI_LDFLAGS)" -o bin/sandbox-cli ./cmd/sandbox-cli

build-cli-all:
	mkdir -p $(GOCACHE_DIR) dist
	GOCACHE=$(GOCACHE_DIR) CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="$(CLI_LDFLAGS)" -o dist/sandbox-cli-linux-amd64 ./cmd/sandbox-cli
	GOCACHE=$(GOCACHE_DIR) CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="$(CLI_LDFLAGS)" -o dist/sandbox-cli-linux-arm64 ./cmd/sandbox-cli
	GOCACHE=$(GOCACHE_DIR) CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="$(CLI_LDFLAGS)" -o dist/sandbox-cli-darwin-amd64 ./cmd/sandbox-cli
	GOCACHE=$(GOCACHE_DIR) CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="$(CLI_LDFLAGS)" -o dist/sandbox-cli-darwin-arm64 ./cmd/sandbox-cli
	GOCACHE=$(GOCACHE_DIR) CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(CLI_LDFLAGS)" -o dist/sandbox-cli-windows-amd64.exe ./cmd/sandbox-cli

compose-config:
	docker compose -f $(COMPOSE_FILE) config --quiet

compose-up:
	docker compose -f $(COMPOSE_FILE) up -d --wait

compose-down:
	docker compose -f $(COMPOSE_FILE) down

k8s-validate:
	kubectl kustomize deploy/k8s/base >/dev/null

clean:
	rm -rf bin dist $(GOCACHE_DIR)
