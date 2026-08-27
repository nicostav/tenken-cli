# Makefile for tenken-cli
#
# All Go tooling runs inside Docker containers -- there is no expectation
# of a local Go toolchain on the host, and these targets should not be
# bypassed with a bare `go build`/`go run`/`go test` outside a container.
# See CLAUDE.md, "Local development and debug builds", for the reasoning.

DEV_IMAGE     := tenken-cli-dev:local
LINT_IMAGE    := golangci/golangci-lint:latest
MODULE_PATH   := git.disroot.org/nicostav/tenken-cli
BIN_NAME      := tenken-cli
GOCACHE_VOL   := tenken-gocache
GOMOD_VOL     := tenken-gomod
# The dev container runs as root, so anything it writes to the bind-mounted
# /src lands root-owned on the host -- chown build output back to the
# invoking user so `make clean` can actually remove it.
HOST_UID      := $(shell id -u)
HOST_GID      := $(shell id -g)

# Shared mount/workdir args for any container using the dev image.
DOCKER_GO_RUN := docker run --rm \
	-v "$(CURDIR)":/src \
	-v $(GOCACHE_VOL):/root/.cache/go-build \
	-v $(GOMOD_VOL):/root/go/pkg/mod \
	-w /src

.PHONY: dev-image build run debug test lint fmt tidy clean clean-volumes clean-image help

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

dev-image: ## Build the local dev/debug image (Go toolchain + Delve pre-installed)
	docker build -f Dockerfile.dev -t $(DEV_IMAGE) .

build: dev-image ## Compile a dev binary to ./bin/tenken-cli (appears on host via bind mount)
	$(DOCKER_GO_RUN) $(DEV_IMAGE) sh -c "go build -o bin/$(BIN_NAME) ./cmd/$(BIN_NAME) && chown -R $(HOST_UID):$(HOST_GID) bin"

run: dev-image ## Compile+run in one shot, no binary left anywhere (pass args: make run ARGS="--org foo")
	$(DOCKER_GO_RUN) $(DEV_IMAGE) go run ./cmd/$(BIN_NAME) $(ARGS)

debug: dev-image ## Start a headless Delve debug session on :2345, attach your IDE's remote debugger
	docker run --rm -it \
		-v "$(CURDIR)":/src \
		-v $(GOCACHE_VOL):/root/.cache/go-build \
		-v $(GOMOD_VOL):/root/go/pkg/mod \
		-w /src \
		-p 2345:2345 \
		--security-opt="seccomp=unconfined" \
		$(DEV_IMAGE) \
		dlv debug --headless --listen=:2345 --api-version=2 --accept-multiclient ./cmd/$(BIN_NAME)

test: dev-image ## Run go test ./... inside the container (no live GitHub API calls; see CLAUDE.md)
	$(DOCKER_GO_RUN) $(DEV_IMAGE) go test ./...

lint: ## Run golangci-lint inside the container (separate image, not the dev image)
	docker run --rm \
		-v "$(CURDIR)":/src \
		-w /src \
		$(LINT_IMAGE) golangci-lint run ./...

fmt: dev-image ## Run gofmt -l -w across the repo
	$(DOCKER_GO_RUN) $(DEV_IMAGE) gofmt -l -w .

tidy: dev-image ## Run go mod tidy inside the container
	$(DOCKER_GO_RUN) $(DEV_IMAGE) go mod tidy

clean: ## Remove the dev binary from the host
	rm -rf bin/

clean-volumes: ## Delete the Docker-side Go build/module caches (frees disk, next build is slow again)
	docker volume rm $(GOCACHE_VOL) $(GOMOD_VOL)

clean-image: ## Remove the local dev/debug image (forces a rebuild on next use)
	docker rmi $(DEV_IMAGE)
