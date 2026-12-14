# DAST build. Requires the Go version named in go.mod, git and make.
GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
# Commit time rather than build time, so that builds are reproducible.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
DATE    := $(shell date -u -d @$(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/germanloera/dast/internal/buildinfo
LDFLAGS := -s -w -buildid= -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
FLAGS   := -mod=vendor -trimpath -buildvcs=false

export CGO_ENABLED = 0

.PHONY: all build dev amd64 arm64 release verify check fmt vet test race vuln test-vm test-desktops test-hardware test-devices test-storage test-docker test-virt test-maintenance clean

all: build

build: ## release-style binary for this machine, in build/dast
	$(GO) build $(FLAGS) -ldflags "$(LDFLAGS)" -o build/dast ./cmd/dast

dev: ## unstripped binary for debugging
	$(GO) build -mod=vendor -gcflags "all=-N -l" -o build/dast-dev ./cmd/dast

amd64 arm64:
	GOOS=linux GOARCH=$@ $(GO) build $(FLAGS) -ldflags "$(LDFLAGS)" -o build/dast-linux-$@ ./cmd/dast

release: amd64 arm64 ## both architectures and SHA256SUMS
	cd build && sha256sum dast-linux-amd64 dast-linux-arm64 > SHA256SUMS && cat SHA256SUMS

verify: ## check built binaries against SHA256SUMS
	cd build && sha256sum -c SHA256SUMS

check: fmt vet test race

fmt:
	@out=$$(gofmt -l cmd internal tests); if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet -mod=vendor ./...
	$(GO) vet -mod=vendor -tags vmtest ./tests/vm
	$(GO) vet -mod=vendor -tags vmtest,virt ./tests/vm
	$(GO) vet -mod=vendor -tags vmtest,maintenance ./tests/vm

test:
	$(GO) test -mod=vendor ./...

race: ## needs a C compiler
	@if command -v gcc >/dev/null; then CGO_ENABLED=1 $(GO) test -mod=vendor -race ./...; else echo "race: skipped, no C compiler"; fi

test-vm: amd64 ## system-modifying tests in disposable QEMU VMs
	$(GO) test -mod=vendor -tags vmtest -count=1 -v -timeout 80m ./tests/vm

test-desktops: amd64 ## installs and starts every desktop in VMs (about an hour, several GB)
	$(GO) test -mod=vendor -tags vmtest,desktops -run TestDesktops -count=1 -v -timeout 240m ./tests/vm

test-hardware: amd64 ## network changes in VMs with several network cards
	$(GO) test -mod=vendor -tags vmtest,hardware -run TestHardware -count=1 -v -timeout 240m ./tests/vm

test-devices: amd64 ## devices, firmware and graphics drivers in VMs, some with Secure Boot
	$(GO) test -mod=vendor -tags vmtest,devices -run TestDevices -count=1 -v -timeout 120m ./tests/vm

test-storage: amd64 ## partitions, filesystems, mounts, LVM and mirrors on extra disks of VMs
	$(GO) test -mod=vendor -tags vmtest,storage -run TestStorage -count=1 -v -timeout 90m ./tests/vm

test-docker: amd64 ## containers, images, networks and Compose in VMs, with a registry of their own
	$(GO) test -mod=vendor -tags vmtest,docker -run TestDocker -count=1 -v -timeout 90m ./tests/vm

test-virt: amd64 ## virtual machines inside VMs, and moving them between two VMs (6 GB of memory)
	$(GO) test -mod=vendor -tags vmtest,virt -run TestVirt -count=1 -v -timeout 180m ./tests/vm

test-maintenance: amd64 ## messages, SSH port, Cockpit, security audit and backups in VMs
	$(GO) test -mod=vendor -tags vmtest,maintenance -run TestMaintenance -count=1 -v -timeout 180m ./tests/vm

clean:
	rm -rf build
