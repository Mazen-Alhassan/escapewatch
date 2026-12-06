# escapewatch build and run pipeline.
#
# The kernel side is compiled inside a container because the development host is
# macOS, whose Apple clang has no bpf target. The Go side builds natively. A
# full detection run and the overhead benchmark need Docker and a real Linux
# kernel, which Docker Desktop provides on macOS and which is native in CI.

SHELL := /bin/bash
ARCH ?= arm64
BPF_IMAGE := escapewatch-bpf:latest
GO_LDFLAGS := -s -w

.PHONY: all bpf-image bpf build agent trigger bench test run bench-run report hero clean tools

all: build test

## ---- toolchain ----

bpf-image:
	docker build -q -f build/Dockerfile.bpf -t $(BPF_IMAGE) build/ >/dev/null

# vmlinux.h is committed, so a normal build does not need bpftool. Regenerate it
# from the running kernel's own BTF only when the target kernel changes.
vmlinux:
	docker run --rm -v /sys/kernel/btf:/btf:ro -v "$(PWD)/bpf":/out $(BPF_IMAGE) \
		sh -c 'bpftool btf dump file /btf/vmlinux format c > /out/vmlinux.h'

## ---- compile ----

# Compile the CO-RE object. Committed so a clone can run the agent without the
# clang toolchain, but regenerated here whenever the probe source changes.
bpf: bpf-image
	docker run --rm -v "$(PWD)":/src $(BPF_IMAGE) sh -c '\
		clang-17 -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
		  -Wall -Wno-unused-function -Wno-compare-distinct-pointer-types \
		  -I/src/bpf -c /src/bpf/escapewatch.bpf.c \
		  -o /src/agent/loader/objs/escapewatch.bpf.o'
	@echo "built agent/loader/objs/escapewatch.bpf.o"

agent:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags="$(GO_LDFLAGS)" \
		-o build/escapewatch ./cmd/escapewatch

trigger:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags="$(GO_LDFLAGS)" \
		-o build/trigger ./demos/trigger

bench:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags="$(GO_LDFLAGS)" \
		-o build/bench ./demos/bench

# Everything a run needs. Assumes the committed BPF object is current; run
# `make bpf` first if you changed the probe source.
build: agent trigger bench

## ---- test ----

# Unit tests run on the host with no kernel, because the rule, correlation, and
# enrichment logic is deliberately kept free of any eBPF dependency.
test:
	go test ./agent/model/... ./agent/rules/... ./agent/correlate/... \
		./agent/enrich/... ./agent/export/... -count=1

## ---- run ----

# A full detection run against the real kernel, producing data/results.json.
run: bpf build
	python3 demos/orchestrate.py

# Attach the overhead numbers to data/results.json.
bench-run: build
	python3 demos/benchmark.py

## ---- report ----

report:
	python3 report/render.py data/results.json docs/report.html

# The hero is a plain screenshot of the agent's real console output, which is
# what you would actually paste. The detailed dashboard lives at report.html.
hero:
	python3 report/hero_term.py data/results.json docs/hero.png
	python3 report/shoot.py docs/hero.term.html docs/hero.png ".term"

# The old designed-panel hero, kept as an alternate if you want it.
hero-panel: report
	python3 report/shoot.py docs/report.html docs/hero-panel.png "#hero"

# The live split-pane detection GIF, built from the same results.json.
gif:
	python3 report/gif.py data/results.json docs/detect.gif

clean:
	rm -f build/escapewatch build/trigger build/bench
	rm -f docs/report.html docs/hero.png docs/detect.gif
