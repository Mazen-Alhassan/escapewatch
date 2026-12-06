# tests

The unit tests live next to the code they cover, which is the Go convention:

| Package | File | Covers |
|---------|------|--------|
| `agent/model` | `model_test.go` | wire-struct size tripwire, event decoding, severity ordering |
| `agent/enrich` | `enrich_test.go` | cgroup-path container-id extraction across runtimes, LRU and negative caching, k8s pod labels |
| `agent/rules` | `rules_test.go` | every rule, and the false-positive filters including the runtime-init one |
| `agent/correlate` | `correlate_test.go` | chain windowing, tgid and cgroup scoping, the slow-chain miss |
| `agent/export` | `export_test.go` | latency percentiles, worst-first alert sorting, dense timeline buckets |

Run them all with no kernel:

```
make test
```

They are deliberately free of any eBPF dependency, which is what lets them run in
CI on a plain runner. The kernel side is exercised by `make run` against a real
Linux kernel, and its output is committed as `data/results.json`.
