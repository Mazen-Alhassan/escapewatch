# data/sample

escapewatch does not take a file as input. Its input is a live Linux kernel,
observed through eBPF probes, so the reproducible sample here is not a dataset
but a set of triggers.

The reproducible input lives in `demos/`:

- `demos/trigger/` performs the real first move of each escape technique.
- `demos/benign/workload.sh` is the benign baseline the false-positive counts
  are measured against.
- `demos/orchestrate.py` drives the whole scripted timeline.

Run `make run` to reproduce `data/results.json` from scratch against your own
kernel. The committed `data/results.json` is the output of one real run, so a
reviewer can read what it found without standing up the lab.
