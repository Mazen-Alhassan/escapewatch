#!/bin/sh
# Benign baseline workload.
#
# This is the ordinary activity a normal container does: run programs, read and
# write files, open network connections, spawn children, install-like package
# churn. It exists so every probe has a measured false positive count against
# realistic noise, rather than a claim of zero backed by nothing.
#
# It deliberately includes the operations closest to an escape without being
# one: lots of process exec (near the runtime-init path), file opens (near the
# release_agent probe), and outbound connects (near the docker.sock probe). If a
# probe is going to misfire, this is where it shows up.

set -u
REPS="${1:-40}"

i=0
while [ "$i" -lt "$REPS" ]; do
	# process exec, the highest-frequency thing a container does
	/bin/true
	/bin/echo "tick $i" >/dev/null
	ls -la /usr/bin >/dev/null 2>&1
	cat /etc/hostname >/dev/null 2>&1
	id >/dev/null 2>&1

	# ordinary file writes to a normal location
	echo "log line $i" >> /tmp/app.log
	head -c 4096 /dev/urandom > /tmp/data.bin 2>/dev/null
	rm -f /tmp/data.bin

	# read a config-like file, the sort of open the file probe sees constantly
	cat /etc/resolv.conf >/dev/null 2>&1
	cat /proc/self/status >/dev/null 2>&1
	cat /proc/self/cgroup >/dev/null 2>&1

	# a normal outbound connection attempt to a non-runtime socket
	(echo test | nc -w1 127.0.0.1 9 >/dev/null 2>&1) || true

	# spawn a short pipeline, exercising fork and exec lineage
	ps aux 2>/dev/null | wc -l >/dev/null 2>&1

	i=$((i + 1))
done

echo "  [benign] completed $REPS reps of ordinary container activity"
