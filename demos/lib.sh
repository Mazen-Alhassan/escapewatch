# Shared helpers for the escape trigger scripts.
#
# Each trigger performs the real syscall an escape technique starts with, but
# stops short of the part that would actually compromise the host. The probe
# fires on the attempt, so triggering the attempt is enough to prove detection,
# and it keeps the demos safe to run repeatedly.

say() { printf '  [trigger] %s\n' "$*"; }

# run_and_report runs a command, prints whether the syscall was reached, and
# never fails the script on a non-zero exit. Most of these are expected to be
# denied (EPERM) in a non-privileged container, and a denied syscall still
# fired the probe, which is the whole point: the agent alerts on the attempt.
run_and_report() {
	local label="$1"; shift
	if "$@" >/dev/null 2>&1; then
		say "$label: syscall succeeded"
	else
		say "$label: syscall attempted (rc=$?, denial is expected and still detected)"
	fi
}
