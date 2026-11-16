#!/usr/bin/env bash
# One-terminal end-to-end test of the eBPF probe. No juggling terminals, so the order is always right.
# Needs: Docker, the Celery worker and the API already running (see the startup commands).
# Run from the project root:   bash scripts/ebpf_selftest.sh
set -u -o pipefail                     # so "grep | sed || echo NOTHING" reports an empty grep
cd "$(dirname "$0")/.."
source scripts/test_env.sh > /dev/null

LOG=/tmp/aegis_probe_selftest.log
KLOG=/tmp/aegis_kernel_selftest.log
MARKER=/tmp/aegis_marker_$$           # a unique program name, so we can find exactly this exec

echo "[1/6] API health check"
curl -sf http://127.0.0.1:8000/health || { echo "  API is DOWN. Start 'fastapi dev app/main.py' first."; exit 1; }
echo

echo "[2/6] Kernel check with bpftrace (no Python, no API involved)"
echo "      Uses the same hook as the probe (sched:sched_process_exec), filtered to our marker."
sudo -v                                 # ask for the password once, up front
sudo timeout 10 bpftrace -e '
BEGIN { printf("ATTACHED\n"); }
tracepoint:sched:sched_process_exec
/strncmp(str(args->filename), "/tmp/aegis_marker", 17) == 0/
{ printf("KERNEL SAW: %s pid=%d cpu=%d file=[%s]\n", comm, pid, cpu, str(args->filename)); }' > "$KLOG" 2>&1 &
for i in $(seq 1 30); do grep -q "ATTACHED" "$KLOG" 2>/dev/null && break; sleep 0.5; done
grep -q "ATTACHED" "$KLOG" || { echo "  bpftrace did not attach:"; cat "$KLOG"; exit 1; }
cp /bin/true "${MARKER}_k"; "${MARKER}_k" > /dev/null 2>&1; rm -f "${MARKER}_k"
wait
grep -a "KERNEL SAW" "$KLOG" | sed 's/^/        /' || echo "        NOTHING -> the kernel hook did not see the marker"

echo "[3/6] Starting the probe in the background (output goes to $LOG)"
sudo /usr/bin/python3 -u -m agents.ebpf_probe > "$LOG" 2>&1 &
for i in $(seq 1 30); do grep -q "probe running" "$LOG" 2>/dev/null && break; sleep 1; done
grep -q "probe running" "$LOG" || { echo "  Probe did not start. Its output:"; cat "$LOG"; exit 1; }

echo "[4/6] Running the marker program from this bash: $MARKER"
cp /bin/true "$MARKER"; "$MARKER" > /dev/null 2>&1; rm -f "$MARKER"
sleep 3                                 # probe -> API -> Redis -> worker -> Postgres takes a moment

echo "[5/6] What the probe received for the marker (and the API's answer):"
grep -aE "aegis_marker|WARNING|unreachable|rejected" "$LOG" | sed 's/^/        /' \
  || echo "        NOTHING -> the probe never received the marker"

echo "[6/6] What reached the database for the marker:"
psql -h 127.0.0.1 -U aegis -d aegis -P pager=off -c \
  "SELECT ingested_at, raw->>'parent_comm' AS parent, raw->>'filename' AS file, outcome
   FROM event WHERE raw->>'filename' LIKE '/tmp/aegis_marker%' ORDER BY ingested_at DESC LIMIT 5;"

sudo pkill -INT -f "agents.ebpf_probe"  # stop the background probe
echo "Done. Full logs: $KLOG and $LOG"
