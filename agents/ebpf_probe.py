import os
import pwd
import socket
from datetime import datetime, timezone

from bcc import BPF
from agents.sender import load_token, send_event

BPF_PROGRAM = r"""
// Why sched_process_exec and not syscalls:sys_enter_execve:
// on this machine's kernel (7.0) the sys_enter_execve tracepoint only fired for programs started on CPU 0,
// so most commands were missed (proved with bpftrace on 17 Nov). sched_process_exec fires inside the
// kernel's exec code for every successful exec, on every CPU.

struct data_t {
    u32 pid;
    u32 uid;
    char comm[16];        // the program that just started (at this hook the name is already the new one)
    char parent[16];      // the process that started it, remembered at fork time
    char filename[256];
};

struct pcomm_t {
    char comm[16];
};

BPF_PERF_OUTPUT(events);
BPF_TABLE("lru_hash", u32, struct pcomm_t, parent_of, 10240);   // child pid -> parent name; LRU so it never fills up

// 1) When any process forks, remember the parent's name for the new child pid.
TRACEPOINT_PROBE(sched, sched_process_fork) {
    u32 child = args->child_pid;
    struct pcomm_t p = {};
    bpf_get_current_comm(&p.comm, sizeof(p.comm));                // at fork time, "current" is the parent
    parent_of.update(&child, &p);
    return 0;
}

// 2) When a program successfully starts, send pid, user, name, parent and path to user space.
TRACEPOINT_PROBE(sched, sched_process_exec) {
    struct data_t data = {};

    data.pid = args->pid;
    data.uid = bpf_get_current_uid_gid() & 0xffffffff;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    TP_DATA_LOC_READ_STR(data.filename, filename, sizeof(data.filename));   // path is stored inside the trace record

    struct pcomm_t *p = parent_of.lookup(&data.pid);
    if (p) {
        bpf_probe_read_kernel(&data.parent, sizeof(data.parent), p->comm);
        parent_of.delete(&data.pid);
    }

    events.perf_submit(args, &data, sizeof(data));
    return 0;
}
"""

HOST = socket.gethostname()
SUSPICIOUS_NAMES = {"nc", "wget"}
# Console only: these parents are known background noise (VS Code's cpuUsage.sh, Docker healthchecks).
# Their events are still SENT; they just aren't printed, so your own commands are visible on screen.
QUIET_PARENTS = {"cpuUsage.sh", "code", "containerd-shim", "runc", "runc:[2:INIT]"}


def is_suspicious(path: str) -> bool:
    return path.startswith("/tmp/") or os.path.basename(path) in SUSPICIOUS_NAMES


def username_for(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name     # 1000 → "pd", 0 → "root"
    except KeyError:
        return str(uid)                      # a uid with no account: keep the number


def build_event(data) -> dict:
    filename = data.filename.decode(errors="replace")
    comm = data.comm.decode(errors="replace")
    parent = data.parent.decode(errors="replace") or "?"   # "?" = started before the probe, so its fork wasn't seen
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),          # now, in UTC, as an ISO string
        "source": "ebpf",
        "host": HOST,
        "user": username_for(data.uid),               # the username for data.uid
        "event_type": "process_exec",
        "outcome": "suspicious" if is_suspicious(filename) else "observed",            # "suspicious" if is_suspicious(filename), else "observed"
        "raw": {"pid": data.pid, "uid": data.uid, "comm": comm, "parent_comm": parent, "filename": filename},
    }


def main():
    token = load_token()
    bpf = BPF(text=BPF_PROGRAM)              # compile + verifier check + load into the kernel

    def handle_event(cpu, raw_data, size):
        data = bpf["events"].event(raw_data) # raw bytes → an object with .pid, .uid, .comm, .filename
        event = build_event(data)
        status = send_event(event, token)    # 202 = accepted, a number = rejected, None = API down
        if event["raw"]["parent_comm"] not in QUIET_PARENTS and not event["raw"]["filename"].startswith("/snap/code/"):
            print(f"exec {event['raw']['filename']} (parent {event['raw']['parent_comm']}, "
                  f"user {event['user']}) -> {event['outcome']}, API {status}", flush=True)

    def handle_lost(lost_count):             # the kernel ring buffer overflowed: events were dropped
        print(f"WARNING: lost {lost_count} exec events (perf buffer full)", flush=True)

    # page_cnt=64: a bigger per-CPU ring so bursts of execs are not dropped while we wait on the API
    bpf["events"].open_perf_buffer(handle_event, page_cnt=64, lost_cb=handle_lost)
    print("Aegis eBPF probe running. Ctrl-C to stop.", flush=True)
    while True:
        try:
            bpf.perf_buffer_poll()           # wait for events, call handle_event for each
        except KeyboardInterrupt:
            break


if __name__ == "__main__":
    main()
