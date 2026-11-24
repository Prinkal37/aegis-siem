"""Auth-log tailer edge agent (DFD 1.0).

Follows /var/log/auth.log like `tail -F`, turns each SSH login line into an event with the parser,
and sends it to /api/v1/ingest with the agent token. Runs as a normal user in the 'adm' group
(least privilege: it can read the log but needs no root).

Run from the project root:   python -m agents.auth_tailer
"""
import os
import time

from agents.parsers import parse_ssh_line
from agents.sender import load_token, send_event

LOG_PATH = "/var/log/auth.log"
POLL_SECS = 0.2          # how often to check for new lines when the file is quiet


def follow(path):
    """Yield each new complete line appended to `path`. Survives log rotation."""
    f = open(path, errors="replace")
    f.seek(0, os.SEEK_END)                     # start at the end: only lines written from now on
    inode = os.fstat(f.fileno()).st_ino        # identity of the file we have open
    buf = ""
    while True:
        chunk = f.readline()
        if chunk:
            buf += chunk
            if buf.endswith("\n"):             # only hand over a complete line, never half of one
                yield buf.rstrip("\n")
                buf = ""
            continue
        # Nothing new. Was the log rotated (renamed and replaced, or truncated)?
        try:
            st = os.stat(path)
            if st.st_ino != inode or st.st_size < f.tell():
                f.close()
                f = open(path, errors="replace")   # the new file: read it from the start
                inode = os.fstat(f.fileno()).st_ino
                buf = ""
                continue
        except FileNotFoundError:
            pass                               # between rotation and the new file appearing
        time.sleep(POLL_SECS)


def main():
    token = load_token()
    print(f"Aegis auth-log tailer following {LOG_PATH}. Ctrl-C to stop.", flush=True)
    try:
        for line in follow(LOG_PATH):
            event = parse_ssh_line(line)
            if event is None:                  # most of auth.log is not SSH logins: skip it
                continue
            status = send_event(event, token)
            print(f"{event['outcome']} {event['user']}@{event['source_ip']} -> API {status}", flush=True)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
