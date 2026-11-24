import re

SSH_PATTERN = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) sshd(?:-session)?\[\d+\]: "   # OpenSSH 9.8+ logs logins from "sshd-session"
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)

def parse_ssh_line(line: str) -> dict | None:
    m = SSH_PATTERN.search(line)
    if m is None:
        return None
    return {
        "timestamp": m.group("ts"),
        "source": "auth_log",
        "host": m.group("host"),
        "user": m.group("user"),
        "source_ip": m.group("ip"),
        "event_type": "ssh_login",
        "outcome": "failure" if m.group("result") == "Failed" else "success",
        "raw": {"line": line},
    }