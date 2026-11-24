from agents.parsers import parse_ssh_line
from app.schemas import SecurityEvent

# Three fixed lines with known right answers. The test checks the PARSER, not whether a login worked:
# we wrote these lines ourselves, so we know exactly what a correct parser must pull out of each one.
ACCEPTED = "2026-11-14T12:02:10.000001+05:30 pd-LOQ-15ARP9 sshd[4400]: Accepted password for pd from 10.0.0.5 port 50022 ssh2"
FAILED_INVALID = "2026-11-14T12:01:02.123456+05:30 pd-LOQ-15ARP9 sshd[4321]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2"
# OpenSSH 9.8+ (Ubuntu 26.04 ships OpenSSH 10) logs logins from a process called "sshd-session", not "sshd".
SSHD_SESSION = "2026-11-23T21:30:00.000001+05:30 pd-LOQ-15ARP9 sshd-session[51234]: Failed password for invalid user fakeuser from 127.0.0.1 port 40222 ssh2"
CRON_NOISE = "2026-11-15T11:30:01.474745+05:30 pd-LOQ-15ARP9 CRON[36180]: pam_unix(cron:session): session closed for user root"


def test_accepted_login_is_success():
    # Act
    result = parse_ssh_line(ACCEPTED)
    # Assert
    assert result is not None
    assert result["outcome"] == "success"
    assert result["user"] == "pd"
    assert result["source_ip"] == "10.0.0.5"
    assert result["host"] == "pd-LOQ-15ARP9"


# Attack line: a failed password for a user that doesn't exist (typical brute force).
# The key check is user == "admin": without (?:invalid user )? in the regex, the parser would
# wrongly report the user as "invalid". The last line feeds the result into the real API model,
# proving the parser's output would pass the API's validation (no 422).
def test_failed_invalid_user_is_failure():
    result = parse_ssh_line(FAILED_INVALID)
    assert result is not None
    assert result["outcome"] == "failure"
    assert result["user"] == "admin"
    assert result["source_ip"] == "203.0.113.7"
    SecurityEvent(**result)      # raises (and fails the test) if the API would reject this event


# Noise line: a real CRON line copied from /var/log/auth.log. Most of auth.log is not SSH logins,
# so the parser must ignore it by returning None, not crash and not invent an event.
def test_non_ssh_line_is_ignored():
    assert parse_ssh_line(CRON_NOISE) is None


# Real lines on this machine come from "sshd-session". If the regex only knew "sshd", every real
# failed login would be silently ignored and brute force would never be detected.
def test_sshd_session_line_is_parsed():
    result = parse_ssh_line(SSHD_SESSION)
    assert result is not None
    assert result["outcome"] == "failure"
    assert result["user"] == "fakeuser"
    assert result["source_ip"] == "127.0.0.1"
