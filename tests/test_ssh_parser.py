from agents.parsers import parse_ssh_line
from app.schemas import SecurityEvent

ACCEPTED = "2026-11-14T12:02:10.000001+05:30 pd-LOQ-15ARP9 sshd[4400]: Accepted password for pd from 10.0.0.5 port 50022 ssh2"

def test_accepted_login_is_success():
    # Act 
    result = parse_ssh_line(ACCEPTED)
    # Assert 
    assert result is not None
    assert result["outcome"] == "success"
    assert result["user"] == "pd"
    assert result["source_ip"] == "10.0.0.5"
    assert result["host"] == "pd-LOQ-15ARP9"