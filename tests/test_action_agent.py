import subprocess

from agents import action_agent
from agents.action_agent import act, block_command

# Each test replaces subprocess.run with a fake that records calls, so no real firewall rule is ever made.


def _record_calls(monkeypatch):
    calls = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args[0], 0, stdout="Rule inserted", stderr="")

    monkeypatch.setattr(action_agent.subprocess, "run", fake_run)
    return calls


# v4's test: an injection payload is refused before anything runs (SEC-2 + REQ-3.2).
def test_injection_payload_is_refused(monkeypatch):
    calls = _record_calls(monkeypatch)
    result, detail = act("1.1.1.1; rm -rf /", dry_run=False)
    assert result == "failed"
    assert calls == []                         # nothing was executed


# SEC-3: our own machine is never blocked, even in live mode.
def test_whitelisted_ip_is_skipped(monkeypatch):
    calls = _record_calls(monkeypatch)
    result, detail = act("127.0.0.1", dry_run=False)
    assert result == "skipped"
    assert detail == "whitelisted"
    assert calls == []


# Dry run logs the command but runs nothing.
def test_dry_run_runs_nothing(monkeypatch):
    calls = _record_calls(monkeypatch)
    result, detail = act("203.0.113.7", dry_run=True)
    assert result == "skipped"
    assert "ufw" in detail
    assert calls == []


# Live mode: ufw is called with an argument LIST and no shell, and the IP is its own last argument.
def test_live_block_uses_argument_list(monkeypatch):
    calls = _record_calls(monkeypatch)
    result, _ = act("203.0.113.7", dry_run=False)
    assert result == "blocked"
    (args, kwargs), = calls
    assert args[0] == block_command("203.0.113.7")
    assert args[0][-1] == "203.0.113.7"
    assert kwargs.get("shell", False) is False
