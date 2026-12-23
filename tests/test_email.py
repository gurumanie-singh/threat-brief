"""The email is quiet until it is set up, and loud when it fails."""

from datetime import timedelta

import pytest
from conftest import NOW, record

from scripts import process_articles, run_daily, scheduler, send_email

SECRETS = {"EMAIL_SENDER": "me@example.com", "EMAIL_PASSWORD": "secret-word", "EMAIL_RECEIVER": "you@example.com"}


@pytest.fixture
def ready(workspace, monkeypatch):
    for name, value in SECRETS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("FORCE_RUN", "true")
    monkeypatch.setattr(send_email, "now_utc", lambda: NOW)
    process_articles.process(now=NOW, incoming=[record("Hackers exploit critical Cisco flaw in attacks")])
    monkeypatch.setattr(run_daily, "process", lambda: None)
    monkeypatch.setattr(run_daily, "generate_site", lambda: None)
    return workspace


def test_not_set_up_is_not_an_error(workspace, monkeypatch, capsys):
    for name in SECRETS:
        monkeypatch.delenv(name, raising=False)
    assert run_daily.main() == 0
    assert "Email is off" in capsys.readouterr().out


def test_a_failed_send_turns_the_job_red_and_hides_the_password(ready, monkeypatch, capsys):
    def fail(message):
        raise RuntimeError("login failed for secret-word")

    monkeypatch.setattr(run_daily, "send", fail)
    assert run_daily.main() == 1
    assert "secret-word" not in capsys.readouterr().out
    assert "last_email_date" not in scheduler.load_state()


def test_a_sent_email_is_remembered(ready, monkeypatch):
    sent = []
    monkeypatch.setattr(run_daily, "send", sent.append)
    assert run_daily.main() == 0
    assert "Hackers exploit critical Cisco flaw" in sent[0]["html"] and "Cisco" in sent[0]["text"]
    monkeypatch.setenv("FORCE_RUN", "")
    assert run_daily.main() == 0 and len(sent) == 1


def test_covers_the_whole_last_day_not_just_this_morning(ready):
    process_articles.process(now=NOW, incoming=[record("Acme confirms a large data breach", hours_ago=20)])
    assert "Acme confirms a large data breach" in send_email.prepare()["html"]


def test_due_once_a_day_after_seven_local_time(workspace):
    six = NOW.replace(hour=12)      # 06:00 in Chicago
    eight = NOW.replace(hour=14)    # 08:00 in Chicago
    assert scheduler.email_due(now=six)[0] is False
    assert scheduler.email_due(now=eight)[0] is True
    scheduler.mark_email_sent(now=eight)
    assert scheduler.email_due(now=eight + timedelta(hours=5))[0] is False
    assert scheduler.email_due(now=eight + timedelta(days=1))[0] is True
