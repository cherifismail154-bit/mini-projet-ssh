import pytest
from datetime import datetime
from models import EventType, LogEntry
from log_parser import LogParser, parse_timestamp


def test_parse_timestamp():
    result = parse_timestamp("Dec 10 06:55:46")
    assert result == datetime(2024, 12, 10, 6, 55, 46)


def test_failed_invalid_user(tmp_path):
    log = tmp_path / "test.log"
    log.write_text(
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2\n"
    )
    parser = LogParser(str(log))
    entries = list(parser.parse())
    assert len(entries) == 1
    assert entries[0].event_type == EventType.FAILED_INVALID_USER
    assert entries[0].username == "webmaster"
    assert entries[0].ip == "173.234.31.186"

def test_failed_password(tmp_path):
    log = tmp_path / "test.log"
    log.write_text(
        "Dec 10 09:32:20 LabSZ sshd[24680]: Failed password for root from 183.62.140.253 port 56604 ssh2\n"
    )
    parser = LogParser(str(log))
    entries = list(parser.parse())
    assert len(entries) == 1
    assert entries[0].event_type == EventType.FAILED_PASSWORD
    assert entries[0].username == "root"

def test_accepted(tmp_path):
    log = tmp_path / "test.log"
    log.write_text(
        "Dec 10 07:08:28 LabSZ sshd[24208]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2\n"
    )
    parser = LogParser(str(log))
    entries = list(parser.parse())
    assert len(entries) == 1
    assert entries[0].event_type == EventType.ACCEPTED
    assert entries[0].username == "fztu"


def test_malformed_line(tmp_path):
    log = tmp_path / "test.log"
    log.write_text("ceci n'est pas un log valide\n")
    parser = LogParser(str(log))
    entries = list(parser.parse())
    assert len(entries) == 0
    assert parser.lines_ignored == 1



def test_counters(tmp_path):
    log = tmp_path / "test.log"
    log.write_text(
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2\n"
        "ligne invalide\n"
        "Dec 10 07:08:28 LabSZ sshd[24208]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2\n"
    )
    parser = LogParser(str(log))
    entries = list(parser.parse())
    stats = parser.get_stats()
    assert stats["lines_read"] == 3
    assert stats["lines_matched"] == 2
    assert stats["lines_ignored"] == 1