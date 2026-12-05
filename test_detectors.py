import pytest
from datetime import datetime
from models import LogEntry, EventType
from detectors import (
    BruteForceDetector, UserEnumerationDetector,
    CompromiseDetector, DetectionEngine, Severity,
)


def make_entry(minute, ip="1.2.3.4", user="root", event=EventType.FAILED_PASSWORD):
    return LogEntry(
        timestamp=datetime(2024, 12, 10, 10, minute, 0),
        ip=ip,
        username=user,
        event_type=event,
    )


# --- BruteForceDetector ---

def test_brute_force_positive():
    entries = [make_entry(i) for i in range(6)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)
    alerts = detector.detect(entries)
    assert len(alerts) >= 1
    assert alerts[0].rule_type == "brute_force"
    assert alerts[0].severity == Severity.HIGH


def test_brute_force_negative():
    entries = [make_entry(i) for i in range(3)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)
    alerts = detector.detect(entries)
    assert len(alerts) == 0


def test_brute_force_threshold_exact():
    entries = [make_entry(i) for i in range(5)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)
    alerts = detector.detect(entries)
    assert len(alerts) == 1


# --- UserEnumerationDetector ---

def test_user_enum_positive():
    entries = [make_entry(i, user=f"user{i}") for i in range(6)]
    detector = UserEnumerationDetector(min_users=5)
    alerts = detector.detect(entries)
    assert len(alerts) == 1
    assert alerts[0].rule_type == "user_enumeration"


def test_user_enum_negative():
    entries = [make_entry(i, user="root") for i in range(10)]
    detector = UserEnumerationDetector(min_users=5)
    alerts = detector.detect(entries)
    assert len(alerts) == 0


# --- CompromiseDetector ---

def test_compromise_positive():
    entries = [
        make_entry(0),
        make_entry(1),
        make_entry(2),
        make_entry(3, event=EventType.ACCEPTED),
    ]
    detector = CompromiseDetector(window_minutes=30)
    alerts = detector.detect(entries)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL


def test_compromise_negative():
    entries = [make_entry(i) for i in range(5)]
    detector = CompromiseDetector(window_minutes=30)
    alerts = detector.detect(entries)
    assert len(alerts) == 0


# --- DetectionEngine ---

def test_engine_sorts_by_severity():
    entries = [
        make_entry(i, user=f"user{i}") for i in range(6)
    ] + [
        make_entry(7, event=EventType.ACCEPTED),
    ]
    engine = DetectionEngine([
        BruteForceDetector(threshold=5, window_minutes=10),
        UserEnumerationDetector(min_users=5),
        CompromiseDetector(window_minutes=30),
    ])
    alerts = engine.run(entries)
    assert len(alerts) >= 2
    assert alerts[0].severity.value >= alerts[-1].severity.value
