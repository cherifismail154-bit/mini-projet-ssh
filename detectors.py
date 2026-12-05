from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from models import LogEntry, EventType


class Severity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Alert:
    severity: Severity
    rule_type: str
    ip: str
    event_count: int
    start_time: datetime
    end_time: datetime
    description: str


class Detector(ABC):
    @abstractmethod
    def detect(self, entries: list) -> list:
        pass


class BruteForceDetector(Detector):
    """Detecte N echecs depuis une meme IP dans une fenetre de T minutes."""

    def __init__(self, threshold=5, window_minutes=10):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries):
        alerts = []
        ip_events = defaultdict(list)

        for entry in entries:
            if entry.event_type in (EventType.FAILED_PASSWORD, EventType.FAILED_INVALID_USER):
                ip_events[entry.ip].append(entry)

        for ip, events in ip_events.items():
            events.sort(key=lambda e: e.timestamp)
            window = deque()

            for event in events:
                window.append(event)
                # Retirer les evenements hors fenetre
                while window and (event.timestamp - window[0].timestamp) > self.window:
                    window.popleft()

                if len(window) >= self.threshold:
                    alerts.append(Alert(
                        severity=Severity.HIGH,
                        rule_type="brute_force",
                        ip=ip,
                        event_count=len(window),
                        start_time=window[0].timestamp,
                        end_time=event.timestamp,
                        description=f"Brute force: {len(window)} echecs depuis {ip} en {self.window.total_seconds()/60:.0f} min",
                    ))
                    window.clear()

        return alerts


class UserEnumerationDetector(Detector):
    """Detecte une IP qui essaie K noms d utilisateurs distincts."""

    def __init__(self, min_users=5):
        self.min_users = min_users

    def detect(self, entries):
        alerts = []
        ip_data = defaultdict(lambda: {"users": set(), "events": []})

        for entry in entries:
            if entry.event_type in (EventType.FAILED_PASSWORD, EventType.FAILED_INVALID_USER):
                ip_data[entry.ip]["users"].add(entry.username)
                ip_data[entry.ip]["events"].append(entry)

        for ip, data in ip_data.items():
            if len(data["users"]) >= self.min_users:
                events = sorted(data["events"], key=lambda e: e.timestamp)
                alerts.append(Alert(
                    severity=Severity.MEDIUM,
                    rule_type="user_enumeration",
                    ip=ip,
                    event_count=len(events),
                    start_time=events[0].timestamp,
                    end_time=events[-1].timestamp,
                    description=f"Enumeration: {ip} a teste {len(data['users'])} utilisateurs distincts",
                ))

        return alerts


class CompromiseDetector(Detector):
    """Detecte une connexion reussie apres des echecs depuis la meme IP."""

    def __init__(self, window_minutes=30):
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries):
        alerts = []
        ip_failures = defaultdict(list)

        sorted_entries = sorted(entries, key=lambda e: e.timestamp)

        for entry in sorted_entries:
            if entry.event_type in (EventType.FAILED_PASSWORD, EventType.FAILED_INVALID_USER):
                ip_failures[entry.ip].append(entry)

            elif entry.event_type == EventType.ACCEPTED:
                failures = ip_failures.get(entry.ip, [])
                recent = [f for f in failures if (entry.timestamp - f.timestamp) <= self.window]

                if recent:
                    alerts.append(Alert(
                        severity=Severity.CRITICAL,
                        rule_type="compromise",
                        ip=entry.ip,
                        event_count=len(recent) + 1,
                        start_time=recent[0].timestamp,
                        end_time=entry.timestamp,
                        description=f"COMPROMISSION POSSIBLE: {entry.ip} a reussi apres {len(recent)} echecs (user: {entry.username})",
                    ))

        return alerts


class DetectionEngine:
    """Orchestre tous les detecteurs et trie les alertes."""

    def __init__(self, detectors: list):
        self.detectors = detectors

    def run(self, entries: list) -> list:
        all_alerts = []
        for detector in self.detectors:
            all_alerts.extend(detector.detect(entries))

        # Tri par severite (decroissant) puis par date
        all_alerts.sort(key=lambda a: (-a.severity.value, a.start_time))
        return all_alerts
