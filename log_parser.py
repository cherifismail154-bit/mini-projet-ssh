import re
from pathlib import Path
from datetime import datetime
from models import LogEntry, EventType

YEAR = 2024

PATTERNS = {
    EventType.FAILED_INVALID_USER: re.compile(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*Failed password for invalid user (\S+) from (\S+)"
    ),
    EventType.FAILED_PASSWORD: re.compile(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*Failed password for (\S+) from (\S+)"
    ),
    EventType.ACCEPTED: re.compile(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*Accepted password for (\S+) from (\S+)"
    ),
    EventType.FAILED_NONE: re.compile(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*Failed none for (?:invalid user )?(\S+) from (\S+)"
    ),
    EventType.BREAK_IN_ATTEMPT: re.compile(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*POSSIBLE BREAK-IN ATTEMPT.*from (\S+)"
    ),
}


def parse_timestamp(ts_str: str) -> datetime:
    """Convertit 'Dec 10 06:55:46' en objet datetime avec l'année fixée."""
    return datetime.strptime(f"{YEAR} {ts_str}", "%Y %b %d %H:%M:%S")


class LogParser:
    """Parseur de logs SSH. Lit ligne par ligne avec un générateur."""

    def __init__(self, filepath: str):
        self.filepath = Path(filepath)
        self.lines_read = 0
        self.lines_matched = 0
        self.lines_ignored = 0

    def parse(self):
        """Générateur qui yield des LogEntry pour chaque ligne reconnue."""
        with self.filepath.open(encoding="utf-8") as f:
            for line in f:
                self.lines_read += 1
                entry = self._parse_line(line.strip())
                if entry:
                    self.lines_matched += 1
                    yield entry
                else:
                    self.lines_ignored += 1

    def _parse_line(self, line: str):
        """Essaie chaque regex. Retourne un LogEntry ou None."""
        for event_type, pattern in PATTERNS.items():
            match = pattern.search(line)
            if match:
                groups = match.groups()

                if event_type == EventType.BREAK_IN_ATTEMPT:
                    ts = parse_timestamp(groups[0])
                    ip = groups[1]
                    username = "N/A"
                else:
                    ts = parse_timestamp(groups[0])
                    username = groups[1]
                    ip = groups[2]

                return LogEntry(
                    timestamp=ts,
                    ip=ip,
                    username=username,
                    event_type=event_type,
                )
        return None

    def get_stats(self) -> dict:
        """Retourne les compteurs après le parsing."""
        return {
            "lines_read": self.lines_read,
            "lines_matched": self.lines_matched,
            "lines_ignored": self.lines_ignored,
        }