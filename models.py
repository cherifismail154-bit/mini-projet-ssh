from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class EventType(Enum):
    """Types d'événements SSH détectés dans les logs."""
    FAILED_PASSWORD = "failed_password"
    FAILED_INVALID_USER = "failed_invalid_user"
    ACCEPTED = "accepted"
    FAILED_NONE = "failed_none"           
    BREAK_IN_ATTEMPT = "break_in_attempt" 


@dataclass(frozen=True)
class LogEntry:
    """Une ligne de log SSH parsée. frozen=True la rend immuable."""
    timestamp: datetime
    ip: str
    username: str
    event_type: EventType