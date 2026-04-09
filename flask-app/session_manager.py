# session_manager.py
import os, time
from dataclasses import dataclass, field
from typing import Dict, Optional

@dataclass
class Session:
    session_id: str
    username: str
    created_at: float = field(default_factory=time.time)
    ttl: int = 3600

    def is_expired(self) -> bool:
        return (time.time() - self.created_at) > self.ttl

class SessionManager:
    def __init__(self):
        self._sessions: Dict[str, Session] = {}

    def create(self, username: str) -> Session:
        sid = os.urandom(32).hex()
        s = Session(sid, username)
        self._sessions[sid] = s
        return s

    def get(self, sid: str) -> Optional[Session]:
        s = self._sessions.get(sid)
        if s and s.is_expired():
            del self._sessions[sid]
            return None
        return s

    def invalidate(self, sid: str):
        self._sessions.pop(sid, None)
