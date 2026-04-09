# message_sender.py
import uuid, time
from dataclasses import dataclass, field
from typing import Optional
from crypto_utils import HashUtils, HMACUtils

@dataclass
class SecureMessage:
    content: str
    sender: str
    message_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)
    hash_value: Optional[str] = None
    hmac_signature: Optional[str] = None

    def signable(self) -> str:
        return f"{self.message_id}:{self.sender}:{self.timestamp}:{self.content}"

    def to_dict(self) -> dict:
        return {
            "message_id": self.message_id,
            "content": self.content,
            "sender": self.sender,
            "timestamp": self.timestamp,
            "hash_value": self.hash_value,
            "hmac_signature": self.hmac_signature,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "SecureMessage":
        return cls(d["content"], d["sender"], d["message_id"],
                   d["timestamp"], d.get("hash_value"), d.get("hmac_signature"))

class MessageSender:
    def __init__(self, secret: str):
        self._secret = secret

    def send(self, content: str, sender: str) -> dict:
        msg = SecureMessage(content, sender)
        sig = msg.signable()
        msg.hash_value = HashUtils.generate(sig)
        msg.hmac_signature = HMACUtils.generate(sig, self._secret)
        return msg.to_dict()
