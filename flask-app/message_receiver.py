# message_receiver.py
from enum import Enum
from crypto_utils import HashUtils, HMACUtils
from message_sender import SecureMessage

class IntegrityResult(Enum):
    VALID = "VALID"
    HASH_MISMATCH = "HASH_MISMATCH"
    HMAC_MISMATCH = "HMAC_MISMATCH"
    MISSING_FIELDS = "MISSING_FIELDS"

class IntegrityVerifier:
    def __init__(self, secret: str):
        self._secret = secret

    def verify(self, msg: SecureMessage):
        if not msg.hash_value or not msg.hmac_signature:
            return IntegrityResult.MISSING_FIELDS, "Faltan campos de seguridad."
        sig = msg.signable()
        if not HashUtils.verify(sig, msg.hash_value):
            return IntegrityResult.HASH_MISMATCH, "Hash no coincide. Mensaje alterado."
        if not HMACUtils.verify(sig, self._secret, msg.hmac_signature):
            return IntegrityResult.HMAC_MISMATCH, "HMAC no coincide. Origen no verificado."
        return IntegrityResult.VALID, "Mensaje íntegro y auténtico."

class MessageReceiver:
    def __init__(self, secret: str):
        self._verifier = IntegrityVerifier(secret)
        self.log = []

    def receive(self, payload: dict) -> dict:
        msg = SecureMessage.from_dict(payload)
        result, desc = self._verifier.verify(msg)
        accepted = result == IntegrityResult.VALID
        entry = {"message_id": msg.message_id, "sender": msg.sender,
                 "result": result.value, "description": desc, "accepted": accepted}
        self.log.insert(0, entry)
        return {"accepted": accepted, "result": result.value, "description": desc,
                "output": f'Procesado: "{msg.content}" de {msg.sender}' if accepted else None}
