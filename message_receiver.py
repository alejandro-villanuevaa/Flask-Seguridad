# message_receiver.py
import json, os
from enum import Enum
from crypto_utils import HashUtils, HMACUtils
from message_sender import SecureMessage

# ────────────────────────────────────────────────────────────────
# RESULTADOS DE INTEGRIDAD
# ────────────────────────────────────────────────────────────────
class IntegrityResult(Enum):
    VALID = "VALID"
    HASH_MISMATCH = "HASH_MISMATCH"
    HMAC_MISMATCH = "HMAC_MISMATCH"
    MISSING_FIELDS = "MISSING_FIELDS"

# ────────────────────────────────────────────────────────────────
# VERIFICADOR
# ────────────────────────────────────────────────────────────────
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

# ────────────────────────────────────────────────────────────────
# RECEPTOR CON LOG PERSISTENTE
# ────────────────────────────────────────────────────────────────
class MessageReceiver:
    def __init__(self, secret: str):
        self._verifier = IntegrityVerifier(secret)
        self._file = "data/log.json"
        self.log = []

        # Crear carpeta si no existe
        os.makedirs("data", exist_ok=True)

        # Cargar log existente
        self._load()

    # ────────────────────────────────────────────────────────────
    # CARGAR LOG
    # ────────────────────────────────────────────────────────────
    def _load(self):
        if not os.path.exists(self._file):
            with open(self._file, "w") as f:
                json.dump([], f)
            return

        try:
            with open(self._file, "r") as f:
                self.log = json.load(f)
        except json.JSONDecodeError:
            self.log = []

    # ────────────────────────────────────────────────────────────
    # GUARDAR LOG
    # ────────────────────────────────────────────────────────────
    def _save(self):
        with open(self._file, "w") as f:
            json.dump(self.log, f, indent=4)

    # ────────────────────────────────────────────────────────────
    # RECIBIR MENSAJE
    # ────────────────────────────────────────────────────────────
    def receive(self, payload: dict) -> dict:
        msg = SecureMessage.from_dict(payload)

        result, desc = self._verifier.verify(msg)
        accepted = result == IntegrityResult.VALID

        entry = {
            "message_id": msg.message_id,
            "sender": msg.sender,
            "result": result.value,
            "description": desc,
            "accepted": accepted
        }

        # Insertar al inicio
        self.log.insert(0, entry)

        # 🔥 Guardar en JSON
        self._save()

        return {
            "accepted": accepted,
            "result": result.value,
            "description": desc,
            "output": f'Procesado: "{msg.content}" de {msg.sender}' if accepted else None
        }