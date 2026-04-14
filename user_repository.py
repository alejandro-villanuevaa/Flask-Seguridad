# user_repository.py
import hashlib, os, json
from dataclasses import dataclass
from typing import Dict, Optional

# ────────────────────────────────────────────────────────────────
# UTILIDAD DE HASH
# ────────────────────────────────────────────────────────────────
def _pbkdf2(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        100_000
    ).hex()

# ────────────────────────────────────────────────────────────────
# MODELO USER
# ────────────────────────────────────────────────────────────────
@dataclass
class User:
    username: str
    password_hash: str
    salt: str
    totp_secret: str

    def check_password(self, password: str) -> bool:
        return _pbkdf2(password, self.salt) == self.password_hash

# ────────────────────────────────────────────────────────────────
# REPOSITORIO CON JSON
# ────────────────────────────────────────────────────────────────
class UserRepository:
    def __init__(self):
        self._file = "data/users.json"
        self._users: Dict[str, User] = {}

        # Crear carpeta si no existe
        os.makedirs("data", exist_ok=True)

        # Cargar datos existentes
        self._load()

    # ────────────────────────────────────────────────────────────
    # CARGAR DESDE JSON
    # ────────────────────────────────────────────────────────────
    def _load(self):
        if not os.path.exists(self._file):
            # Crear archivo vacío si no existe
            with open(self._file, "w") as f:
                json.dump([], f)
            return

        with open(self._file, "r") as f:
            try:
                data = json.load(f)
                for u in data:
                    user = User(
                        username=u["username"],
                        password_hash=u["password_hash"],
                        salt=u["salt"],
                        totp_secret=u["totp_secret"]
                    )
                    self._users[user.username] = user
            except json.JSONDecodeError:
                # Si el JSON está corrupto, lo reinicia
                self._users = {}

    # ────────────────────────────────────────────────────────────
    # GUARDAR EN JSON
    # ────────────────────────────────────────────────────────────
    def _save(self):
        data = [
            {
                "username": u.username,
                "password_hash": u.password_hash,
                "salt": u.salt,
                "totp_secret": u.totp_secret
            }
            for u in self._users.values()
        ]

        with open(self._file, "w") as f:
            json.dump(data, f, indent=4)

    # ────────────────────────────────────────────────────────────
    # REGISTRAR USUARIO
    # ────────────────────────────────────────────────────────────
    def register(self, username: str, password: str, totp_secret: str) -> User:
        if username in self._users:
            raise ValueError(f"Usuario '{username}' ya existe.")

        salt = os.urandom(16).hex()
        user = User(
            username=username,
            password_hash=_pbkdf2(password, salt),
            salt=salt,
            totp_secret=totp_secret
        )

        self._users[username] = user
        self._save()  # 🔥 persistencia

        return user

    # ────────────────────────────────────────────────────────────
    # BUSCAR USUARIO
    # ────────────────────────────────────────────────────────────
    def find(self, username: str) -> Optional[User]:
        return self._users.get(username)

    # ────────────────────────────────────────────────────────────
    # LISTAR USUARIOS
    # ────────────────────────────────────────────────────────────
    def list_all(self) -> list:
        return [
            {
                "username": u.username,
                "totp_secret": u.totp_secret
            }
            for u in self._users.values()
        ]