# user_repository.py
import hashlib, os
from dataclasses import dataclass, field
from typing import Dict, Optional

def _pbkdf2(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()

@dataclass
class User:
    username: str
    password_hash: str
    salt: str
    totp_secret: str

    def check_password(self, password: str) -> bool:
        return _pbkdf2(password, self.salt) == self.password_hash

class UserRepository:
    def __init__(self):
        self._users: Dict[str, User] = {}

    def register(self, username: str, password: str, totp_secret: str) -> User:
        if username in self._users:
            raise ValueError(f"Usuario '{username}' ya existe.")
        salt = os.urandom(16).hex()
        user = User(username, _pbkdf2(password, salt), salt, totp_secret)
        self._users[username] = user
        return user

    def find(self, username: str) -> Optional[User]:
        return self._users.get(username)

    def list_all(self) -> list:
        return [{"username": u, "totp_secret": self._users[u].totp_secret}
                for u in self._users]
