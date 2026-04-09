# auth_service.py
from enum import Enum
from user_repository import UserRepository, User
from typing import Optional, Tuple

class AuthResult(Enum):
    SUCCESS = "SUCCESS"
    USER_NOT_FOUND = "USER_NOT_FOUND"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"

class AuthService:
    def __init__(self, repo: UserRepository):
        self._repo = repo

    def authenticate(self, username: str, password: str) -> Tuple[AuthResult, Optional[User]]:
        user = self._repo.find(username)
        if not user:
            return AuthResult.USER_NOT_FOUND, None
        if not user.check_password(password):
            return AuthResult.INVALID_CREDENTIALS, None
        return AuthResult.SUCCESS, user
