# two_factor_service.py
from enum import Enum
from crypto_utils import TOTPUtils
from user_repository import User

class TwoFactorResult(Enum):
    SUCCESS = "SUCCESS"
    INVALID_OTP = "INVALID_OTP"
    NOT_CONFIGURED = "NOT_CONFIGURED"

class TwoFactorService:
    def verify(self, user: User, otp: str) -> TwoFactorResult:
        if not user.totp_secret:
            return TwoFactorResult.NOT_CONFIGURED
        return TwoFactorResult.SUCCESS if TOTPUtils.verify_otp(user.totp_secret, otp) else TwoFactorResult.INVALID_OTP

    def current_otp(self, user: User) -> str:
        return TOTPUtils.generate_otp(user.totp_secret)
