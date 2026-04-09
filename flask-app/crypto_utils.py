# crypto_utils.py
import hashlib, hmac, os, base64, time

class HashUtils:
    @staticmethod
    def generate(message: str) -> str:
        return hashlib.sha256(message.encode()).hexdigest()

    @staticmethod
    def verify(message: str, expected: str) -> bool:
        return hmac.compare_digest(HashUtils.generate(message), expected)


class HMACUtils:
    @staticmethod
    def generate(message: str, secret: str) -> str:
        return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def verify(message: str, secret: str, expected: str) -> bool:
        return hmac.compare_digest(HMACUtils.generate(message, secret), expected)


class TOTPUtils:
    STEP = 30
    DIGITS = 6

    @staticmethod
    def generate_secret() -> str:
        return base64.b32encode(os.urandom(20)).decode()

    @staticmethod
    def generate_otp(secret: str, timestamp: float = None) -> str:
        ts = timestamp if timestamp is not None else time.time()
        step = int(ts // TOTPUtils.STEP)
        key = base64.b32decode(secret, casefold=True)
        msg = step.to_bytes(8, "big")
        h = hmac.new(key, msg, hashlib.sha1).digest()
        offset = h[-1] & 0x0F
        code = ((h[offset] & 0x7F) << 24 | h[offset+1] << 16 |
                h[offset+2] << 8 | h[offset+3]) % (10 ** TOTPUtils.DIGITS)
        return str(code).zfill(TOTPUtils.DIGITS)

    @staticmethod
    def verify_otp(secret: str, otp: str, window: int = 1) -> bool:
        step = int(time.time() // TOTPUtils.STEP)
        for d in range(-window, window + 1):
            if hmac.compare_digest(TOTPUtils.generate_otp(secret, (step + d) * TOTPUtils.STEP), otp.strip()):
                return True
        return False
