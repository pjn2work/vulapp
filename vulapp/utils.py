"""Utility functions for the application."""
import pyotp
import base64
import json
from datetime import datetime
from time import sleep
from flask import request, session
from jose import jwe
from vulapp.config import MLE_KID, MLE_PUBLIC_KEY, MLE_PRIVATE_KEY


class WeakTOTP(pyotp.TOTP):
    """TOTP that accepts short secrets.

    pyotp >= 2.10 rejects secrets under 112 bits ("Secrets must be at least 112 bits
    after decoding"). The app's TOTP_SEED (and seeds testers bring) are 80-bit, which is
    what most authenticator setups use. Older pyotp versions ignore this attribute.
    """
    min_secret_length_bits = 0


def get_otp(seed_b32: str = "", seed_hex: str = "") -> dict:
    """
    Generate OTP code from seed in base32 or hex format.

    Args:
        seed_b32: OTP seed as base32 string
        seed_hex: OTP seed as hex string (plain text, not bytes)

    Returns:
        dict with keys: seed_b32, seed_hex, otp_code, time_remaining
    """
    # Normalise input: authenticator apps show seeds grouped with spaces, and copied
    # values often carry stray whitespace/newlines or lowercase letters, which
    # base64.b32decode / bytes.fromhex reject.
    seed_b32 = "".join((seed_b32 or "").split()).upper().rstrip('=')
    seed_hex = "".join((seed_hex or "").split()).lower()

    # If both are None, generate a new seed
    if len(seed_b32) + len(seed_hex) == 0:
        seed_b32 = pyotp.random_base32()

    # If only seed_hex is None, convert from seed_b32
    if seed_hex == "":
        # Add padding if needed for base32 decoding
        padding = (8 - len(seed_b32) % 8) % 8
        seed_b32_padded = seed_b32 + '=' * padding
        seed_bytes = base64.b32decode(seed_b32_padded)
        seed_hex = seed_bytes.hex()

    # If only seed_b32 is None, convert from seed_hex
    if seed_b32 == "":
        seed_bytes = bytes.fromhex(seed_hex)
        seed_b32 = base64.b32encode(seed_bytes).decode('utf-8').rstrip('=')

    # Generate OTP code using the base32 seed
    totp = WeakTOTP(seed_b32)
    otp_code = totp.now()
    time_remaining = (totp.interval - datetime.now().timestamp()) % totp.interval

    if time_remaining < 3.0:
        sleep(time_remaining)
        return get_otp(seed_b32=seed_b32, seed_hex=seed_hex)
    if not totp.verify(otp_code):
        raise ValueError(f"Seed string b32='{seed_b32}' and hex='{seed_hex}' fails with otp code '{otp_code}'")

    return {
        'seed_b32': seed_b32,
        'seed_hex': seed_hex,
        'otp_code': otp_code,
        'time_remaining': time_remaining
    }


def get_echo() -> dict:
    """Get request echo data for logging/debugging."""
    echo_data = {
        "scheme": request.scheme,
        "is_https": request.is_secure,
        "full_url": request.url,
        "path": request.path,
        "method": request.method,
        "headers": dict(request.headers),
        "query_params": dict(request.args),
        "payload": request.get_data(as_text=True),
        "session": {k: v for k, v in session.items()},
        "cookies": {k: v for k, v in request.cookies.items()}
    }

    auth = request.authorization
    if auth:
        echo_data["basic-auth"] = {
            "username": auth.username,
            "password": auth.password,
        }
    return echo_data


def jwe_encrypt(payload: dict) -> str:
    """Encrypt a dict payload as a JWE compact token using RSA-OAEP + A256GCM."""
    plaintext = json.dumps(payload).encode()
    token = jwe.encrypt(
        plaintext,
        MLE_PUBLIC_KEY,
        algorithm="RSA-OAEP",
        encryption="A256GCM",
        cty="application/json",
        kid=MLE_KID,
    )
    return token.decode() if isinstance(token, bytes) else token


def jwe_decrypt(token: str) -> dict:
    """Decrypt a JWE compact token and return the payload as a dict."""
    plaintext = jwe.decrypt(token, MLE_PRIVATE_KEY)
    return json.loads(plaintext)


def dict2str(d: dict) -> str:
    """Convert dictionary to formatted JSON string."""
    return json.dumps(d, indent=2)
