
import os
import hmac
import secrets
import hashlib

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from dotenv import load_dotenv


# Load environment variables before accessing them.
load_dotenv()


# Secret key used to sign JWT tokens.
SECRET_KEY = os.environ["SECRET_KEY"]

# JWT signing algorithm.
ALGO = "HS256"


# Separate secret used to authenticate PostgreSQL RLS context.
RLS_CONTEXT_SECRET = os.environ["RLS_CONTEXT_SECRET"]

if len(RLS_CONTEXT_SECRET) != 64:
    raise ValueError(
        "RLS_CONTEXT_SECRET must contain 64 hexadecimal characters."
    )

try:
    bytes.fromhex(RLS_CONTEXT_SECRET)
except ValueError as exc:
    raise ValueError(
        "RLS_CONTEXT_SECRET must be a valid hexadecimal string."
    ) from exc


def sign_org_context(org_id: int) -> str:
    """
    Generate an HMAC-SHA256 signature for an organization ID.
    """
    if int(org_id) <= 0:
        raise ValueError("Organization ID must be positive.")

    message = f"sentinelai:org:{int(org_id)}".encode("utf-8")

    return hmac.new(
        bytes.fromhex(RLS_CONTEXT_SECRET),
        message,
        hashlib.sha256
    ).hexdigest()


# ---------------- Password Security ----------------

def hash_password(pw: str) -> str:
    """Convert a password into a secure bcrypt hash."""
    return bcrypt.hashpw(
        pw.encode(),
        bcrypt.gensalt()
    ).decode()


def verify_password(pw: str, hashed: str) -> bool:
    """Check whether a password matches its stored hash."""
    return bcrypt.checkpw(
        pw.encode(),
        hashed.encode()
    )


# ---------------- JWT Authentication ----------------

def create_token(
    user_id: int,
    org_id: int,
    role: str,
    minutes: int = 60
) -> str:
    """Create a signed JWT token for a logged-in user."""

    payload = {
        "sub": str(user_id),
        "org": org_id,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=minutes)
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGO
    )


def decode_token(token: str) -> dict:
    """Verify a JWT token and return its payload."""

    return jwt.decode(
        token,
        SECRET_KEY,
        algorithms=[ALGO]
    )


# ---------------- API Key Security ----------------

def hash_api_key(raw: str) -> str:
    """Convert an API key into a SHA-256 hash."""

    return hashlib.sha256(
        raw.encode()
    ).hexdigest()


def new_api_key(prefix: str = "sk_"):
    raw = prefix + secrets.token_urlsafe(32)
    return raw, hash_api_key(raw)
