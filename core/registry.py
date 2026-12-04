"""
core/registry.py — Cryptographic Identity Registry

Issues HMAC-SHA256 identity badges with strict Role Markings.
Supports web (cookie-based) and app (hash-based) authentication.
Standard library only: hmac, hashlib, json, uuid, time, base64, secrets.
"""

import hmac
import hashlib
import json
import uuid
import time
import base64
import secrets

_MASTER_SECRET = b"agent-timemap-master-secret-CHANGE-IN-PROD"
VALID_ROLES    = {"ROLE:CONSUMER", "ROLE:MIDDLEMAN", "ROLE:MERCHANT"}


def _derive_badge_key(agent_id, role):
    material = f"{agent_id}:{role}".encode()
    return hmac.new(_MASTER_SECRET, material, hashlib.sha256).digest()


def issue_badge(agent_id, role):
    """Issue a verifiable identity badge for an agent."""
    if role not in VALID_ROLES:
        raise ValueError(f"Unknown role '{role}'. Must be one of {VALID_ROLES}")
    return {
        "agent_id":  agent_id,
        "role":      role,
        "badge_key": _derive_badge_key(agent_id, role).hex(),
        "issued_at": time.time(),
        "badge_id":  str(uuid.uuid4()),
    }


def verify_badge(badge):
    """Verify a badge was genuinely issued by this registry."""
    expected = _derive_badge_key(badge["agent_id"], badge["role"]).hex()
    return hmac.compare_digest(expected, badge["badge_key"])


def canonical_json(obj):
    """Deterministic UTF-8 JSON for HMAC input."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign_payload(payload, badge):
    """HMAC-SHA256 over canonical JSON. Returns 64-char hex."""
    key = bytes.fromhex(badge["badge_key"])
    return hmac.new(key, canonical_json(payload), hashlib.sha256).hexdigest()


def verify_signature(payload, signature, badge):
    """Constant-time signature verification."""
    return hmac.compare_digest(sign_payload(payload, badge), signature)


def fresh_nonce():
    return str(uuid.uuid4())


# --- Web: cookie tokens -------------------------------------------------------

def issue_cookie_token(agent_id, role, session_id):
    """Signed cookie token for web clients."""
    ts          = str(int(time.time()))
    payload_str = f"{agent_id}:{role}:{session_id}:{ts}"
    payload_b64 = base64.b64encode(payload_str.encode()).decode()
    key         = _derive_badge_key(agent_id, role)
    sig         = hmac.new(key, payload_b64.encode(), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_cookie_token(token, agent_id, role, max_age_seconds=3600):
    """Verify a web cookie token. Returns decoded payload dict or None."""
    try:
        payload_b64, sig = token.rsplit(".", 1)
        key      = _derive_badge_key(agent_id, role)
        expected = hmac.new(key, payload_b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return None
        parts = base64.b64decode(payload_b64).decode().split(":")
        if len(parts) != 4:
            return None
        aid, r, session_id, ts = parts
        if aid != agent_id or r != role:
            return None
        if time.time() - int(ts) > max_age_seconds:
            return None
        return {"agent_id": aid, "role": r, "session_id": session_id, "issued_at": int(ts)}
    except Exception:
        return None


# --- App: hash-based device tokens --------------------------------------------

def issue_app_token(agent_id, role, device_fingerprint):
    """Hash-based app token bound to a device fingerprint."""
    token_id   = secrets.token_hex(16)
    salt       = secrets.token_hex(8)
    combined   = f"{agent_id}:{role}:{device_fingerprint}:{token_id}:{salt}"
    token_hash = hashlib.sha256(combined.encode()).hexdigest()
    key        = _derive_badge_key(agent_id, role)
    sig        = hmac.new(key, token_hash.encode(), hashlib.sha256).hexdigest()
    return {
        "token_id":   token_id,
        "token_hash": token_hash,
        "signature":  sig,
        "agent_id":   agent_id,
        "role":       role,
        "issued_at":  time.time(),
        "device_fp":  device_fingerprint,
    }


def verify_app_token(token, badge):
    """Verify an app token. Constant-time safe."""
    key      = bytes.fromhex(badge["badge_key"])
    expected = hmac.new(key, token["token_hash"].encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, token["signature"])
