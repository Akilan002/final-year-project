"""
mqtt_security.py
─────────────────────────────────────────────────────────────
Security layer for Digital Twin Medical Instrumentation.

Features:
  • AES-256-GCM payload encryption / decryption
  • HMAC-SHA256 message signing & verification
  • JWT-based device authentication tokens
  • TLS/SSL context builder for MQTT broker connection
  • Replay-attack prevention via timestamp + nonce tracking
  • Audit logger for every publish / receive event
─────────────────────────────────────────────────────────────
"""

import os
import ssl
import hmac
import json
import time
import uuid
import base64
import hashlib
import logging
from datetime import datetime, timezone

import jwt                                   # pip install PyJWT
from cryptography.hazmat.primitives.ciphers.aead import AESGCM   # pip install cryptography

# ── Logging ───────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
audit_log = logging.getLogger("MQTT_AUDIT")

# ══════════════════════════════════════════════════════════
# 1.  KEY MANAGEMENT
# ══════════════════════════════════════════════════════════

class KeyManager:
    """
    Loads / generates symmetric keys and JWT secret from
    environment variables (production) or auto-generates
    them for development.
    """

    def __init__(self):
        # AES-256 key  (32 bytes)
        raw_aes = os.environ.get("MQTT_AES_KEY")
        if raw_aes:
            self.aes_key = base64.b64decode(raw_aes)
        else:
            self.aes_key = os.urandom(32)
            audit_log.warning(
                "No MQTT_AES_KEY env var found — generated ephemeral key. "
                "Set MQTT_AES_KEY=%s in production.",
                base64.b64encode(self.aes_key).decode()
            )

        # HMAC key (32 bytes)
        raw_hmac = os.environ.get("MQTT_HMAC_KEY")
        if raw_hmac:
            self.hmac_key = base64.b64decode(raw_hmac)
        else:
            self.hmac_key = os.urandom(32)
            audit_log.warning(
                "No MQTT_HMAC_KEY env var found — generated ephemeral HMAC key."
            )

        # JWT secret
        self.jwt_secret = os.environ.get("MQTT_JWT_SECRET", os.urandom(32).hex())


# ══════════════════════════════════════════════════════════
# 2.  AES-256-GCM ENCRYPTION
# ══════════════════════════════════════════════════════════

class PayloadEncryptor:
    """
    Encrypts / decrypts JSON patient data using AES-256-GCM.

    Wire format (base64-encoded JSON):
        {
          "iv":         "<12-byte nonce, b64>",
          "ciphertext": "<encrypted payload, b64>",
          "tag_included": true       # GCM auth-tag appended by AESGCM
        }
    """

    def __init__(self, key_manager: KeyManager):
        self._aesgcm = AESGCM(key_manager.aes_key)

    def encrypt(self, payload: dict) -> str:
        """Encrypt a dict → base64 wire string."""
        plaintext = json.dumps(payload, separators=(",", ":")).encode()
        iv        = os.urandom(12)                       # 96-bit nonce
        ciphertext = self._aesgcm.encrypt(iv, plaintext, None)  # tag appended

        envelope = {
            "iv":          base64.b64encode(iv).decode(),
            "ciphertext":  base64.b64encode(ciphertext).decode(),
            "tag_included": True,
        }
        return base64.b64encode(json.dumps(envelope).encode()).decode()

    def decrypt(self, wire: str) -> dict:
        """Decrypt a base64 wire string → dict."""
        try:
            envelope   = json.loads(base64.b64decode(wire).decode())
            iv         = base64.b64decode(envelope["iv"])
            ciphertext = base64.b64decode(envelope["ciphertext"])
            plaintext  = self._aesgcm.decrypt(iv, ciphertext, None)
            return json.loads(plaintext.decode())
        except Exception as exc:
            audit_log.error("Decryption failed: %s", exc)
            raise ValueError("Payload decryption / authentication failed.") from exc


# ══════════════════════════════════════════════════════════
# 3.  HMAC-SHA256 MESSAGE SIGNING
# ══════════════════════════════════════════════════════════

class MessageSigner:
    """
    Signs and verifies the full MQTT message envelope using
    HMAC-SHA256 to detect tampering in transit.
    """

    def __init__(self, key_manager: KeyManager):
        self._key = key_manager.hmac_key

    def sign(self, message: dict) -> str:
        """Return hex HMAC-SHA256 of canonical JSON."""
        canonical = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
        return hmac.new(self._key, canonical, hashlib.sha256).hexdigest()

    def verify(self, message: dict, signature: str) -> bool:
        """Constant-time comparison to prevent timing attacks."""
        expected = self.sign(message)
        return hmac.compare_digest(expected, signature)


# ══════════════════════════════════════════════════════════
# 4.  JWT DEVICE AUTHENTICATION
# ══════════════════════════════════════════════════════════

class DeviceAuthenticator:
    """
    Issues and validates JWT tokens for medical devices.

    Token claims:
        sub   — device_id
        iat   — issued-at (epoch)
        exp   — expiry    (epoch)  default: 1 hour
        scope — comma-separated allowed topics
    """

    TOKEN_TTL = 3600   # seconds

    def __init__(self, key_manager: KeyManager):
        self._secret    = key_manager.jwt_secret
        self._algorithm = "HS256"

    def issue_token(self, device_id: str, allowed_topics: list[str]) -> str:
        now = int(time.time())
        payload = {
            "sub":   device_id,
            "iat":   now,
            "exp":   now + self.TOKEN_TTL,
            "scope": ",".join(allowed_topics),
            "jti":   str(uuid.uuid4()),        # unique token ID
        }
        token = jwt.encode(payload, self._secret, algorithm=self._algorithm)
        audit_log.info("Token issued  device=%s  ttl=%ds", device_id, self.TOKEN_TTL)
        return token

    def validate_token(self, token: str, topic: str) -> dict:
        """
        Returns decoded claims if valid, raises on any failure.
        Checks: signature, expiry, topic scope.
        """
        try:
            claims = jwt.decode(token, self._secret, algorithms=[self._algorithm])
        except jwt.ExpiredSignatureError:
            audit_log.warning("Token EXPIRED for topic=%s", topic)
            raise
        except jwt.InvalidTokenError as exc:
            audit_log.error("Token INVALID: %s", exc)
            raise

        allowed = claims.get("scope", "").split(",")
        if topic not in allowed:
            audit_log.warning(
                "Topic '%s' NOT in scope for device '%s'", topic, claims["sub"]
            )
            raise PermissionError(f"Device not authorised for topic '{topic}'")

        audit_log.info("Token OK  device=%s  topic=%s", claims["sub"], topic)
        return claims


# ══════════════════════════════════════════════════════════
# 5.  REPLAY ATTACK PREVENTION
# ══════════════════════════════════════════════════════════

class ReplayGuard:
    """
    Rejects messages that:
      • carry a timestamp older than MAX_AGE seconds
      • reuse a nonce seen within the window
    """

    MAX_AGE   = 30    # seconds
    MAX_CACHE = 5000  # nonces kept in memory

    def __init__(self):
        self._seen: dict[str, float] = {}   # nonce → received_time

    def check(self, nonce: str, timestamp: float) -> None:
        """Raise if the message is a replay."""
        now = time.time()

        # 1) Timestamp window
        age = now - timestamp
        if age > self.MAX_AGE or age < -5:   # allow 5 s clock skew
            raise ValueError(
                f"Message timestamp out of window (age={age:.1f}s, max={self.MAX_AGE}s)"
            )

        # 2) Nonce uniqueness
        if nonce in self._seen:
            raise ValueError(f"Replay detected — nonce '{nonce}' already used")

        # 3) Store nonce, prune old entries
        self._seen[nonce] = now
        if len(self._seen) > self.MAX_CACHE:
            cutoff = now - self.MAX_AGE
            self._seen = {k: v for k, v in self._seen.items() if v > cutoff}


# ══════════════════════════════════════════════════════════
# 6.  TLS / SSL CONTEXT
# ══════════════════════════════════════════════════════════

def build_tls_context(
    ca_cert:     str = "certs/ca.crt",
    client_cert: str = "certs/client.crt",
    client_key:  str = "certs/client.key",
) -> ssl.SSLContext:
    """
    Build an SSLContext for mutual-TLS (mTLS) MQTT connection.

    cert paths can be overridden via env vars:
        MQTT_CA_CERT, MQTT_CLIENT_CERT, MQTT_CLIENT_KEY
    """
    ca_cert     = os.environ.get("MQTT_CA_CERT",     ca_cert)
    client_cert = os.environ.get("MQTT_CLIENT_CERT", client_cert)
    client_key  = os.environ.get("MQTT_CLIENT_KEY",  client_key)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version      = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode          = ssl.CERT_REQUIRED
    ctx.check_hostname        = True

    ctx.load_verify_locations(ca_cert)

    if os.path.exists(client_cert) and os.path.exists(client_key):
        ctx.load_cert_chain(client_cert, client_key)
        audit_log.info("mTLS: client cert loaded from %s", client_cert)
    else:
        audit_log.warning(
            "Client cert not found at %s — connecting with server-only TLS", client_cert
        )

    return ctx


# ══════════════════════════════════════════════════════════
# 7.  SECURE MESSAGE BUILDER  (used by publisher)
# ══════════════════════════════════════════════════════════

class SecureMessageBuilder:
    """
    Wraps raw patient data into a signed, encrypted MQTT envelope.

    Envelope schema:
    {
      "device_id":  str,
      "topic":      str,
      "timestamp":  float,
      "nonce":      str,          # UUID4
      "payload":    str,          # AES-256-GCM encrypted, base64
      "signature":  str           # HMAC-SHA256 over all other fields
    }
    """

    def __init__(self, key_manager: KeyManager, device_id: str):
        self._encryptor = PayloadEncryptor(key_manager)
        self._signer    = MessageSigner(key_manager)
        self._device_id = device_id

    def build(self, topic: str, patient_data: dict) -> str:
        """Return a JSON string ready to publish over MQTT."""
        envelope = {
            "device_id": self._device_id,
            "topic":     topic,
            "timestamp": time.time(),
            "nonce":     str(uuid.uuid4()),
            "payload":   self._encryptor.encrypt(patient_data),
        }
        envelope["signature"] = self._signer.sign(envelope)
        return json.dumps(envelope)

    def parse(self, raw_json: str) -> dict:
        """
        Verify, decrypt and return the inner patient_data dict.
        Raises on any security violation.
        """
        envelope  = json.loads(raw_json)
        signature = envelope.pop("signature")

        if not self._signer.verify(envelope, signature):
            audit_log.error("Signature MISMATCH — message rejected")
            raise ValueError("HMAC signature verification failed")

        return self._encryptor.decrypt(envelope["payload"])


# ══════════════════════════════════════════════════════════
# 8.  AUDIT LOGGER
# ══════════════════════════════════════════════════════════

class AuditLogger:
    """Structured audit trail — writes to console + audit.log."""

    def __init__(self, log_file: str = "logs/mqtt_audit.log"):
        os.makedirs("logs", exist_ok=True)
        fh = logging.FileHandler(log_file)
        fh.setFormatter(logging.Formatter(
            '{"time":"%(asctime)s","level":"%(levelname)s","msg":%(message)s}'
        ))
        audit_log.addHandler(fh)

    def publish(self, device_id: str, topic: str, prob: float):
        audit_log.info(
            '"event":"PUBLISH","device":"%s","topic":"%s","risk_prob":%.4f',
            device_id, topic, prob
        )

    def receive(self, device_id: str, topic: str, status: str):
        audit_log.info(
            '"event":"RECEIVE","device":"%s","topic":"%s","status":"%s"',
            device_id, topic, status
        )

    def alert(self, device_id: str, reason: str):
        audit_log.warning(
            '"event":"SECURITY_ALERT","device":"%s","reason":"%s"',
            device_id, reason
        )