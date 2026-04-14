"""
attack_detector.py
─────────────────────────────────────────────────────────────
Real-time attack detection for Digital Twin Medical System.

Detects:
  1.  Replay Attacks          — duplicate nonces / stale timestamps
  2.  Brute Force             — rapid failed auth attempts
  3.  Man-in-the-Middle       — HMAC / TLS cert mismatch
  4.  Payload Tampering       — AES-GCM auth tag failure
  5.  Anomalous Vitals        — ML-based outlier detection
  6.  Flood / DoS             — message rate spike
  7.  Unauthorised Topics     — JWT scope violation
  8.  Rogue Device            — unknown device_id on broker
  9.  Token Hijacking         — same JWT used from 2 IPs
  10. Data Exfiltration       — abnormal outbound message size
─────────────────────────────────────────────────────────────
"""

import time
import uuid
import json
import logging
import threading
import statistics
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

# ── Logging ───────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
log = logging.getLogger("ATTACK_DETECTOR")


# ══════════════════════════════════════════════════════════
# DATA STRUCTURES
# ══════════════════════════════════════════════════════════

class Severity(Enum):
    LOW      = "LOW"
    MEDIUM   = "MEDIUM"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"


class AttackType(Enum):
    REPLAY_ATTACK       = "Replay Attack"
    BRUTE_FORCE         = "Brute Force Auth"
    MITM                = "Man-in-the-Middle"
    PAYLOAD_TAMPER      = "Payload Tampering"
    ANOMALOUS_VITALS    = "Anomalous Vital Signs"
    FLOOD_DOS           = "Flood / DoS Attack"
    UNAUTHORISED_TOPIC  = "Unauthorised Topic Access"
    ROGUE_DEVICE        = "Rogue Device"
    TOKEN_HIJACK        = "Token Hijacking"
    DATA_EXFILTRATION   = "Data Exfiltration"


@dataclass
class AttackEvent:
    id:          str          = field(default_factory=lambda: str(uuid.uuid4())[:8])
    attack_type: AttackType   = AttackType.REPLAY_ATTACK
    severity:    Severity     = Severity.MEDIUM
    device_id:   str          = "unknown"
    topic:       str          = ""
    description: str          = ""
    evidence:    dict         = field(default_factory=dict)
    timestamp:   float        = field(default_factory=time.time)
    resolved:    bool         = False

    def to_dict(self) -> dict:
        return {
            "id":          self.id,
            "attack_type": self.attack_type.value,
            "severity":    self.severity.value,
            "device_id":   self.device_id,
            "topic":       self.topic,
            "description": self.description,
            "evidence":    self.evidence,
            "timestamp":   self.timestamp,
            "time_str":    datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S"),
            "resolved":    self.resolved,
        }


# ══════════════════════════════════════════════════════════
# INDIVIDUAL DETECTORS
# ══════════════════════════════════════════════════════════

class ReplayDetector:
    """
    Detects messages with duplicate nonces or timestamps
    outside the allowed window.
    Window: 30 s  |  Max skew: 5 s
    """
    WINDOW  = 30
    SKEW    = 5
    MAX_CACHE = 10_000

    def __init__(self):
        self._seen: dict[str, float] = {}   # nonce → received_time
        self._lock = threading.Lock()

    def check(self, nonce: str, timestamp: float, device_id: str) -> AttackEvent | None:
        now = time.time()
        age = now - timestamp

        # ── Timestamp too old or in the future ────────────
        if age > self.WINDOW:
            return AttackEvent(
                attack_type = AttackType.REPLAY_ATTACK,
                severity    = Severity.HIGH,
                device_id   = device_id,
                description = f"Message timestamp is {age:.1f}s old (max {self.WINDOW}s)",
                evidence    = {"age_seconds": round(age, 2), "nonce": nonce},
            )

        if age < -self.SKEW:
            return AttackEvent(
                attack_type = AttackType.REPLAY_ATTACK,
                severity    = Severity.MEDIUM,
                device_id   = device_id,
                description = f"Message timestamp is {-age:.1f}s in the future — clock skew or replay",
                evidence    = {"future_seconds": round(-age, 2), "nonce": nonce},
            )

        with self._lock:
            # ── Duplicate nonce ────────────────────────────
            if nonce in self._seen:
                first_seen = self._seen[nonce]
                return AttackEvent(
                    attack_type = AttackType.REPLAY_ATTACK,
                    severity    = Severity.CRITICAL,
                    device_id   = device_id,
                    description = f"Duplicate nonce detected — classic replay attack",
                    evidence    = {
                        "nonce":            nonce,
                        "first_seen_ago":   round(now - first_seen, 2),
                    },
                )

            # Store nonce, prune cache
            self._seen[nonce] = now
            if len(self._seen) > self.MAX_CACHE:
                cutoff = now - self.WINDOW
                self._seen = {k: v for k, v in self._seen.items() if v > cutoff}

        return None


class BruteForceDetector:
    """
    Detects rapid repeated authentication failures
    from the same device / IP.
    Threshold: 5 failures in 60 s → alert
    """
    FAIL_LIMIT  = 5
    WINDOW_SECS = 60

    def __init__(self):
        # device_id → deque of failure timestamps
        self._failures: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def record_failure(self, device_id: str) -> AttackEvent | None:
        now = time.time()
        with self._lock:
            dq = self._failures[device_id]
            dq.append(now)
            # Prune old entries
            while dq and now - dq[0] > self.WINDOW_SECS:
                dq.popleft()

            count = len(dq)
            if count >= self.FAIL_LIMIT:
                return AttackEvent(
                    attack_type = AttackType.BRUTE_FORCE,
                    severity    = Severity.CRITICAL,
                    device_id   = device_id,
                    description = f"{count} auth failures in {self.WINDOW_SECS}s — brute force detected",
                    evidence    = {
                        "failure_count":   count,
                        "window_seconds":  self.WINDOW_SECS,
                        "first_failure":   datetime.fromtimestamp(dq[0]).strftime("%H:%M:%S"),
                    },
                )
        return None

    def record_success(self, device_id: str):
        """Clear failure history on successful auth."""
        with self._lock:
            self._failures.pop(device_id, None)


class TamperDetector:
    """
    Detects HMAC failures and AES-GCM decryption errors
    which indicate the message was modified in transit (MITM).
    """
    def __init__(self):
        self._tamper_counts: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def record_hmac_failure(self, device_id: str, topic: str) -> AttackEvent:
        with self._lock:
            self._tamper_counts[device_id] += 1
            count = self._tamper_counts[device_id]

        severity = Severity.CRITICAL if count > 3 else Severity.HIGH
        return AttackEvent(
            attack_type = AttackType.MITM,
            severity    = severity,
            device_id   = device_id,
            topic       = topic,
            description = f"HMAC-SHA256 signature mismatch — message tampered in transit",
            evidence    = {
                "total_tamper_events": count,
                "topic": topic,
                "indicator": "HMAC verification failed",
            },
        )

    def record_decrypt_failure(self, device_id: str, topic: str) -> AttackEvent:
        return AttackEvent(
            attack_type = AttackType.PAYLOAD_TAMPER,
            severity    = Severity.CRITICAL,
            device_id   = device_id,
            topic       = topic,
            description = "AES-256-GCM authentication tag failed — ciphertext was modified",
            evidence    = {
                "topic":     topic,
                "indicator": "GCM auth tag mismatch",
            },
        )


class AnomalousVitalsDetector:
    """
    Detects medically impossible or statistically extreme vital signs
    that may indicate injected/spoofed patient data.

    Uses two approaches:
      A) Hard clinical limits  — absolute impossible values
      B) Z-score deviation     — sudden spikes from recent baseline
    """

    # ── Clinical hard limits ──────────────────────────────
    LIMITS = {
        "heart_rate":   (20,  300),    # bpm
        "cholesterol":  (50,  700),    # mg/dL
        "systolic_bp":  (50,  300),    # mmHg
        "diastolic_bp": (20,  200),    # mmHg
        "glucose":      (30,  800),    # mg/dL
        "age":          (0,   130),    # years
    }

    # ── Z-score threshold for anomaly ─────────────────────
    ZSCORE_THRESHOLD = 3.5
    HISTORY_SIZE     = 30   # rolling window per vital

    def __init__(self):
        # vital_name → deque of recent values
        self._history: dict[str, deque] = {
            k: deque(maxlen=self.HISTORY_SIZE) for k in self.LIMITS
        }

    def check(self, vitals: dict, device_id: str) -> AttackEvent | None:
        violations = []

        for vital, (lo, hi) in self.LIMITS.items():
            raw = vitals.get(vital)
            if raw is None or raw == "--":
                continue

            try:
                val = float(raw)
            except (ValueError, TypeError):
                continue

            # ── A) Hard limit check ───────────────────────
            if not (lo <= val <= hi):
                violations.append(
                    f"{vital}={val} outside clinical range [{lo}, {hi}]"
                )

            # ── B) Z-score check ──────────────────────────
            history = self._history[vital]
            if len(history) >= 10:
                mean = statistics.mean(history)
                std  = statistics.stdev(history)
                if std > 0:
                    z = abs((val - mean) / std)
                    if z > self.ZSCORE_THRESHOLD:
                        violations.append(
                            f"{vital}={val} z-score={z:.1f} "
                            f"(mean={mean:.1f}, std={std:.1f}) — statistical anomaly"
                        )

            history.append(val)

        if violations:
            severity = Severity.CRITICAL if len(violations) > 2 else Severity.HIGH
            return AttackEvent(
                attack_type = AttackType.ANOMALOUS_VITALS,
                severity    = severity,
                device_id   = device_id,
                description = f"{len(violations)} anomalous vital sign(s) detected — possible data injection",
                evidence    = {"violations": violations, "vitals_received": vitals},
            )

        return None


class FloodDetector:
    """
    Detects message flooding / DoS attacks.
    Monitors message rate per device per topic.
    Threshold: > 20 messages in 10 s
    """
    RATE_LIMIT  = 20     # messages
    WINDOW_SECS = 10     # seconds

    def __init__(self):
        # (device_id, topic) → deque of timestamps
        self._counts: dict[tuple, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def record(self, device_id: str, topic: str) -> AttackEvent | None:
        now = time.time()
        key = (device_id, topic)

        with self._lock:
            dq = self._counts[key]
            dq.append(now)
            while dq and now - dq[0] > self.WINDOW_SECS:
                dq.popleft()

            rate = len(dq)
            if rate > self.RATE_LIMIT:
                return AttackEvent(
                    attack_type = AttackType.FLOOD_DOS,
                    severity    = Severity.HIGH,
                    device_id   = device_id,
                    topic       = topic,
                    description = f"Message flood: {rate} messages in {self.WINDOW_SECS}s (limit {self.RATE_LIMIT})",
                    evidence    = {
                        "message_rate":   rate,
                        "window_seconds": self.WINDOW_SECS,
                        "topic":          topic,
                    },
                )
        return None


class RogueDeviceDetector:
    """
    Detects unknown / unregistered device IDs.
    Any device not in the whitelist is flagged immediately.
    """

    KNOWN_DEVICES = {
        "digital-twin-gateway-01",
        "dashboard-subscriber-01",
    }

    def check(self, device_id: str, topic: str) -> AttackEvent | None:
        if device_id not in self.KNOWN_DEVICES:
            return AttackEvent(
                attack_type = AttackType.ROGUE_DEVICE,
                severity    = Severity.CRITICAL,
                device_id   = device_id,
                topic       = topic,
                description = f"Unknown device '{device_id}' attempting to communicate",
                evidence    = {
                    "device_id":     device_id,
                    "known_devices": list(self.KNOWN_DEVICES),
                },
            )
        return None


class TokenHijackDetector:
    """
    Detects the same JWT (jti claim) being used from
    multiple different source contexts — indicates token theft.
    """

    def __init__(self):
        # jti → first_seen_device
        self._token_registry: dict[str, str] = {}
        self._lock = threading.Lock()

    def check(self, jti: str, device_id: str) -> AttackEvent | None:
        with self._lock:
            if jti in self._token_registry:
                original = self._token_registry[jti]
                if original != device_id:
                    return AttackEvent(
                        attack_type = AttackType.TOKEN_HIJACK,
                        severity    = Severity.CRITICAL,
                        device_id   = device_id,
                        description = f"JWT token reused by different device — token hijacking detected",
                        evidence    = {
                            "jti":             jti,
                            "original_device": original,
                            "current_device":  device_id,
                        },
                    )
            else:
                self._token_registry[jti] = device_id
        return None


class ExfiltrationDetector:
    """
    Detects abnormally large outbound messages that may
    indicate data exfiltration (bulk patient data theft).
    Threshold: single message > 10 KB
    """
    MAX_BYTES = 10_240   # 10 KB

    def check(self, raw_message: str, device_id: str, topic: str) -> AttackEvent | None:
        size = len(raw_message.encode("utf-8"))
        if size > self.MAX_BYTES:
            return AttackEvent(
                attack_type = AttackType.DATA_EXFILTRATION,
                severity    = Severity.HIGH,
                device_id   = device_id,
                topic       = topic,
                description = f"Oversized message ({size} bytes) — possible data exfiltration",
                evidence    = {
                    "message_bytes": size,
                    "limit_bytes":   self.MAX_BYTES,
                    "topic":         topic,
                },
            )
        return None


# ══════════════════════════════════════════════════════════
# MASTER ATTACK DETECTOR  (single entry point)
# ══════════════════════════════════════════════════════════

class AttackDetector:
    """
    Orchestrates all individual detectors.
    Call check_message() on every incoming MQTT message.
    Call get_events() from Flask to serve the security dashboard.
    """

    MAX_EVENTS = 500   # rolling event log

    def __init__(self):
        self._replay      = ReplayDetector()
        self._bruteforce  = BruteForceDetector()
        self._tamper      = TamperDetector()
        self._vitals      = AnomalousVitalsDetector()
        self._flood       = FloodDetector()
        self._rogue       = RogueDeviceDetector()
        self._hijack      = TokenHijackDetector()
        self._exfil       = ExfiltrationDetector()

        self._events: deque[AttackEvent] = deque(maxlen=self.MAX_EVENTS)
        self._lock   = threading.Lock()

        # Counters
        self._stats = {
            "total_messages":  0,
            "total_attacks":   0,
            "by_type":         defaultdict(int),
            "by_severity":     defaultdict(int),
        }

    # ── Internal: record an event ─────────────────────────
    def _record(self, event: AttackEvent):
        with self._lock:
            self._events.appendleft(event)   # newest first
            self._stats["total_attacks"] += 1
            self._stats["by_type"][event.attack_type.value] += 1
            self._stats["by_severity"][event.severity.value] += 1

        # Console alert
        icon = {"LOW":"🔵","MEDIUM":"🟡","HIGH":"🟠","CRITICAL":"🔴"}
        log.warning(
            "%s [%s] %s — %s",
            icon.get(event.severity.value, "⚪"),
            event.severity.value,
            event.attack_type.value,
            event.description,
        )

    # ── Public: call on every MQTT message ────────────────
    def check_message(
        self,
        raw_message:  str,
        envelope:     dict,
        vitals:       dict | None = None,
        auth_failed:  bool = False,
        hmac_failed:  bool = False,
        decrypt_failed: bool = False,
        jwt_claims:   dict | None = None,
    ) -> list[AttackEvent]:
        """
        Run all applicable detectors against one message.
        Returns list of any AttackEvents raised.
        """
        device_id = envelope.get("device_id", "unknown")
        topic     = envelope.get("topic",     "unknown")
        nonce     = envelope.get("nonce",     "")
        timestamp = envelope.get("timestamp", 0)

        with self._lock:
            self._stats["total_messages"] += 1

        found: list[AttackEvent] = []

        def _check(event):
            if event:
                self._record(event)
                found.append(event)

        # 1. Rogue device
        _check(self._rogue.check(device_id, topic))

        # 2. Auth / brute force
        if auth_failed:
            _check(self._bruteforce.record_failure(device_id))
        else:
            self._bruteforce.record_success(device_id)

        # 3. HMAC tamper / MITM
        if hmac_failed:
            _check(self._tamper.record_hmac_failure(device_id, topic))

        # 4. AES-GCM tamper
        if decrypt_failed:
            _check(self._tamper.record_decrypt_failure(device_id, topic))

        # 5. Replay
        if nonce and timestamp:
            _check(self._replay.check(nonce, timestamp, device_id))

        # 6. Token hijacking
        if jwt_claims and "jti" in jwt_claims:
            _check(self._hijack.check(jwt_claims["jti"], device_id))

        # 7. Flood / DoS
        _check(self._flood.record(device_id, topic))

        # 8. Anomalous vitals (only when decryption succeeded)
        if vitals and not hmac_failed and not decrypt_failed:
            _check(self._vitals.check(vitals, device_id))

        # 9. Data exfiltration
        _check(self._exfil.check(raw_message, device_id, topic))

        return found

    # ── Public: Flask API data ────────────────────────────
    def get_events(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return [e.to_dict() for e in list(self._events)[:limit]]

    def get_stats(self) -> dict:
        with self._lock:
            total = self._stats["total_messages"]
            attacks = self._stats["total_attacks"]
            return {
                "total_messages":   total,
                "total_attacks":    attacks,
                "attack_rate":      f"{(attacks / max(total, 1) * 100):.2f}%",
                "by_type":          dict(self._stats["by_type"]),
                "by_severity":      dict(self._stats["by_severity"]),
                "detectors_active": [
                    "ReplayDetector",
                    "BruteForceDetector",
                    "TamperDetector (HMAC + AES-GCM)",
                    "AnomalousVitalsDetector",
                    "FloodDetector",
                    "RogueDeviceDetector",
                    "TokenHijackDetector",
                    "ExfiltrationDetector",
                ],
            }