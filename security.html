"""
mqtt_subscriber.py  (with attack detection wired in)
─────────────────────────────────────────────────────────────
Every incoming message passes through AttackDetector before
its data is accepted into the dashboard state.
─────────────────────────────────────────────────────────────
"""

import json
import copy
import threading
import logging

import paho.mqtt.client as mqtt

from mqtt  import (
    KeyManager, DeviceAuthenticator, SecureMessageBuilder,
    AuditLogger, build_tls_context,
)
from attack_detector import AttackDetector

BROKER_HOST  = "localhost"
BROKER_PORT  = 1883          # plain port for dev (TLS = 8883)
DEVICE_ID    = "dashboard-subscriber-01"

TOPIC_VITALS     = "medical/patient/vitals"
TOPIC_PREDICTION = "medical/patient/prediction"
TOPIC_ALERTS     = "medical/alerts"
ALLOWED_TOPICS   = [TOPIC_VITALS, TOPIC_PREDICTION, TOPIC_ALERTS]

log = logging.getLogger("MQTT_SUBSCRIBER")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")


class SecureMQTTSubscriber:

    def __init__(self):
        self._km       = KeyManager()
        self._auth     = DeviceAuthenticator(self._km)
        self._builder  = SecureMessageBuilder(self._km, DEVICE_ID)
        self._auditor  = AuditLogger()
        self._detector = AttackDetector()
        self._lock     = threading.Lock()

        self._state = {
            "vitals":     {},
            "prediction": {
                "prediction":  "Loading...",
                "probability": 0.0,
                "label_color": "good",
                "threshold":   0.25,
            },
            "alerts":   [],
            "security": {"verified": 0, "rejected": 0, "replays": 0},
        }

        self._token = self._auth.issue_token(DEVICE_ID, ALLOWED_TOPICS)
        self._client = mqtt.Client(client_id=DEVICE_ID, protocol=mqtt.MQTTv5)
        self._client.on_connect    = self._on_connect
        self._client.on_message    = self._on_message
        self._client.on_disconnect = self._on_disconnect
        # self._client.username_pw_set(DEVICE_ID, self._token)  # enable in production

        if BROKER_PORT == 8883:
            try:
                self._client.tls_set_context(build_tls_context())
                log.info("TLS context attached (port 8883)")
            except FileNotFoundError:
                log.warning("TLS certs not found — plain connection")
        else:
            log.info("Dev mode — plain MQTT on port %d (no TLS)", BROKER_PORT)

    # ── Callbacks ─────────────────────────────────────────

    def _on_connect(self, client, userdata, flags, rc, props=None):
        if rc == 0:
            for topic in ALLOWED_TOPICS:
                client.subscribe(topic, qos=1)
            log.info("Subscriber connected + subscribed")
        else:
            log.error("Connection failed rc=%s", rc)

    def _on_disconnect(self, client, userdata, rc, props=None):
        log.warning("Disconnected rc=%s", rc)

    def _on_message(self, client, userdata, msg):
        topic = msg.topic
        raw   = msg.payload.decode("utf-8", errors="replace")

        hmac_failed    = False
        decrypt_failed = False
        vitals_data    = None
        envelope       = {}

        try:
            envelope = json.loads(raw)

            # Early checks — exfil + flood + rogue device
            early_attacks = self._detector.check_message(
                raw_message=raw, envelope=envelope
            )
            if any(a.severity.value == "CRITICAL" for a in early_attacks):
                log.error("CRITICAL pre-check — message dropped")
                with self._lock:
                    self._state["security"]["rejected"] += 1
                return

            # HMAC verify + decrypt
            try:
                vitals_data = self._builder.parse(raw)
            except ValueError as exc:
                s = str(exc).lower()
                hmac_failed    = "hmac" in s or "signature" in s
                decrypt_failed = not hmac_failed
                raise

            # Full checks including vitals anomaly
            self._detector.check_message(
                raw_message    = raw,
                envelope       = envelope,
                vitals         = vitals_data if topic == TOPIC_VITALS else None,
                hmac_failed    = hmac_failed,
                decrypt_failed = decrypt_failed,
            )

            # Accept message
            with self._lock:
                if topic == TOPIC_VITALS:
                    self._state["vitals"] = vitals_data

                elif topic == TOPIC_PREDICTION:
                    is_risk = vitals_data.get("probability", 0) > vitals_data.get("threshold", 0.25)
                    vitals_data["label_color"] = "risk" if is_risk else "good"
                    self._state["prediction"]  = vitals_data

                elif topic == TOPIC_ALERTS:
                    self._state["alerts"].append(vitals_data)
                    self._state["alerts"] = self._state["alerts"][-50:]

                self._state["security"]["verified"] += 1

            self._auditor.receive(envelope.get("device_id", "?"), topic, "OK")

        except ValueError as exc:
            self._detector.check_message(
                raw_message=raw, envelope=envelope,
                hmac_failed=hmac_failed, decrypt_failed=decrypt_failed,
            )
            with self._lock:
                if "replay" in str(exc).lower():
                    self._state["security"]["replays"] += 1
                else:
                    self._state["security"]["rejected"] += 1
            log.error("Security violation on %s: %s", topic, exc)

        except Exception as exc:
            with self._lock:
                self._state["security"]["rejected"] += 1
            log.error("Unexpected error on %s: %s", topic, exc)

    # ── Public API ────────────────────────────────────────

    def get_latest(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state)

    def get_attack_events(self, limit: int = 50) -> list[dict]:
        return self._detector.get_events(limit)

    def get_attack_stats(self) -> dict:
        return self._detector.get_stats()

    def start(self):
        self._client.connect(BROKER_HOST, BROKER_PORT, keepalive=60)
        self._client.loop_start()

    def stop(self):
        self._client.loop_stop()
        self._client.disconnect()