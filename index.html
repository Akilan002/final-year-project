"""
mqtt_publisher.py
─────────────────────────────────────────────────────────────
Secure MQTT publisher for Digital Twin Medical System.

Reads patient data from the digital twin, runs the ML model,
then publishes an encrypted + signed envelope to the broker.

Topics published:
    medical/patient/vitals       — raw vital signs
    medical/patient/prediction   — AI risk prediction result
    medical/alerts               — high-risk alerts only
─────────────────────────────────────────────────────────────
"""

import json
import time
import logging

import paho.mqtt.client as mqtt   # pip install paho-mqtt

from mqtt import (
    KeyManager,
    DeviceAuthenticator,
    SecureMessageBuilder,
    AuditLogger,
    build_tls_context,
)

# ── Config ────────────────────────────────────────────────
BROKER_HOST   = "localhost"
BROKER_PORT   = 1883          # plain port for dev (TLS = 8883)
DEVICE_ID     = "digital-twin-gateway-01"
PUBLISH_EVERY = 3             # seconds — matches dashboard refresh

TOPIC_VITALS     = "medical/patient/vitals"
TOPIC_PREDICTION = "medical/patient/prediction"
TOPIC_ALERTS     = "medical/alerts"
ALLOWED_TOPICS   = [TOPIC_VITALS, TOPIC_PREDICTION, TOPIC_ALERTS]

RISK_THRESHOLD = 0.25

log = logging.getLogger("MQTT_PUBLISHER")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")


class SecureMQTTPublisher:
    def __init__(self):
        self._km       = KeyManager()
        self._auth     = DeviceAuthenticator(self._km)
        self._builder  = SecureMessageBuilder(self._km, DEVICE_ID)
        self._auditor  = AuditLogger()

        # Issue a JWT for this device
        self._token = self._auth.issue_token(DEVICE_ID, ALLOWED_TOPICS)
        log.info("Device token issued for %s", DEVICE_ID)

        # Paho MQTT client
        self._client = mqtt.Client(
            client_id=DEVICE_ID,
            protocol=mqtt.MQTTv5,
        )
        self._client.on_connect    = self._on_connect
        self._client.on_disconnect = self._on_disconnect
        self._client.on_publish    = self._on_publish

        # ── Credentials ──────────────────────────────────
        # In dev mode broker is anonymous — skip auth
        # In production set allow_anonymous false and uncomment:
        # self._client.username_pw_set(DEVICE_ID, self._token)

        # ── TLS (production only) ────────────────────────
        if BROKER_PORT == 8883:
            try:
                tls_ctx = build_tls_context()
                self._client.tls_set_context(tls_ctx)
                log.info("TLS context attached (port 8883)")
            except FileNotFoundError:
                log.warning("TLS certs not found — falling back to plain connection")
        else:
            log.info("Dev mode — plain MQTT on port %d (no TLS)", BROKER_PORT)

    # ── Callbacks ─────────────────────────────────────────
    def _on_connect(self, client, userdata, flags, rc, props=None):
        codes = {
            0: "Connected OK",
            1: "Bad protocol",
            2: "Client ID rejected",
            3: "Broker unavailable",
            4: "Bad credentials",
            5: "Not authorised",
        }
        msg = codes.get(rc, f"Unknown rc={rc}")
        if rc == 0:
            log.info("Broker connected — %s", msg)
        else:
            log.error("Connection failed — %s", msg)

    def _on_disconnect(self, client, userdata, rc, props=None):
        log.warning("Disconnected (rc=%s)", rc)

    def _on_publish(self, client, userdata, mid):
        log.debug("Message mid=%s acknowledged by broker", mid)

    # ── Core publish ──────────────────────────────────────
    def publish(self, topic: str, payload: dict, prob: float = 0.0):
        """Encrypt, sign and publish a payload dict."""
        secure_msg = self._builder.build(topic, payload)
        result = self._client.publish(topic, secure_msg, qos=1)
        self._auditor.publish(DEVICE_ID, topic, prob)

        if result.rc != mqtt.MQTT_ERR_SUCCESS:
            log.error("Publish failed rc=%s topic=%s", result.rc, topic)
        else:
            log.info("Published → %s  (prob=%.4f)", topic, prob)

    # ── Main loop ─────────────────────────────────────────
    def run(self, model, scaler, features, generate_fn, DigitalTwin):
        """
        Continuous publish loop.
        Pass in the same objects used in dashboard.py.
        """
        self._client.connect(BROKER_HOST, BROKER_PORT, keepalive=60)
        self._client.loop_start()

        log.info("Publisher running — sending every %ds", PUBLISH_EVERY)

        try:
            while True:
                twin = DigitalTwin()
                patient_data = generate_fn()
                twin.update(patient_data)

                import pandas as pd
                df = pd.DataFrame([twin.get_state()])
                df = df.reindex(columns=features, fill_value=0)
                df_scaled = scaler.transform(df)

                prob   = model.predict_proba(df_scaled)[0][1]
                result = "Heart Disease Risk" if prob > RISK_THRESHOLD else "Normal"

                # ── Publish vitals ──────────────────────
                self.publish(TOPIC_VITALS, patient_data, prob)

                # ── Publish prediction ──────────────────
                prediction_payload = {
                    "prediction":  result,
                    "probability": round(prob, 4),
                    "threshold":   RISK_THRESHOLD,
                    "device_id":   DEVICE_ID,
                }
                self.publish(TOPIC_PREDICTION, prediction_payload, prob)

                # ── Publish alert if high risk ───────────
                if prob > RISK_THRESHOLD:
                    alert_payload = {
                        "alert":      "HIGH_CARDIAC_RISK",
                        "device_id":  DEVICE_ID,
                        "probability": round(prob, 4),
                        "vitals":     patient_data,
                        "severity":   "HIGH" if prob > 0.6 else "MEDIUM",
                    }
                    self.publish(TOPIC_ALERTS, alert_payload, prob)
                    self._auditor.alert(DEVICE_ID, f"prob={prob:.4f} > threshold={RISK_THRESHOLD}")

                time.sleep(PUBLISH_EVERY)

        except KeyboardInterrupt:
            log.info("Publisher stopped.")
        finally:
            self._client.loop_stop()
            self._client.disconnect()


# ── Standalone entry point ────────────────────────────────
if __name__ == "__main__":
    import joblib
    from data_simulator import generate_patient_data
    from digital_twin   import DigitalTwin

    saved    = joblib.load("models/medical_model.pkl")
    model    = saved["model"]
    scaler   = saved["scaler"]
    features = saved["features"]

    pub = SecureMQTTPublisher()
    pub.run(model, scaler, features, generate_patient_data, DigitalTwin)