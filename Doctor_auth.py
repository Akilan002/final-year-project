import warnings
from sklearn.exceptions import InconsistentVersionWarning
warnings.filterwarnings("ignore", category=InconsistentVersionWarning)

import joblib
import traceback
import pandas as pd
from flask import Flask, render_template, jsonify, session, request

from data_simulator import generate_patient_data
from digital_twin   import DigitalTwin
from Doctor_auth    import doctor_bp, init_db, login_required
from patient_store  import (
    init_patient_db, save_record,
    get_recent_records, get_risk_alerts,
    get_trend_data, get_summary_stats,
)

app = Flask(__name__)
app.secret_key = "change-this-to-a-random-secret-key"

# ── Register blueprints ───────────────────────────────────────────────────────
app.register_blueprint(doctor_bp)

# ── Load saved model ──────────────────────────────────────────────────────────
saved    = joblib.load("models/medical_model.pkl")
model    = saved["model"]
scaler   = saved["scaler"]
features = saved["features"]

RISK_THRESHOLD = 0.25

print("=" * 50)
print("Model features:", features)
print("=" * 50)


# ─── Pages ────────────────────────────────────────────────────────────────────

@app.route("/")
@login_required
def home():
    return render_template("index.html")


@app.route("/security-dashboard")
@login_required
def security_dashboard():
    return render_template("security.html")


@app.route("/doctor-dashboard")
@login_required
def doctor_dashboard():
    return render_template("doctor_dashboard.html")


# ─── API: live dashboard data ─────────────────────────────────────────────────

@app.route("/data")
@login_required
def get_data():
    try:
        twin = DigitalTwin()

        patient_data = generate_patient_data()
        print("patient_data:", patient_data)

        twin.update(patient_data)

        model_row = {
            "age":      patient_data["age"],
            "thalch":   patient_data["heart_rate"],
            "chol":     patient_data["cholesterol"],
            "trestbps": patient_data["systolic_bp"],
            "fbs":      1 if patient_data["glucose"] > 120 else 0,
            "oldpeak":  0.0,
            "ca":       0,
            "sex":      1,
            "cp":       0,
            "restecg":  0,
            "exang":    0,
            "slope":    1,
            "thal":     2,
        }

        df = pd.DataFrame([model_row])
        df = pd.get_dummies(df)
        df = df.reindex(columns=features, fill_value=0)

        df_scaled   = scaler.transform(df)
        prob        = model.predict_proba(df_scaled)[0][1]
        is_risky    = prob > RISK_THRESHOLD
        prediction  = "Heart Disease Risk" if is_risky else "Normal"
        label_color = "risk" if is_risky else "good"

        print(f"prob={prob:.4f}  result={prediction}")

        # ── Persist to MySQL ──────────────────────────────────────────────────
        doctor = session.get("doctor_name", "")
        save_record(
            patient_data=patient_data,
            prediction=prediction,
            probability=prob,
            is_risky=is_risky,
            doctor=doctor,
        )
        # ─────────────────────────────────────────────────────────────────────

        return jsonify({
            "data": {
                "patient_id":   patient_data["patient_id"],
                "age":          patient_data["age"],
                "heart_rate":   patient_data["heart_rate"],
                "cholesterol":  patient_data["cholesterol"],
                "systolic_bp":  patient_data["systolic_bp"],
                "diastolic_bp": patient_data["diastolic_bp"],
                "glucose":      patient_data["glucose"],
            },
            "prediction":  prediction,
            "probability": round(prob, 2),
            "label_color": label_color,
            "threshold":   RISK_THRESHOLD,
            "doctor":      doctor,
        })

    except Exception as e:
        print("=" * 50)
        print("❌ /data error:")
        print(traceback.format_exc())
        print("=" * 50)
        return jsonify({
            "error": str(e),
            "data": {
                "patient_id":   "PT-ERROR",
                "age":          "--",
                "heart_rate":   "--",
                "cholesterol":  "--",
                "systolic_bp":  "--",
                "diastolic_bp": "--",
                "glucose":      "--",
            },
            "prediction":  str(e),
            "probability": 0,
            "label_color": "good",
            "threshold":   RISK_THRESHOLD,
        }), 200


# ─── API: doctor dashboard data ───────────────────────────────────────────────

@app.route("/api/patient-history")
@login_required
def api_patient_history():
    try:
        limit = int(request.args.get("limit", 50))
    except (ValueError, TypeError):
        limit = 50
    return jsonify({"records": get_recent_records(limit)})


@app.route("/api/risk-alerts")
@login_required
def api_risk_alerts():
    return jsonify({"alerts": get_risk_alerts(20)})


@app.route("/api/trend")
@login_required
def api_trend():
    try:
        hours = int(request.args.get("hours", 1))
    except (ValueError, TypeError):
        hours = 1
    return jsonify({"trend": get_trend_data(hours)})


@app.route("/api/stats")
@login_required
def api_stats():
    return jsonify(get_summary_stats())


# ─── API: security / attack endpoints ────────────────────────────────────────

@app.route("/attacks")
@login_required
def get_attacks():
    return jsonify({"events": []})


@app.route("/attack-stats")
@login_required
def get_attack_stats():
    return jsonify({
        "total_messages":   0,
        "total_attacks":    0,
        "attack_rate":      "0.00%",
        "by_type":          {},
        "by_severity":      {},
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
    })


@app.route("/security")
@login_required
def security_status():
    return jsonify({
        "mqtt_enabled": False,
        "encryption":   "AES-256-GCM (ready)",
        "signing":      "HMAC-SHA256 (ready)",
        "transport":    "Direct mode",
        "auth":         "JWT HS256 (ready)",
    })


@app.route("/alerts")
@login_required
def get_alerts():
    return jsonify({"alerts": []})


# ─── Startup ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()          # doctors table
    init_patient_db()  # patient_records table
    app.run(debug=True, host="0.0.0.0", port=8080)