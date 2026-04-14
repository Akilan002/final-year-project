"""
patient_store.py  –  persist every prediction to MySQL
Table: patient_records
Uses PyMySQL (handles MySQL 8 caching_sha2_password natively)
"""

import pymysql
import pymysql.cursors
from datetime import datetime

# ── adjust these to match your MySQL Workbench connection ─────────────────────
DB_CONFIG = {
    "host":      "localhost",
    "port":      3306,
    "user":      "root",
    "password":  "Root123",
    "database":  "digital_twin_medical",
    "charset":   "utf8mb4",
}
# ─────────────────────────────────────────────────────────────────────────────


def _connect(with_db: bool = True):
    cfg = {k: v for k, v in DB_CONFIG.items()}
    if not with_db:
        cfg.pop("database", None)
    return pymysql.connect(**cfg)


def init_patient_db():
    """Create database + table if they don't exist."""
    conn = _connect(with_db=False)
    cur  = conn.cursor()

    cur.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_CONFIG['database']}`")
    cur.execute(f"USE `{DB_CONFIG['database']}`")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS patient_records (
            id            INT AUTO_INCREMENT PRIMARY KEY,
            patient_id    VARCHAR(20)    NOT NULL,
            recorded_at   DATETIME       NOT NULL,
            age           INT,
            heart_rate    INT,
            cholesterol   INT,
            systolic_bp   INT,
            diastolic_bp  INT,
            glucose       INT,
            prediction    VARCHAR(40)    NOT NULL,
            probability   FLOAT          NOT NULL,
            is_risky      TINYINT(1)     NOT NULL DEFAULT 0,
            doctor        VARCHAR(100)   DEFAULT '',
            INDEX idx_patient  (patient_id),
            INDEX idx_risky    (is_risky),
            INDEX idx_recorded (recorded_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)

    conn.commit()
    cur.close()
    conn.close()
    print("✅ patient_records table ready")


def save_record(patient_data: dict, prediction: str, probability: float,
                is_risky: bool, doctor: str = ""):
    """Insert one monitoring snapshot."""
    conn = _connect()
    cur  = conn.cursor()
    cur.execute("""
        INSERT INTO patient_records
            (patient_id, recorded_at, age, heart_rate, cholesterol,
             systolic_bp, diastolic_bp, glucose, prediction,
             probability, is_risky, doctor)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """, (
        str(patient_data["patient_id"]),
        datetime.now(),
        int(patient_data.get("age", 0)),
        int(patient_data.get("heart_rate", 0)),
        int(patient_data.get("cholesterol", 0)),
        int(patient_data.get("systolic_bp", 0)),
        int(patient_data.get("diastolic_bp", 0)),
        int(patient_data.get("glucose", 0)),
        str(prediction),
        float(round(probability, 4)),
        1 if is_risky else 0,
        str(doctor),
    ))
    conn.commit()
    cur.close()
    conn.close()


def get_recent_records(limit: int = 50) -> list:
    """Latest N records (all patients)."""
    conn = _connect()
    cur  = conn.cursor(pymysql.cursors.DictCursor)
    cur.execute("""
        SELECT * FROM patient_records
        ORDER BY recorded_at DESC
        LIMIT %s
    """, (limit,))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    for r in rows:
        if isinstance(r.get("recorded_at"), datetime):
            r["recorded_at"] = r["recorded_at"].strftime("%Y-%m-%d %H:%M:%S")
    return rows


def get_risk_alerts(limit: int = 20) -> list:
    """Only the risky records, most recent first."""
    conn = _connect()
    cur  = conn.cursor(pymysql.cursors.DictCursor)
    cur.execute("""
        SELECT * FROM patient_records
        WHERE is_risky = 1
        ORDER BY recorded_at DESC
        LIMIT %s
    """, (limit,))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    for r in rows:
        if isinstance(r.get("recorded_at"), datetime):
            r["recorded_at"] = r["recorded_at"].strftime("%Y-%m-%d %H:%M:%S")
    return rows


def get_trend_data(hours: int = 1) -> list:
    """Probability trend for the chart (last N hours)."""
    conn = _connect()
    cur  = conn.cursor(pymysql.cursors.DictCursor)
    cur.execute("""
        SELECT patient_id, recorded_at, probability, is_risky
        FROM patient_records
        WHERE recorded_at >= NOW() - INTERVAL %s HOUR
        ORDER BY recorded_at ASC
        LIMIT 200
    """, (hours,))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    for r in rows:
        if isinstance(r.get("recorded_at"), datetime):
            r["recorded_at"] = r["recorded_at"].strftime("%Y-%m-%d %H:%M:%S")
    return rows


def get_summary_stats() -> dict:
    """Quick counts for the header cards."""
    conn = _connect()
    cur  = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM patient_records")
    total = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM patient_records WHERE is_risky = 1")
    risky = cur.fetchone()[0]

    cur.execute("SELECT COUNT(DISTINCT patient_id) FROM patient_records")
    unique_patients = cur.fetchone()[0]

    cur.execute("SELECT AVG(probability) FROM patient_records")
    avg_prob = cur.fetchone()[0] or 0.0

    cur.close()
    conn.close()
    return {
        "total_records":   total,
        "risky_count":     risky,
        "unique_patients": unique_patients,
        "avg_probability": round(float(avg_prob), 3),
    }