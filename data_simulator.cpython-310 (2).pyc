import joblib
import pandas as pd
from flask import Flask, render_template, jsonify

from data_simulator import generate_patient_data
from digital_twin import DigitalTwin

app = Flask(__name__)

# Load saved model, scaler, and feature list
saved = joblib.load("models/medical_model.pkl")
model = saved["model"]
scaler = saved["scaler"]
features = saved["features"]

# Dashboard page
@app.route("/")
def home():
    return render_template("index.html")

# API for live dashboard data
@app.route("/data")
def get_data():
    twin = DigitalTwin()

    # Generate simulated patient data
    patient_data = generate_patient_data()

    # Update digital twin
    twin.update(patient_data)

    # Create DataFrame from digital twin state
    df = pd.DataFrame([twin.get_state()])

    # Align features to trained model
    df = df.reindex(columns=features, fill_value=0)

    # Scale input
    df_scaled = scaler.transform(df)

    # Get probability of Heart Disease
    prob = model.predict_proba(df_scaled)[0][1]

    # Threshold for risk
    result = "Heart Disease Risk" if prob > 0.5 else "Normal"

    # Return JSON to dashboard
    return jsonify({
        "data": patient_data,
        "prediction": result,
        "probability": round(prob, 2)  # optional: show probability
    })

if __name__ == "__main__":
    app.run(debug=True)