import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import GradientBoostingClassifier
import joblib
import os

# Load dataset
data = pd.read_csv("dataset/dataset.csv")

# Remove ID
data = data.drop("id", axis=1)

# Replace missing values
data = data.replace("?", None)
data = data.dropna()

# Convert categorical columns
data = pd.get_dummies(data)

# Features and target
X = data.drop("num", axis=1)
y = data["num"]

# Convert to binary classification
y = y.apply(lambda x: 1 if x > 0 else 0)

# Save feature names
feature_names = X.columns.tolist()

# Normalize data
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y,
    test_size=0.2,
    stratify=y,
    random_state=42
)

# Train model
model = GradientBoostingClassifier(
    n_estimators=200,
    learning_rate=0.05,
    max_depth=3
)

model.fit(X_train, y_train)

# Prediction
predictions = model.predict(X_test)

# Accuracy
accuracy = accuracy_score(y_test, predictions)

print("Model Accuracy:", accuracy)
print(classification_report(y_test, predictions))

# Save everything
os.makedirs("models", exist_ok=True)

joblib.dump({
    "model": model,
    "scaler": scaler,
    "features": feature_names
}, "models/medical_model.pkl")
