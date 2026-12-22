# Models Directory

Place your trained intrusion detection model artifacts here to enable live ML inference in CyberShield AI.

## Supported Files

CyberShield AI checks this directory automatically for:

- **Model** (first match is loaded):
  - `transformer_model.joblib`
  - `transformer_model.pkl`
  - `model.joblib`
  - `model.pkl`
- **Optional Preprocessing & Postprocessing**:
  - `scaler.joblib` or `scaler.pkl` (e.g., fitted `StandardScaler` / `MinMaxScaler`)
  - `label_encoder.joblib` or `label_encoder.pkl` (maps numeric class IDs back to label strings)
  - `feature_columns.json` (JSON array of exact CSV column names expected by the model)

## Current State

No trained model file is currently placed in this folder, so the application runs in **Demonstration Mode** without generating fake ML predictions.

- If an uploaded CSV contains a ground-truth label column (such as `Label` in CICIDS2017), CyberShield AI transparently displays those dataset labels and statistics.
- If an uploaded CSV has no label column, CyberShield AI validates the file structure and informs you that a trained model is required for classification.

## SHAP Explainability

If the `shap` package is installed and the loaded model is compatible with `shap.Explainer`, CyberShield AI automatically computes and displays top contributing features on the Traffic Analysis page.
