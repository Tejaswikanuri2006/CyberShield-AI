"""
CyberShield AI - Web Application Backend
Project: A Hybrid Explainable AI Framework for Detecting AI-Generated Cyber Attacks
         Using Transformer-Based Intrusion Detection Systems

Run locally with:
    python app.py
"""

import io
import json
import os
import re
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)
from werkzeug.utils import secure_filename

# Optional SHAP support (used only if installed and supported by the loaded model)
try:
    import shap

    SHAP_INSTALLED = True
except ImportError:
    SHAP_INSTALLED = False

# ---------------------------------------------------------------------------
# App & Path Configuration
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent


def load_env_file(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a local .env file without extra packages."""
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        pass


load_env_file(BASE_DIR / ".env")

UPLOAD_DIR = BASE_DIR / "uploads"
_custom_models_dir = os.environ.get("MODELS_DIR", "").strip()
MODELS_DIR = Path(_custom_models_dir) if _custom_models_dir else (BASE_DIR / "models")
if not MODELS_DIR.is_absolute():
    MODELS_DIR = BASE_DIR / MODELS_DIR
LAST_ANALYSIS_FILE = UPLOAD_DIR / "last_analysis.json"

# Operating mode:
#   "auto"  -> use trained model if present in models/, otherwise Demonstration Mode
#   "demo"  -> force Demonstration Mode even if model files exist
#   "model" -> require a trained model in models/ (error if missing)
APP_MODE = os.environ.get("APP_MODE", "auto").strip().lower()
if APP_MODE not in {"auto", "demo", "model"}:
    APP_MODE = "auto"

try:
    MAX_UPLOAD_MB = max(1, int(os.environ.get("MAX_UPLOAD_MB", "50")))
except ValueError:
    MAX_UPLOAD_MB = 50

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {"csv"}
MAX_PREVIEW_ROWS = 100
MAX_ATTACK_BARS = 8

# Candidate filenames checked automatically in models/
MODEL_CANDIDATES = [
    "transformer_model.joblib",
    "transformer_model.pkl",
    "model.joblib",
    "model.pkl",
]
SCALER_CANDIDATES = ["scaler.joblib", "scaler.pkl"]
ENCODER_CANDIDATES = ["label_encoder.joblib", "label_encoder.pkl"]
FEATURE_COLUMNS_FILE = "feature_columns.json"

# Common ground-truth label column names across IDS datasets (CICIDS2017, UNSW-NB15, NSL-KDD)
LABEL_COLUMN_CANDIDATES = [
    "label",
    "attack_cat",
    "attack_type",
    "attack",
    "classification",
    "class",
    "target",
    "category",
    "is_attack",
]

# Values treated as Normal (benign) traffic
NORMAL_LABEL_VALUES = {
    "benign",
    "normal",
    "0",
    "0.0",
    "legitimate",
    "normal traffic",
    "clean",
}

# Preferred columns to display in the preview table (in priority order)
PREFERRED_DISPLAY_COLUMNS = [
    "Destination Port",
    "Src Port",
    "Dst Port",
    "Source IP",
    "Destination IP",
    "Protocol",
    "proto",
    "service",
    "Flow Duration",
    "dur",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Mean",
]

# Verified research results supplied by the project team (do not modify/invent)
MODEL_PERFORMANCE_RESULTS = [
    {
        "name": "Transformer Model",
        "accuracy": 94.27,
        "role": "Proposed Hybrid IDS Model",
    },
    {
        "name": "Neural Network",
        "accuracy": 90.36,
        "role": "Baseline Comparison Model",
    },
]

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cybershield-ai-dev-key")
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024


# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------
def allowed_file(filename: str) -> bool:
    """Return True if the filename has an allowed .csv extension."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def find_first_existing(directory: Path, candidates: list[str]) -> Path | None:
    """Return the first existing candidate file path inside directory."""
    for name in candidates:
        path = directory / name
        if path.is_file():
            return path
    return None


def load_artifact(path: Path):
    """Load a serialized scikit-learn / joblib / pickle artifact safely."""
    return joblib.load(path)


def get_model_bundle() -> dict:
    """
    Inspect models/ and load a trained model bundle if available.
    Respects APP_MODE ("auto", "demo", or "model") without faking predictions.
    """
    if APP_MODE == "demo":
        return {
            "loaded": False,
            "model": None,
            "model_file": None,
            "scaler": None,
            "label_encoder": None,
            "feature_columns": None,
            "shap_installed": SHAP_INSTALLED,
            "error": None,
            "app_mode": APP_MODE,
        }

    model_path = find_first_existing(MODELS_DIR, MODEL_CANDIDATES)
    if model_path is None:
        missing_error = None
        if APP_MODE == "model":
            missing_error = (
                f"APP_MODE is set to 'model', but no trained model file was found in '{MODELS_DIR}'. "
                f"Add one of {', '.join(MODEL_CANDIDATES)} or set APP_MODE=auto in .env."
            )
        return {
            "loaded": False,
            "model": None,
            "model_file": None,
            "scaler": None,
            "label_encoder": None,
            "feature_columns": None,
            "shap_installed": SHAP_INSTALLED,
            "error": missing_error,
            "app_mode": APP_MODE,
        }

    try:
        model = load_artifact(model_path)
    except Exception as exc:
        return {
            "loaded": False,
            "model": None,
            "model_file": model_path.name,
            "scaler": None,
            "label_encoder": None,
            "feature_columns": None,
            "shap_installed": SHAP_INSTALLED,
            "error": f"Failed to load model file '{model_path.name}': {exc}",
            "app_mode": APP_MODE,
        }

    scaler_path = find_first_existing(MODELS_DIR, SCALER_CANDIDATES)
    encoder_path = find_first_existing(MODELS_DIR, ENCODER_CANDIDATES)
    features_path = MODELS_DIR / FEATURE_COLUMNS_FILE

    load_errors = []
    scaler = None
    if scaler_path:
        try:
            scaler = load_artifact(scaler_path)
        except Exception as exc:
            load_errors.append(f"scaler '{scaler_path.name}': {exc}")

    label_encoder = None
    if encoder_path:
        try:
            label_encoder = load_artifact(encoder_path)
        except Exception as exc:
            load_errors.append(f"label encoder '{encoder_path.name}': {exc}")

    feature_columns = None
    if features_path.is_file():
        try:
            with features_path.open("r", encoding="utf-8") as fh:
                parsed = json.load(fh)
            if isinstance(parsed, list):
                feature_columns = [str(col).strip() for col in parsed]
        except Exception as exc:
            load_errors.append(f"'{FEATURE_COLUMNS_FILE}': {exc}")

    return {
        "loaded": True,
        "model": model,
        "model_file": model_path.name,
        "scaler": scaler,
        "label_encoder": label_encoder,
        "feature_columns": feature_columns,
        "shap_installed": SHAP_INSTALLED,
        "error": f"Failed to load optional artifact(s) — {'; '.join(load_errors)}" if load_errors else None,
        "app_mode": APP_MODE,
    }


def detect_label_column(columns: list[str]) -> str | None:
    """Find a ground-truth label column in the CSV using case-insensitive matching."""
    lower_map = {col.lower().strip(): col for col in columns}
    for candidate in LABEL_COLUMN_CANDIDATES:
        if candidate in lower_map:
            return lower_map[candidate]
    return None


def classify_label_value(raw_value) -> tuple[str, str]:
    """
    Convert a raw label string or numeric value into:
    (status: 'Normal Traffic' | 'Malicious Traffic', category: display name)
    """
    if pd.isna(raw_value):
        return "Malicious Traffic", "Unknown"

    text = str(raw_value).strip()
    if not text:
        return "Malicious Traffic", "Unknown"

    normalized = text.lower()
    if normalized in NORMAL_LABEL_VALUES:
        return "Normal Traffic", "BENIGN"

    # Clean up weird encoding characters sometimes seen in CICIDS2017 (e.g., Web Attack )
    clean_category = re.sub(r"[^\x20-\x7E]+", "-", text).strip()
    if clean_category in {"1", "1.0"}:
        clean_category = "Attack (Label 1)"
    return "Malicious Traffic", clean_category


def read_traffic_csv(file_path: Path) -> pd.DataFrame:
    """Read a CSV safely using common encodings and clean whitespace in headers."""
    last_error = None
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            df = pd.read_csv(file_path, encoding=encoding, low_memory=False)
            df.columns = [str(col).strip() for col in df.columns]
            return df
        except UnicodeDecodeError as exc:
            last_error = exc
            continue
        except pd.errors.EmptyDataError as exc:
            raise ValueError("The uploaded CSV file is empty and contains no data.") from exc
        except pd.errors.ParserError as exc:
            raise ValueError(
                "The uploaded file could not be parsed as a valid CSV. Please check delimiters and formatting."
            ) from exc

    raise ValueError(f"Unable to decode the uploaded CSV file: {last_error}")


def select_display_columns(df: pd.DataFrame, label_col: str | None) -> list[str]:
    """Select up to 5 concise, informative columns for the results table."""
    available = [col for col in df.columns if col != label_col]
    selected: list[str] = []

    lower_available = {col.lower(): col for col in available}
    for pref in PREFERRED_DISPLAY_COLUMNS:
        match = lower_available.get(pref.lower())
        if match and match not in selected:
            selected.append(match)
        if len(selected) >= 5:
            return selected

    for col in available:
        if col not in selected:
            selected.append(col)
        if len(selected) >= 5:
            break

    return selected


def format_cell_value(value) -> str:
    """Format a dataframe value cleanly for HTML table display."""
    if pd.isna(value):
        return "—"
    if isinstance(value, (float, np.floating)):
        if np.isinf(value):
            return "Inf" if value > 0 else "-Inf"
        if abs(value) >= 1000:
            return f"{value:,.1f}"
        if value.is_integer():
            return f"{int(value)}"
        return f"{value:.3f}"
    if isinstance(value, (int, np.integer)):
        return f"{int(value):,}"
    return str(value).strip()


def try_compute_shap_summary(model, X_sample: pd.DataFrame) -> list[dict] | None:
    """
    Compute top SHAP feature importances if SHAP is installed and the loaded model supports it.
    Returns None cleanly if unsupported.
    """
    if not SHAP_INSTALLED or X_sample.empty:
        return None
    try:
        sample = X_sample.head(min(25, len(X_sample)))
        explainer = shap.Explainer(model, sample)
        values = explainer(sample)
        shap_vals = values.values
        # Multi-class output shape: (samples, features, classes)
        if shap_vals.ndim == 3:
            mean_abs = np.mean(np.abs(shap_vals), axis=(0, 2))
        else:
            mean_abs = np.mean(np.abs(shap_vals), axis=0)

        ranking = sorted(
            zip(sample.columns.tolist(), mean_abs.tolist()),
            key=lambda item: item[1],
            reverse=True,
        )[:6]
        return [{"feature": name, "importance": round(float(score), 4)} for name, score in ranking]
    except Exception:
        return None


def analyze_dataframe(df: pd.DataFrame, filename: str, bundle: dict) -> dict:
    """Validate and analyze a network traffic dataframe using the loaded model or honest demo mode."""
    if df.empty:
        raise ValueError("The uploaded CSV contains column headers but zero traffic records.")
    if len(df.columns) < 2:
        raise ValueError(
            f"Incompatible dataset: found only {len(df.columns)} column. "
            "Network traffic CSV datasets (such as CICIDS2017) must contain multiple feature columns."
        )

    label_col = detect_label_column(df.columns.tolist())

    # Convert inf values common in CICIDS2017 flow rates
    numeric_candidates = [col for col in df.columns if col != label_col]
    numeric_cols = []
    for col in numeric_candidates:
        if pd.api.types.is_numeric_dtype(df[col]):
            numeric_cols.append(col)
        else:
            coerced = pd.to_numeric(df[col].replace([np.inf, -np.inf], np.nan), errors="coerce")
            if coerced.notna().mean() >= 0.8:
                numeric_cols.append(col)

    if len(numeric_cols) == 0:
        raise ValueError(
            "Incompatible dataset: no numeric network traffic features were detected. "
            "Please upload a flow-based CSV dataset such as CICIDS2017."
        )

    total_records = int(len(df))
    display_cols = select_display_columns(df, label_col)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    statuses: list[str] = []
    categories: list[str] = []
    shap_summary = None
    mode = ""
    mode_label = ""
    mode_notice = ""
    classified = False

    # ------------------------------------------------------------------
    # Path 1: Trained ML model loaded from models/
    # ------------------------------------------------------------------
    if bundle["loaded"]:
        model = bundle["model"]
        expected_cols = bundle["feature_columns"]

        if expected_cols:
            missing_cols = [col for col in expected_cols if col not in df.columns]
            if missing_cols:
                preview_missing = ", ".join(missing_cols[:8])
                extra = f" (+{len(missing_cols) - 8} more)" if len(missing_cols) > 8 else ""
                raise ValueError(
                    f"Dataset columns do not match the loaded model's expected features "
                    f"({len(missing_cols)} missing): {preview_missing}{extra}."
                )
            feature_df = df[expected_cols].copy()
        else:
            feature_df = df[numeric_cols].copy()

        # Coerce to numeric and clean Inf / NaN values
        for col in feature_df.columns:
            feature_df[col] = pd.to_numeric(feature_df[col], errors="coerce")
        feature_df = feature_df.replace([np.inf, -np.inf], np.nan)
        feature_df = feature_df.fillna(feature_df.median(numeric_only=True)).fillna(0.0)

        X_input = feature_df
        if bundle["scaler"] is not None:
            try:
                scaled = bundle["scaler"].transform(feature_df)
                X_input = pd.DataFrame(scaled, columns=feature_df.columns)
            except Exception as exc:
                raise ValueError(
                    f"Feature scaling failed with the loaded scaler: {exc}. "
                    "Verify that the uploaded CSV matches the training feature schema."
                ) from exc

        try:
            raw_preds = model.predict(X_input)
        except Exception as exc:
            raise ValueError(
                f"Model prediction failed on this dataset: {exc}. "
                "Please ensure the CSV features match what the trained model expects."
            ) from exc

        if bundle["label_encoder"] is not None:
            try:
                raw_preds = bundle["label_encoder"].inverse_transform(raw_preds)
            except Exception:
                pass

        for pred in raw_preds:
            status, category = classify_label_value(pred)
            statuses.append(status)
            categories.append(category)

        shap_summary = try_compute_shap_summary(model, X_input)

        classified = True
        mode = "ml_model"
        mode_label = "Trained Model Inference"
        mode_notice = (
            f"Predictions generated by loaded model '{bundle['model_file']}' "
            f"using {len(feature_df.columns)} input features."
        )

    # ------------------------------------------------------------------
    # Path 2: No trained model -> Honest Demonstration Mode
    # ------------------------------------------------------------------
    elif label_col is not None:
        for val in df[label_col].tolist():
            status, category = classify_label_value(val)
            statuses.append(status)
            categories.append(category)

        classified = True
        mode = "demo_labeled"
        mode_label = "Demonstration Mode (Dataset Labels)"
        mode_notice = (
            f"No trained Transformer model was found in models/. Instead of generating fake predictions, "
            f"CyberShield AI is displaying the ground-truth labels found in the uploaded CSV column '{label_col}'."
        )

    # ------------------------------------------------------------------
    # Path 3: No trained model & no label column -> Structural Inspection
    # ------------------------------------------------------------------
    else:
        statuses = ["Unclassified"] * total_records
        categories = ["Model Required"] * total_records

        classified = False
        mode = "demo_unlabeled"
        mode_label = "Demonstration Mode (Unlabeled CSV)"
        mode_notice = (
            "No trained Transformer model was found in models/, and this CSV does not contain a label column "
            "(such as Label, Attack, Class, or Target). Structural validation passed, and no fake predictions "
            "were generated. Add your trained model to models/ to run live classification."
        )

    # Aggregate counts
    if classified:
        normal_count = sum(1 for s in statuses if s == "Normal Traffic")
        malicious_count = sum(1 for s in statuses if s == "Malicious Traffic")
        normal_pct = round((normal_count / total_records) * 100, 2)
        malicious_pct = round((malicious_count / total_records) * 100, 2)

        attack_series = pd.Series(
            [cat for status, cat in zip(statuses, categories) if status == "Malicious Traffic"]
        )
        if not attack_series.empty:
            counts = attack_series.value_counts()
            top_counts = counts.head(MAX_ATTACK_BARS)
            attack_breakdown = {str(k): int(v) for k, v in top_counts.items()}
            if len(counts) > MAX_ATTACK_BARS:
                attack_breakdown["Other Attacks"] = int(counts.iloc[MAX_ATTACK_BARS:].sum())
        else:
            attack_breakdown = {}
    else:
        normal_count = 0
        malicious_count = 0
        normal_pct = 0.0
        malicious_pct = 0.0
        attack_breakdown = {}

    # Build preview rows (first MAX_PREVIEW_ROWS records)
    preview_rows = []
    limit = min(total_records, MAX_PREVIEW_ROWS)
    for idx in range(limit):
        row = df.iloc[idx]
        preview_rows.append(
            {
                "row_num": idx + 1,
                "cells": [format_cell_value(row[col]) for col in display_cols],
                "category": categories[idx],
                "status": statuses[idx],
            }
        )

    return {
        "filename": filename,
        "analyzed_at": timestamp,
        "total_records": total_records,
        "total_columns": int(len(df.columns)),
        "numeric_feature_count": int(len(numeric_cols)),
        "label_column": label_col,
        "classified": classified,
        "mode": mode,
        "mode_label": mode_label,
        "mode_notice": mode_notice,
        "normal_count": normal_count,
        "malicious_count": malicious_count,
        "normal_pct": normal_pct,
        "malicious_pct": malicious_pct,
        "attack_breakdown": attack_breakdown,
        "display_columns": display_cols,
        "preview_rows": preview_rows,
        "preview_limit": limit,
        "shap_summary": shap_summary,
    }


def save_last_analysis(result: dict) -> None:
    """Persist the latest compact analysis summary so the Dashboard stays synced."""
    try:
        with LAST_ANALYSIS_FILE.open("w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    except Exception:
        pass


def load_last_analysis() -> dict | None:
    """Load the latest analysis summary if one exists."""
    if not LAST_ANALYSIS_FILE.is_file():
        return None
    try:
        with LAST_ANALYSIS_FILE.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.context_processor
def inject_model_status():
    """Expose lightweight model status to every template's navigation/footer."""
    bundle = get_model_bundle()
    return {
        "model_loaded": bundle["loaded"],
        "model_file": bundle["model_file"],
        "shap_installed": bundle["shap_installed"],
    }


@app.route("/favicon.ico")
def favicon():
    """Serve the CyberShield AI logo as the browser favicon to prevent 404 logs."""
    return send_from_directory(
        BASE_DIR / "static" / "images",
        "logo.jpg",
        mimetype="image/jpeg",
    )


@app.route("/")
def index():
    """Page 1: Home Page."""
    analysis = load_last_analysis()
    return render_template("index.html", last_analysis=analysis)


@app.route("/analysis", methods=["GET", "POST"])
def analysis():
    """Page 2: Traffic Analysis (CSV upload, validation, prediction table)."""
    bundle = get_model_bundle()
    error = bundle["error"]
    result = load_last_analysis()

    if request.method == "POST":
        if bundle["app_mode"] == "model" and not bundle["loaded"]:
            return render_template("analysis.html", result=result, error=bundle["error"]), 503

        if "traffic_file" not in request.files:
            error = "No file was selected. Please choose a network traffic CSV file to analyze."
            return render_template("analysis.html", result=result, error=error), 400

        file = request.files["traffic_file"]
        if not file or file.filename == "":
            error = "No file was selected. Please choose a network traffic CSV file."
            return render_template("analysis.html", result=result, error=error), 400

        if not allowed_file(file.filename):
            error = "Invalid file type. Only .csv network traffic datasets are supported."
            return render_template("analysis.html", result=result, error=error), 400

        original_name = Path(file.filename.replace("\\", "/")).name
        safe_name = secure_filename(original_name) or "uploaded_traffic.csv"
        saved_path = UPLOAD_DIR / safe_name

        try:
            file.save(saved_path)
            df = read_traffic_csv(saved_path)
            result = analyze_dataframe(df, original_name, bundle)
            save_last_analysis(result)
            error = bundle["error"]
        except ValueError as exc:
            error = str(exc)
            return render_template("analysis.html", result=load_last_analysis(), error=error), 400
        except Exception as exc:
            error = f"An unexpected error occurred while processing the CSV file: {exc}"
            return render_template("analysis.html", result=load_last_analysis(), error=error), 500

    return render_template("analysis.html", result=result, error=error)


@app.route("/analysis/clear", methods=["POST"])
def clear_analysis():
    """Clear the stored latest analysis result."""
    if LAST_ANALYSIS_FILE.is_file():
        LAST_ANALYSIS_FILE.unlink()
    return redirect(url_for("analysis"))


@app.route("/dashboard")
def dashboard():
    """Page 3: Dashboard (Summary metrics + Chart.js distribution and attack charts)."""
    result = load_last_analysis()
    return render_template("dashboard.html", result=result)


@app.route("/performance")
def performance():
    """Page 4: Model Performance (Verified research results only)."""
    transformer_acc = MODEL_PERFORMANCE_RESULTS[0]["accuracy"]
    nn_acc = MODEL_PERFORMANCE_RESULTS[1]["accuracy"]
    improvement = round(transformer_acc - nn_acc, 2)
    return render_template(
        "performance.html",
        results=MODEL_PERFORMANCE_RESULTS,
        improvement=improvement,
    )


@app.route("/about")
def about():
    """Page 5: About Project."""
    return render_template("about.html")


@app.route("/api/analysis")
def api_analysis():
    """JSON endpoint returning the latest analysis summary for charts or inspection."""
    result = load_last_analysis()
    if not result:
        return jsonify({"has_data": False, "message": "No dataset has been analyzed yet."})
    return jsonify({"has_data": True, "analysis": result})


@app.route("/download-sample")
def download_sample():
    """
    Serve a small, clearly labelled CICIDS2017-format CSV sample so reviewers can
    test the upload workflow immediately in Demonstration Mode.
    """
    buffer = io.StringIO()
    buffer.write(
        "Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,"
        "Flow Bytes/s,Flow Packets/s,Packet Length Mean,Label\n"
        "443,125430,12,10,4820.5,175.4,219.1,BENIGN\n"
        "80,84210,8,6,3105.2,166.2,184.5,BENIGN\n"
        "53,2410,2,2,19834.0,1659.7,74.2,BENIGN\n"
        "80,4512000,14,1,124.8,3.3,42.0,DDoS\n"
        "80,5103200,16,0,108.4,3.1,38.4,DDoS\n"
        "22,194300,22,18,6420.1,205.8,148.6,SSH-Patator\n"
        "21,168900,18,16,4210.7,201.3,124.9,FTP-Patator\n"
        "443,98200,6,6,2140.6,122.2,196.4,BENIGN\n"
        "8080,62450,9,4,1582.0,208.1,91.0,Bot\n"
        "1433,1250,2,0,0.0,1600.0,0.0,PortScan\n"
        "3306,1180,2,0,0.0,1694.9,0.0,PortScan\n"
        "80,8940200,12,2,94.2,1.5,58.3,DoS Hulk\n"
        "80,9120500,15,1,87.6,1.7,51.2,DoS Hulk\n"
        "443,210450,14,12,5940.8,123.5,242.0,BENIGN\n"
        "53,3120,2,2,16025.6,1282.1,68.5,BENIGN\n"
        "80,4892100,18,0,112.4,3.7,40.1,DDoS\n"
        "80,44200,7,5,2840.2,271.5,162.8,BENIGN\n"
        "80,9650400,13,1,83.1,1.4,49.5,DoS Hulk\n"
        "445,1420,2,0,0.0,1408.5,0.0,PortScan\n"
        "443,156230,10,9,4120.3,121.6,225.7,BENIGN\n"
    )
    return Response(
        buffer.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=sample_cicids2017_demo.csv"
        },
    )


@app.errorhandler(413)
def file_too_large(_error):
    """Handle uploads larger than the configured MAX_UPLOAD_MB limit cleanly."""
    return (
        render_template(
            "analysis.html",
            result=load_last_analysis(),
            error=(
                f"Uploaded file exceeds the {MAX_UPLOAD_MB} MB size limit. "
                "Please upload a smaller CSV slice."
            ),
        ),
        413,
    )


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "false").strip().lower() == "true"
    app.run(host=host, port=port, debug=debug)
