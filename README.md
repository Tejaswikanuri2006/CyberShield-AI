# CyberShield AI

**A Hybrid Explainable AI Framework for Detecting AI-Generated Cyber Attacks Using Transformer-Based Intrusion Detection Systems**

CyberShield AI is a Flask-based web application developed as a final-year engineering project demonstration. It allows users to upload network traffic CSV datasets (such as CICIDS2017), validate and inspect flow features, view Normal vs. Malicious traffic distributions, and compare verified model performance results.

---

## Project Objectives

1. Detect normal and malicious network traffic—including patterns associated with AI-generated and evasive attacks—using a Transformer-based Intrusion Detection System (IDS).
2. Leverage Conditional Generative Adversarial Networks (CGAN) during offline model training to address class imbalance across rare attack categories.
3. Provide transparent explanations for predictions via SHAP feature attribution when compatible trained models are loaded.
4. Offer a clean, honest, beginner-friendly web interface that never generates fake ML predictions or invented accuracy scores.

---

## Features & Modules

| Module | Route | Status |
|---|---|---|
| **Home Page** | `/` | Implemented — logo, title, project overview, workflow, and navigation |
| **Traffic Analysis** | `/analysis` | Implemented — CSV upload, validation, preprocessing, KPI cards, filterable table, downloadable sample CSV |
| **Dashboard** | `/dashboard` | Implemented — Total/Normal/Malicious KPIs, Chart.js Traffic Distribution pie/doughnut chart & Attack Statistics bar chart |
| **Model Performance** | `/performance` | Implemented — Verified accuracy comparison (Transformer **94.27%** vs. Neural Network **90.36%**, **+3.91%** gain) and Chart.js bar chart |
| **About Project** | `/about` | Implemented — Project overview, objectives, Transformer IDS, CGAN, SHAP, pipeline diagram, and technologies used |
| **SHAP Explainability** | Inside `/analysis` | Ready when `shap` is installed and a compatible trained model is placed in `models/` (currently inactive in Demo Mode) |
| **CGAN Synthetic Generation** | — | Documented conceptually on `/about`; offline training component (not exposed as a web generator) |
| **Detection History & Export** | `/api/analysis`, `/analysis/clear` | Stores the most recent analysis in `uploads/last_analysis.json`; multi-run history and CSV/PDF export are not yet implemented |

---

## Technologies Used

- **Frontend:** HTML5, CSS3, JavaScript, Chart.js (v4.4.3 CDN)
- **Backend:** Python 3.10+ (verified on 3.12), Flask 3.x
- **Data Processing:** Pandas, NumPy
- **Machine Learning:** Scikit-learn, Joblib
- **Explainable AI (optional):** SHAP

---

## Project Folder Structure

```text
CyberShield-AI/
├── app.py                  # Flask server, CSV validation, model loader & API routes
├── requirements.txt        # Python dependencies
├── .env.example            # Configuration template (APP_MODE, HOST, PORT, etc.)
├── .gitignore              # Excludes venv, cache, .env, uploads, datasets & weights
├── README.md
├── templates/
│   ├── index.html          # Home Page
│   ├── analysis.html       # Traffic Analysis Page
│   ├── dashboard.html      # Dashboard Page
│   ├── performance.html    # Model Performance Page
│   └── about.html          # About Project Page
├── static/
│   ├── css/
│   │   └── style.css       # Dark navy & subtle cyan theme
│   ├── js/
│   │   └── script.js       # Dropzone, filters & Chart.js visualizations
│   └── images/
│       ├── logo.jpg
│       └── hero.jpg
├── uploads/
│   └── .gitkeep            # Stores uploaded CSVs & latest analysis locally (ignored by Git)
└── models/
    └── README.md           # Model integration instructions (weights ignored by Git)
```

---

## Installation & Execution (Windows PowerShell)

1. **Open PowerShell and navigate to the project folder:**

   ```powershell
   cd path\to\CyberShield-AI
   ```

2. **Check Python version (Python 3.10 or newer recommended):**

   ```powershell
   python --version
   ```

3. **Create and activate a virtual environment:**

   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

   *(If PowerShell blocks script execution, run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` once.)*

4. **Install dependencies:**

   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

5. *(Optional)* **Copy the configuration template:**

   ```powershell
   Copy-Item .env.example .env
   ```

6. **Start the Flask server:**

   ```powershell
   python app.py
   ```

7. **Open the application in your browser:**

   - Home Page: `http://127.0.0.1:5000/`
   - Dashboard: `http://127.0.0.1:5000/dashboard`
   - Traffic Analysis: `http://127.0.0.1:5000/analysis`
   - Model Performance: `http://127.0.0.1:5000/performance`
   - About Project: `http://127.0.0.1:5000/about`

### macOS / Linux

```bash
cd CyberShield-AI
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

---

## Dataset Requirements

- Format: **`.csv`** (UTF-8, UTF-8-SIG, or Latin-1 encoded), up to `50 MB` by default (`MAX_UPLOAD_MB`).
- Compatible with flow-based network intrusion datasets such as **CICIDS2017** (leading/trailing whitespace in headers and `inf`/`-inf` values are cleaned automatically).
- Requires at least 2 columns and at least 1 numeric traffic feature column.
- In **Demonstration Mode**, datasets containing a ground-truth label column (`Label`, `Attack`, `Attack_Cat`, `Attack_Type`, `Class`, `Classification`, `Target`, `Category`, or `Is_Attack`) display accurate counts and charts directly from those labels. Unlabeled CSVs are validated structurally without fabricating predictions.
- A small sample CSV can be downloaded directly from the **Traffic Analysis** page (`Download sample CICIDS2017-format CSV`).

---

## Model Integration & Operating Modes

CyberShield AI supports switching between **Demonstration Mode** and **Live Model Inference** using the `APP_MODE` setting in `.env` (or as an environment variable):

| `APP_MODE` | Behavior |
|---|---|
| `auto` *(default)* | Automatically loads a trained model from `models/` if present; otherwise runs in clearly labelled Demonstration Mode. |
| `demo` | Forces Demonstration Mode even if model files exist in `models/`. |
| `model` | Requires a trained model in `models/`; returns a clear error instead of falling back to Demonstration Mode. |

### Adding Your Trained Model

Place your trained artifacts inside `models/` (large weights are excluded by `.gitignore`):

- **Model** (first match is loaded): `transformer_model.joblib`, `transformer_model.pkl`, `model.joblib`, or `model.pkl`
- **Optional scaler:** `scaler.joblib` or `scaler.pkl`
- **Optional label encoder:** `label_encoder.joblib` or `label_encoder.pkl`
- **Optional feature list:** `feature_columns.json` (JSON array of exact CSV column names expected by the model)

To enable **SHAP Explainability**, uncomment `shap>=0.44.0` in `requirements.txt`, run `pip install -r requirements.txt`, and use a model supported by `shap.Explainer`.

---

## Screenshots

Add screenshots from your local run to `docs/screenshots/` and link them here:

- Home Page (`/`): *Add screenshot*
- Traffic Analysis (`/analysis`): *Add screenshot*
- Dashboard (`/dashboard`): *Add screenshot*
- Model Performance (`/performance`): *Add screenshot*
- About Project (`/about`): *Add screenshot*

---

## Notes on Large Files & Secrets

- Do not commit `.env`, API keys, uploaded CSV datasets (`uploads/*`), or large trained model weights (`models/*.pkl`, `*.joblib`, `*.pt`, `*.h5`, `*.keras`). These are excluded in `.gitignore`.
- If you share trained model weights with collaborators, host them externally (e.g., GitHub Releases, Google Drive, or Hugging Face) and document the download link inside `models/README.md`.
