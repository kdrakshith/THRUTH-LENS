---
title: TruthLens
emoji: 🔍
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
---

# TruthLens: Integrated Web-Based Image Authentication & Digital Forensic Analysis System

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![Framework](https://img.shields.io/badge/Framework-Flask%203.1-black.svg)](https://flask.palletsprojects.com/)
[![Deep Learning](https://img.shields.io/badge/Deep%20Learning-PyTorch%20CNN-ee4c2c.svg)](https://pytorch.org/)
[![Database](https://img.shields.io/badge/Database-MySQL%20%7C%20SQLite-4479A1.svg)](https://mysql.com)
[![License](https://img.shields.io/badge/License-Academic%20Evaluation-green.svg)]()

**TruthLens** is a modern, responsive web application for image authenticity verification, registered original image identification, and digital forensic examination.

The system combines cryptographic hashing, deep learning watermarking, perceptual hashing, metadata analysis, and digital image forensics into a unified, explainable platform.

---

## Key Modules & Capabilities

### 1. Dashboard (Module 1)
- **Real-Time Counters:** Total registered images, total examined assets, potentially manipulated images, and verified authentic assets.
- **Verdict Distribution Analytics:** Interactive doughnut charts powered by Chart.js.
- **Recent Activities Ledger:** Live inspection log with verdict badges and one-click PDF downloads.

### 2. Image Registration (Module 2)
- **Unique Asset IDs:** Generates unique identifiers (e.g., `TL-20261105-XXXX`).
- **Cryptographic & Perceptual Hashing:** Calculates immutable **SHA-256** signatures alongside **pHash** and **dHash** vectors.
- **Deep Learning Digital Watermarking:** Injects a 64-bit secret HMAC payload into the spatial-frequency domain using a **PyTorch CNN Residual Network**.
- **Imperceptible Fidelity:** Achieves high image quality (**PSNR > 46 dB**, MSE < 1.5).

### 3. Image Verification (Module 3)
Supports two operational scenarios:
- **Scenario A (Registered Asset Identified):**
  - Matches exact SHA-256 or nearest perceptual hash in the registry.
  - Extracts and authenticates embedded 64-bit watermark (100% bit accuracy on uncorrupted originals).
  - Performs pixel-by-pixel differential and Structural Similarity Index (**SSIM**) comparison against the registered original.
- **Scenario B (Unregistered Evidence):**
  - Analyzes unregistered images independently.
  - **Forensic Principle:** An image is **never classified as fake simply because it is absent from the database**.

### 4. Digital Forensic Analysis Suite (Module 4)
- **Error Level Analysis (ELA):** Identifies localized compression discrepancies caused by selective editing or re-saving.
- **Sensor Noise Inconsistency Analysis:** Extracts high-frequency sensor residuals and calculates regional noise variance across blocks to identify spliced foreign elements.
- **Copy-Move Forgery Detection:** Employs ORB feature clustering with spatial vector distance filtering to uncover cloned patches within identical frames.
- **AI Spectral & Texture Artifact Detection:** Evaluates 2D FFT frequency roll-off and neural micro-texture inconsistencies.
- **Metadata & EXIF Provenance:** Inspects camera make/model, timestamps, and signatures of editing software (Photoshop, Canva, GIMP, Lightroom, etc.).

### 5. Forensic Report Generation (Module 5)
- Automated generation of downloadable publication-quality PDF dossiers via **ReportLab**.
- Contains case references, cryptographic tables, watermark verification, multi-modal heatmap visualizations, and formal forensic disclaimers.

---

## Technology Stack

- **Backend:** Python 3.10+, Flask 3.1, Flask-CORS, SQLAlchemy 2.1
- **Deep Learning:** PyTorch, Torchvision (CNN Residual Watermarking & AI Artifact Detection)
- **Computer Vision & Forensics:** OpenCV, Pillow, NumPy, SciPy, Scikit-Image, ImageHash
- **Report Generation:** ReportLab 5.1
- **Database:** MySQL 8.0+ / MariaDB (with seamless auto-fallback to SQLite)
- **Frontend:** HTML5, CSS3, Tailwind CSS, FontAwesome, Chart.js

---

## Installation & Setup

### 1. Clone & Enter Directory
```bash
git clone <your-repository-url>
cd TruthLens
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Environment Configuration
Copy the example environment file and adjust secrets/database settings if needed:
```bash
cp .env.example .env
```
> On Windows Command Prompt, use `copy .env.example .env`.

### 4. Database Setup
TruthLens supports both **MySQL** and **SQLite**:
- **SQLite (Default / Zero-Config):** Automatically creates `truthlens.db` locally if MySQL is not running.
- **MySQL (Optional / Production):**
  1. Start MySQL (e.g., via XAMPP, WAMP, or MySQL Server on port 3306).
  2. Import `schema.sql` into MySQL, or configure `.env`:
     ```env
     DB_TYPE=mysql
     MYSQL_HOST=localhost
     MYSQL_PORT=3306
     MYSQL_USER=root
     MYSQL_PASSWORD=
     MYSQL_DATABASE=truthlens_db
     ```

### 5. Run the Web Application
```bash
python app.py
```
Open your browser at:
```
http://127.0.0.1:5000
```

---

## Running Automated Tests

Run the full automated test suite verifying watermarking, computer vision forensics, and API endpoints:
```bash
python -m unittest discover tests
```

---

## Live Cloud Deployment (Public URL)

### Option A: Hugging Face Spaces (Recommended Free Host — 16 GB RAM)
1. Create a new Space on [huggingface.co/spaces](https://huggingface.co/spaces) and choose **Docker** as the Space SDK (Blank template).
2. Add your Hugging Face Space as a remote or upload the repo files (excluding `.env`, `truthlens.db`, `third_party/`, and `static/uploads/*`):
   - Hugging Face Spaces automatically builds the included `Dockerfile` on port `7860` using `gunicorn`.
3. Your app will be live at `https://<your-username>-<space-name>.hf.space`.

### Option B: Render / Railway (Docker Web Service)
1. Connect your GitHub repository (`kdrakshith/THRUTH-LENS`) as a **Docker** (or Python `Procfile`) Web Service.
2. **Configure Persistent Database (Required so records don't reset on restart):**
   - **Recommended:** Attach a PostgreSQL or MySQL database (e.g., Render PostgreSQL, Railway PostgreSQL/MySQL, Neon, or Supabase) and set `DATABASE_URL` in your service's **Environment Variables** (`DB_TYPE=auto` is already set).
   - **Alternative (SQLite + Persistent Disk):** Attach a Render Persistent Disk or Railway Volume (e.g., mounted at `/data`) and set `DATA_DIR=/data`.
3. Set `SECRET_KEY` and `SECRET_SALT`, then deploy to get a public `https://...` URL.

---

## Project Structure

```
miniproject/
├── app.py                      # Flask entry point and API routes
├── config.py                   # Configuration and DB URI resolution
├── database.py                 # SQLAlchemy models (RegisteredImage, AnalysisRecord)
├── schema.sql                  # MySQL database schema definition
├── requirements.txt            # Python dependencies
├── .env.example                # Environment configuration template
├── .gitignore                  # Excludes secrets, local DB, caches, and runtime uploads
├── models/
│   ├── watermarking.py         # PyTorch CNN Encoder-Decoder
│   ├── ai_detector.py          # 2D Frequency Spectral Artifact Net
│   └── weights/                # Saved calibrated PyTorch weights
├── services/
│   ├── hashing_service.py      # SHA-256 and pHash / dHash computation
│   ├── watermarking_service.py # DL watermark embedding and verification
│   ├── forensic_service.py     # ELA, Noise, Copy-Move, EXIF
│   ├── comparison_service.py   # SSIM and pixel difference heatmaps
│   └── report_service.py       # ReportLab PDF Dossier generator
├── static/
│   ├── css/style.css           # Dark navy forensic styling
│   ├── js/
│   │   ├── dashboard.js        # Metrics & Chart.js logic
│   │   ├── register.js         # Image registration workflow
│   │   ├── verify.js           # Verification and heatmap rendering
│   │   └── forensic.js         # Dedicated forensic lab script
│   └── uploads/                # Safe segregated storage
│       ├── originals/          # Secured registered original images
│       ├── watermarked/        # Watermarked originals
│       ├── query/              # Images submitted for verification
│       ├── forensic_cache/     # Generated ELA, noise, copy-move heatmaps
│       └── reports/            # Generated PDF dossiers
├── templates/
│   ├── base.html               # Master layout and dark navigation bar
│   ├── index.html              # Module 1: Dashboard
│   ├── register.html           # Module 2: Image Registration
│   ├── verify.html             # Module 3: Image Verification
│   ├── forensic.html           # Module 4: Forensic Examination Lab
│   ├── reports.html            # Case reports archive
│   └── report_view.html        # Module 5: Detailed Web Dossier
├── tests/
│   ├── test_watermark.py       # Unit tests for DL watermarking
│   ├── test_forensics.py       # Unit tests for ELA, noise, copy-move
│   └── test_api.py             # End-to-end integration tests
```

---

## Forensic Principles & Guidelines

1. **Explainable Diagnostics:** Every score (ELA anomaly, noise variance, copy-move cluster count, SSIM) is derived from real numerical computer vision calculations.
2. **Presumption of Authenticity:** Unregistered images are evaluated on empirical forensic evidence and are never marked fraudulent solely due to absence from the registry.
3. **Cryptographic Key Safety:** The private watermarking HMAC salt is held strictly server-side and is never exposed in client payloads or public metadata.

---

## Future Scope & Planned Enhancements

### Mist Adversarial Image Protection *(Conceptual / Not Yet Implemented)*

> **Status:** Proposed future enhancement — **not currently implemented** in this codebase.

While the current TruthLens pipeline focuses on **reactive authentication and forensic verification** (SHA-256 hashing, perceptual hashing, deep-learning watermarking, ELA, noise analysis, copy-move detection, and spectral artifact inspection), a key planned addition is **proactive protection** using **Mist** technology (adversarial perturbation-based image immunization):

- **Core Idea:** Apply subtle, visually imperceptible adversarial noise perturbations (Mist watermarking) during image registration so that unauthorized generative AI / diffusion models (such as Stable Diffusion img2img, inpainting, or DreamBooth/LoRA fine-tuning) fail to synthesize coherent edits or mimic the protected image's identity and style.
- **How It Complements TruthLens:**
  1. **Registration Layer:** Optionally generate a Mist-immunized copy alongside the SHA-256 hash and CNN watermark.
  2. **Preventive Defense:** Disrupts malicious AI-based tampering and unauthorized model training *before* manipulation succeeds, turning TruthLens into an end-to-end **proactive + forensic** image integrity platform.
- **Note for Evaluators & Contributors:** No Mist runtime or perturbation generator is bundled or executed in the current version; it is included here as part of the architectural roadmap for future development.
