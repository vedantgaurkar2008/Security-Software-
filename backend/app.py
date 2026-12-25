import logging
import uuid
from pathlib import Path
from flask import app, send_from_directory

from flask import Flask, jsonify, request, send_file
from flask import Flask, jsonify, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

from backend.core.pipeline import SCOPEPipeline


# --------------------------------------------------
# PATHS AND CONFIGURATION
# --------------------------------------------------

# Project directories
BASE_DIR = Path(__file__).resolve().parent.parent

FRONTEND_DIR = BASE_DIR / "frontend"
UPLOAD_DIR = BASE_DIR / "data" / "uploads"
REPORT_DIR = BASE_DIR / "reports"

# Application settings
ALLOWED_EXTENSIONS = {"csv"}
MAX_FILE_SIZE = 16 * 1024 * 1024

# Create required directories
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# Flask configuration
app = Flask(
    __name__,
    static_folder=str(FRONTEND_DIR),
    static_url_path="/static"
)

app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SCOPE")

# Initialize analysis pipeline
pipeline = SCOPEPipeline(report_directory=str(REPORT_DIR))


@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SCOPE")

pipeline = SCOPEPipeline(
    report_directory=str(REPORT_DIR)
)


# --------------------------------------------------
# HELPER FUNCTIONS
# --------------------------------------------------

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({
        "application": "SCOPE",
        "status": "online",
        "message": "SCOPE API is running."
    }), 200


# --------------------------------------------------
# CSV ANALYSIS
# --------------------------------------------------

@app.route("/api/analyze", methods=["POST"])
def analyze_capture():

    upload_path = None

    try:

        if "file" not in request.files:
            return jsonify({
                "status": "error",
                "message": "No CSV file provided."
            }), 400

        file = request.files["file"]

        if not file or not file.filename:
            return jsonify({
                "status": "error",
                "message": "No file selected."
            }), 400

        if not allowed_file(file.filename):
            return jsonify({
                "status": "error",
                "message": "Only CSV files are allowed."
            }), 400

        safe_filename = secure_filename(file.filename)

        unique_filename = (
            f"{uuid.uuid4().hex}_{safe_filename}"
        )

        upload_path = UPLOAD_DIR / unique_filename

        file.save(upload_path)

        if not upload_path.exists() or upload_path.stat().st_size == 0:
            return jsonify({
                "status": "error",
                "message": "Uploaded CSV file is empty."
            }), 400

        # Run the SCOPE analysis pipeline.
        analysis = pipeline.analyze_file(upload_path)

        # Generate PDF report.
        report_filename = (
            f"SCOPE_Report_{uuid.uuid4().hex[:12]}.pdf"
        )

        report_path = pipeline.generate_report(
            analysis,
            filename=report_filename
        )

        report_filename = Path(report_path).name

        logger.info("Analysis completed: %s", safe_filename)

        return jsonify({
            "status": "success",
            "message": "Network analysis completed.",
            "file_information": analysis["file_information"],
            "analysis": analysis,
            "report": {
                "filename": report_filename,
                "download_url": f"/api/report/{report_filename}"
            }
        }), 200

    except (ValueError, TypeError) as error:

        logger.warning("Invalid CSV: %s", error)

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400

    except Exception:

        logger.exception("SCOPE analysis failed")

        return jsonify({
            "status": "error",
            "message": "An internal analysis error occurred."
        }), 500

    finally:

        if upload_path and upload_path.exists():
            upload_path.unlink()


# --------------------------------------------------
# PDF REPORT DOWNLOAD
# --------------------------------------------------

@app.route("/api/report/<filename>", methods=["GET"])
def download_report(filename):

    safe_filename = secure_filename(filename)

    if safe_filename != filename or not filename.lower().endswith(".pdf"):
        return jsonify({
            "status": "error",
            "message": "Invalid report filename."
        }), 400

    report_path = (REPORT_DIR / safe_filename).resolve()

    if report_path.parent != REPORT_DIR.resolve():
        return jsonify({
            "status": "error",
            "message": "Invalid report path."
        }), 400

    if not report_path.is_file():
        return jsonify({
            "status": "error",
            "message": "Report not found."
        }), 404

    return send_file(
        report_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=safe_filename
    )


# --------------------------------------------------
# FILE SIZE ERROR
# --------------------------------------------------

@app.errorhandler(413)
def file_too_large(error):

    return jsonify({
        "status": "error",
        "message": "File exceeds the 16 MB upload limit."
    }), 413


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )