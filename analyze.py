from transformers import RobertaTokenizer, RobertaForSequenceClassification
import torch
import time
import os
import argparse
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from flask import Flask, request, render_template, jsonify, send_file
import warnings
import logging
import datetime
import sqlite3
from concurrent.futures import ThreadPoolExecutor
import tempfile
from functools import lru_cache
import hashlib
from typing import Dict, List, Optional, Tuple, Any, Union
import numpy as np
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.exceptions import HTTPException
import traceback

# Suppress model initialization warnings
warnings.filterwarnings("ignore", message="Some weights of RobertaForSequenceClassification were not initialized")
logging.getLogger("transformers.modeling_utils").setLevel(logging.ERROR)

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Global variables for caching
CACHE_SIZE = 1000
MODEL_CACHE: Dict[str, Tuple[torch.nn.Module, torch.nn.Module]] = {}
CODE_CACHE: Dict[str, int] = {}

# Load fine-tuned model and tokenizer with caching
def load_model(model_name: str = "huggingface/CodeBERTa-small-v1") -> Tuple[torch.nn.Module, torch.nn.Module]:
    """Load model and tokenizer with caching."""
    if model_name in MODEL_CACHE:
        return MODEL_CACHE[model_name]
    
    try:
        tokenizer = RobertaTokenizer.from_pretrained(model_name)
        model = RobertaForSequenceClassification.from_pretrained(model_name)
        model.eval()  # Set to evaluation mode
        if torch.cuda.is_available():
            model = model.cuda()
        MODEL_CACHE[model_name] = (model, tokenizer)
        logging.info("Model and tokenizer loaded successfully.")
        return model, tokenizer
    except Exception as e:
        logging.error(f"Error loading model or tokenizer: {e}")
        raise

# Initialize model and tokenizer
model, tokenizer = load_model()

# Flask app initialization
app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = tempfile.gettempdir()
app.config['ALLOWED_EXTENSIONS'] = {'c', 'py', 'java', 'js', 'php'}

# Database initialization with connection pooling
class DatabaseConnection:
    _instance = None
    _pool = []

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(DatabaseConnection, cls).__new__(cls)
        return cls._instance

    def get_connection(self):
        if not self._pool:
            conn = sqlite3.connect(DB_FILE)
            conn.row_factory = sqlite3.Row
            self._pool.append(conn)
        return self._pool[0]

    def close_all(self):
        for conn in self._pool:
            conn.close()
        self._pool.clear()

# Initialize database with connection pooling
DB_FILE = "analysis_results.db"
db = DatabaseConnection()

def init_db():
    """Initialize the SQLite database with optimized schema."""
    conn = db.get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            language TEXT,
            prediction INTEGER,
            fixed_code TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            code_hash TEXT,
            INDEX idx_code_hash (code_hash),
            INDEX idx_timestamp (timestamp)
        )
    """)
    conn.commit()

@lru_cache(maxsize=CACHE_SIZE)
def get_code_hash(code: str) -> str:
    """Generate a hash for the code snippet."""
    return hashlib.md5(code.encode()).hexdigest()

def save_result(filename: str, language: str, prediction: int, fixed_code: str, code: str):
    """Save analysis results to the database with caching."""
    code_hash = get_code_hash(code)
    conn = db.get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO analysis_results (filename, language, prediction, fixed_code, code_hash)
        VALUES (?, ?, ?, ?, ?)
    """, (filename, language, prediction, fixed_code, code_hash))
    conn.commit()

def analyze_code_vulnerability(code_snippet: str, language: str) -> int:
    """Analyze code snippet for vulnerabilities using optimized checks and the fine-tuned model."""
    try:
        # Check cache first
        code_hash = get_code_hash(code_snippet)
        if code_hash in CODE_CACHE:
            return CODE_CACHE[code_hash]

        # Batch process explicit vulnerability checks
        vulnerabilities = {
            'c': ["gets(", "strcpy("],
            'python': ["eval(", "exec("],
            'java': ["System.exec(", "Runtime.getRuntime().exec("],
            'javascript': ["eval(", "Function("],
            'php': ["eval(", "exec("]
        }

        if language in vulnerabilities:
            # Use any() for faster checking
            if any(vuln in code_snippet and vuln + "(" in code_snippet for vuln in vulnerabilities[language]):
                CODE_CACHE[code_hash] = 1
                return 1

        # Optimize model inference
        inputs = tokenizer(
            code_snippet, 
            return_tensors='pt', 
            truncation=True, 
            padding=True, 
            max_length=512
        )
        
        if torch.cuda.is_available():
            inputs = {k: v.cuda() for k, v in inputs.items()}

        with torch.no_grad():
            outputs = model(**inputs)
            logits = outputs.logits
            prediction = torch.argmax(logits, dim=-1).item()

        # Cache the result
        CODE_CACHE[code_hash] = prediction
        return prediction

    except Exception as e:
        logging.error(f"Error analyzing code snippet: {e}")
        return -1

def batch_analyze_code(code_snippets: List[str], language: str) -> List[int]:
    """Analyze multiple code snippets in batch."""
    try:
        # Prepare batch inputs
        inputs = tokenizer(
            code_snippets,
            return_tensors='pt',
            truncation=True,
            padding=True,
            max_length=512
        )
        
        if torch.cuda.is_available():
            inputs = {k: v.cuda() for k, v in inputs.items()}

        with torch.no_grad():
            outputs = model(**inputs)
            predictions = torch.argmax(outputs.logits, dim=-1).tolist()

        return predictions
    except Exception as e:
        logging.error(f"Error in batch analysis: {e}")
        return [-1] * len(code_snippets)

# Helper functions
def allowed_file(filename):
    """Check if the uploaded file has an allowed extension."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

def detect_language(file_path):
    """Detect the programming language based on the file extension."""
    _, ext = os.path.splitext(file_path)
    language_map = {
        '.c': 'c',
        '.h': 'c',
        '.py': 'python',
        '.java': 'java',
        '.js': 'javascript',
        '.php': 'php'
    }
    return language_map.get(ext, 'unknown')

def suggest_fix(code_snippet, language):
    """Suggest fixes for common vulnerabilities based on the language."""
    fixes = {
        'c': {
            "gets(": "fgets(input, sizeof(input), stdin);",
            "strcpy(": "strncpy(buffer, input, sizeof(buffer) - 1); buffer[sizeof(buffer) - 1] = '\\0';"
        },
        'python': {
            "eval(": "# Avoid using eval; consider safer alternatives like ast.literal_eval\n",
            "exec(": "# Avoid using exec; consider safer alternatives\n"
        },
        'java': {
            "System.exec(": "// Avoid using System.exec; consider safer alternatives\n",
            "Runtime.getRuntime().exec(": "// Avoid using Runtime.exec; consider safer alternatives\n"
        },
        'javascript': {
            "eval(": "// Avoid using eval; consider safer alternatives\n",
            "Function(": "// Avoid using Function constructor; consider safer alternatives\n"
        },
        'php': {
            "eval(": "// Avoid using eval; consider safer alternatives\n",
            "exec(": "// Avoid using exec; consider safer alternatives\n"
        }
    }

    # Check for vulnerabilities and suggest fixes
    if language in fixes:
        fixed_code = code_snippet
        found_vulnerability = False
        for vuln, fix in fixes[language].items():
            if vuln in code_snippet:
                logging.info(f"Detected vulnerability: {vuln}. Suggesting fix: {fix}")
                fixed_code = fixed_code.replace(vuln, fix)
                found_vulnerability = True
        return fixed_code if found_vulnerability else None
    else:
        logging.info(f"No fixes available for language: {language}")
        return None
    
def generate_security_report(filename, code, prediction, execution_time, fixed_code=None, output_dir="."):
    """Generate a PDF security report using reportlab."""
    try:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        pdf_path = os.path.join(output_dir, f"{filename}_security_report_{timestamp}.pdf")
        c = canvas.Canvas(pdf_path, pagesize=letter)
        c.setFont("Helvetica", 12)
        c.drawString(72, 750, "Code Security Analysis Report")
        c.drawString(72, 730, f"File: {filename}")
        c.drawString(72, 710, f"Execution Time: {execution_time:.4f} seconds")
        c.drawString(72, 690, "Analyzed Code:")
        
        # Adjust the starting position for the code block
        y_position = 670
        line_height = 14  # Adjust line height as needed
        
        # Split the code into lines and draw each line
        for line in code[:1000].split('\n'):  # Truncate long code
            c.drawString(72, y_position, line)
            y_position -= line_height
        
        if prediction == 1:
            c.setFillColorRGB(1, 0, 0)  # Red
            c.drawString(72, y_position - line_height, "⚠️  Vulnerabilities detected!")
            c.setFillColorRGB(0, 0, 0)  # Black
            c.drawString(72, y_position - 2 * line_height, "🔴 Vulnerability detected in the code.")
            if fixed_code:
                c.drawString(72, y_position - 3 * line_height, "✅ Recommended Fix:")
                y_position -= 4 * line_height
                for line in fixed_code[:1000].split('\n'):  # Truncate long code
                    c.drawString(72, y_position, line)
                    y_position -= line_height
        else:
            c.setFillColorRGB(0, 0.5, 0)  # Green
            c.drawString(72, y_position - line_height, "✅ Code is secure!")
        
        c.save()
        logging.info(f"Analysis report saved to {pdf_path}")
        return pdf_path  # Return the path of the generated PDF
    except Exception as e:
        logging.error(f"Error generating security report: {e}")
        return None

def interactive_cli():
    """Interactive CLI for analyzing code."""
    print("Welcome to the Code Security Analyzer CLI!")
    print("Type 'exit' to quit.")
    while True:
        print("\nOptions:")
        print("1. Analyze a code snippet")
        print("2. Analyze a file")
        choice = input("Enter your choice (1/2): ").strip()
        if choice == "exit":
            print("Exiting CLI. Goodbye!")
            break
        elif choice == "1":
            code = input("Enter the code snippet to analyze:\n")
            language = input("Enter the programming language (e.g., python, c, java): ").strip().lower()
            start_time = time.time()
            prediction = analyze_code_vulnerability(code, language)
            execution_time = time.time() - start_time
            fixed_code = suggest_fix(code, language) if prediction == 1 else None
            print("\nAnalysis Result:")
            if prediction == 1:
                print("⚠️ Vulnerabilities detected!")
                print("Recommended Fix:\n", fixed_code)
            else:
                print("✅ Code is secure!")

            # Generate the PDF report
            generate_security_report("snippet", code, prediction, execution_time, fixed_code)
        elif choice == "2":
            file_path = input("Enter the file path to analyze: ").strip()
            if not os.path.exists(file_path):
                print("Error: File not found!")
                continue
            with open(file_path, 'r') as f:
                code = f.read()
            language = detect_language(file_path)
            start_time = time.time()
            prediction = analyze_code_vulnerability(code, language)
            execution_time = time.time() - start_time
            fixed_code = suggest_fix(code, language) if prediction == 1 else None
            print("\nAnalysis Result:")
            if prediction == 1:
                print("⚠️ Vulnerabilities detected!")
                print("Recommended Fix:\n", fixed_code)
            else:
                print("✅ Code is secure!")

            # Generate the PDF report
            generate_security_report(file_path, code, prediction, execution_time, fixed_code)
        else:
            print("Invalid choice. Please try again.")

def analyze_files_parallel(file_paths):
    """Analyze multiple files in parallel."""
    def analyze_file(file_path):
        if not os.path.exists(file_path):
            return {"file": file_path, "error": "File not found"}
        with open(file_path, 'r') as f:
            code = f.read()
        language = detect_language(file_path)
        prediction = analyze_code_vulnerability(code, language)
        fixed_code = suggest_fix(code, language) if prediction == 1 else None
        return {
            "file": file_path,
            "prediction": prediction,
            "fixed_code": fixed_code
        }

    results = []
    with ThreadPoolExecutor() as executor:
        futures = {executor.submit(analyze_file, file_path): file_path for file_path in file_paths}
        for future in futures:
            try:
                result = future.result()
                results.append(result)
            except Exception as e:
                results.append({"file": futures[future], "error": str(e)})

    # Print results
    for result in results:
        print(f"\nFile: {result['file']}")
        if "error" in result:
            print(f"Error: {result['error']}")
        else:
            if result["prediction"] == 1:
                print("⚠️ Vulnerabilities detected!")
                print("Recommended Fix:\n", result["fixed_code"])
            else:
                print("✅ Code is secure!")

                
# Flask routes
from flask import send_file

# Rate limiting configuration
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# Error handling
class APIError(Exception):
    def __init__(self, message: str, status_code: int = 400, payload: Dict[str, Any] = None):
        super().__init__()
        self.message = message
        self.status_code = status_code
        self.payload = payload

    def to_dict(self) -> Dict[str, Any]:
        rv = dict(self.payload or ())
        rv['message'] = self.message
        rv['status'] = 'error'
        return rv

@app.errorhandler(APIError)
def handle_api_error(error: APIError) -> tuple:
    response = jsonify(error.to_dict())
    response.status_code = error.status_code
    return response

@app.errorhandler(Exception)
def handle_error(error: Exception) -> tuple:
    if isinstance(error, HTTPException):
        response = jsonify({
            'message': error.description,
            'status': 'error'
        })
        response.status_code = error.code
        return response

    # Log the full traceback
    logging.error(f"Unhandled error: {str(error)}")
    logging.error(traceback.format_exc())

    response = jsonify({
        'message': 'An unexpected error occurred',
        'status': 'error'
    })
    response.status_code = 500
    return response

# API documentation
@app.route("/api/docs")
def api_docs():
    """API documentation endpoint."""
    docs = {
        "endpoints": {
            "/api/analyze": {
                "method": "POST",
                "description": "Analyze code for security vulnerabilities",
                "parameters": {
                    "code": "The code snippet to analyze (string)",
                    "language": "Programming language of the code (string)"
                },
                "response": {
                    "prediction": "1 for vulnerable, 0 for secure, -1 for error (integer)",
                    "fixed_code": "Suggested fix if vulnerability found (string, optional)"
                }
            }
        },
        "rate_limits": {
            "default": "200 requests per day, 50 requests per hour"
        }
    }
    return jsonify(docs)

@app.route("/api/analyze", methods=["POST"])
@limiter.limit("10 per minute")
def api_analyze():
    """REST API for analyzing code with rate limiting."""
    try:
        data = request.get_json()
        if not data:
            raise APIError("No JSON data provided", 400)

        code = data.get("code")
        language = data.get("language")

        if not code:
            raise APIError("Code is required", 400)
        if not language:
            raise APIError("Language is required", 400)

        # Validate language
        if language not in app.config['ALLOWED_EXTENSIONS']:
            raise APIError(f"Unsupported language. Supported languages: {', '.join(app.config['ALLOWED_EXTENSIONS'])}", 400)

        # Analyze code
        prediction = analyze_code_vulnerability(code, language)
        fixed_code = suggest_fix(code, language) if prediction == 1 else None

        # Cache the result
        save_result("api_request", language, prediction, fixed_code, code)

        return jsonify({
            "status": "success",
            "prediction": prediction,
            "fixed_code": fixed_code,
            "language": language
        })

    except APIError as e:
        raise e
    except Exception as e:
        logging.error(f"Error in API: {str(e)}")
        logging.error(traceback.format_exc())
        raise APIError("An internal error occurred", 500)

# Health check endpoint
@app.route("/health")
def health_check():
    """Health check endpoint."""
    try:
        # Check database connection
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT 1")
        cursor.fetchone()

        # Check model availability
        if model is None or tokenizer is None:
            raise APIError("Model not loaded", 503)

        return jsonify({
            "status": "healthy",
            "database": "connected",
            "model": "loaded",
            "timestamp": datetime.datetime.now().isoformat()
        })
    except Exception as e:
        logging.error(f"Health check failed: {str(e)}")
        raise APIError("Service unhealthy", 503)

# Metrics endpoint
@app.route("/metrics")
def metrics():
    """Metrics endpoint for monitoring."""
    try:
        conn = db.get_connection()
        cursor = conn.cursor()
        
        # Get total analyses
        cursor.execute("SELECT COUNT(*) FROM analysis_results")
        total_analyses = cursor.fetchone()[0]
        
        # Get analyses by language
        cursor.execute("""
            SELECT language, COUNT(*) as count 
            FROM analysis_results 
            GROUP BY language
        """)
        language_stats = dict(cursor.fetchall())
        
        # Get vulnerability statistics
        cursor.execute("""
            SELECT prediction, COUNT(*) as count 
            FROM analysis_results 
            GROUP BY prediction
        """)
        vulnerability_stats = dict(cursor.fetchall())
        
        return jsonify({
            "total_analyses": total_analyses,
            "language_statistics": language_stats,
            "vulnerability_statistics": vulnerability_stats,
            "cache_size": len(CODE_CACHE),
            "timestamp": datetime.datetime.now().isoformat()
        })
    except Exception as e:
        logging.error(f"Error getting metrics: {str(e)}")
        raise APIError("Failed to get metrics", 500)

@app.route("/", methods=["GET", "POST"])
def index():
    """Flask web interface for analyzing code."""
    if request.method == "POST":
        if 'file' not in request.files:
            return jsonify({'error': 'No file part in the request'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        if file and allowed_file(file.filename):
            filename = file.filename
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(file_path)
            with open(file_path, 'r') as f:
                code = f.read()
            language = detect_language(file_path)
            start_time = time.time()
            prediction = analyze_code_vulnerability(code, language)
            execution_time = time.time() - start_time
            fixed_code = suggest_fix(code, language) if prediction == 1 else None
            save_result(filename, language, prediction, fixed_code, code)

            # Generate the PDF report
            pdf_path = generate_security_report(filename, code, prediction, execution_time, fixed_code)

            # Render the results and provide a link to download the PDF
            return render_template(
                "index.html",
                execution_time=execution_time,
                result=prediction,
                code=code,
                fixed_code=fixed_code,
                pdf_path=pdf_path
            )
    return render_template("index.html")

@app.route("/download/<path:pdf_path>")
def download_pdf(pdf_path):
    """Serve the generated PDF report for download."""
    try:
        return send_file(pdf_path, as_attachment=True)
    except Exception as e:
        logging.error(f"Error serving PDF file: {e}")
        return jsonify({"error": "File not found"}), 404
    
def main():
    """Main function to handle command-line arguments."""
    parser = argparse.ArgumentParser()
    parser.add_argument("files", nargs='*', help="File paths to analyze")
    parser.add_argument("--cli", action="store_true", help="Start interactive CLI mode")
    parser.add_argument("--web", action="store_true", help="Start web UI")
    args = parser.parse_args()

    if args.cli:
        interactive_cli()
    elif args.web:
        init_db()
        app.run(debug=True)
    elif args.files:
        analyze_files_parallel(args.files)
    else:
        print("No input provided. Use --cli, --web, or specify file paths.")

        
if __name__ == "__main__":
    main()