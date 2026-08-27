import os
import json
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

# Import our custom analyzers
from utils.email_analyzer import EmailAnalyzer
from utils.url_analyzer import URLAnalyzer
from utils.reputation_scorer import ReputationScorer
import model_trainer

app = FastAPI(title="Phishing Detection System API", version="1.0.0")

# Enable CORS for frontend flexibility
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")
FRONTEND_DIR = os.path.join(os.path.dirname(BASE_DIR), "frontend")

# Initialize global analyzers
email_analyzer = EmailAnalyzer()
url_analyzer = URLAnalyzer()
reputation_scorer = ReputationScorer()

class EmailAnalysisRequest(BaseModel):
    text: str
    headers: str = None

class URLAnalysisRequest(BaseModel):
    url: str

@app.post("/api/analyze/email")
def analyze_email(req: EmailAnalysisRequest):
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Email body text cannot be empty")
        
    try:
        # Reload models if not loaded initially (e.g. trained after server started)
        if not email_analyzer.model:
            email_analyzer.load_model()
            
        results = email_analyzer.analyze(req.text, req.headers)
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Email analysis failed: {str(e)}")

@app.post("/api/analyze/url")
def analyze_url(req: URLAnalysisRequest):
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
        
    # Basic URL structure validation
    if not url.startswith("http://") and not url.startswith("https://"):
        # Autofix for analysis friendliness
        url = "http://" + url

    try:
        # Reload models if not loaded
        if not url_analyzer.model:
            url_analyzer.load_model()
            
        # 1. Lexical and ML URL analysis
        url_results = url_analyzer.analyze(url)
        
        # 2. Live Domain Reputation analysis
        hostname = url_results["parsed"]["hostname"]
        reputation_results = reputation_scorer.score_domain(hostname)
        
        # 3. Combine scores
        # We blend the URL lexical analysis score (ML + lookalikes) with the active domain reputation score
        # Since domain reputation score is 0 (dangerous) to 100 (safe), we convert it to a risk factor (100 - rep_score)
        rep_risk = 100.0 - reputation_results["score"]
        
        # Final blended risk score
        blended_risk = (url_results["risk_score"] * 0.6) + (rep_risk * 0.4)
        
        # Map back to threat level
        if blended_risk >= 70:
            threat_level = "High Risk"
        elif blended_risk >= 35:
            threat_level = "Suspicious"
        else:
            threat_level = "Safe"
            
        return {
            "url": url,
            "hostname": hostname,
            "lexical_analysis": url_results,
            "reputation_analysis": reputation_results,
            "blended_risk_score": round(blended_risk, 2),
            "threat_level": threat_level
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"URL analysis failed: {str(e)}")

@app.get("/api/model/stats")
def get_model_stats():
    metrics_path = os.path.join(MODELS_DIR, "model_metrics.json")
    if not os.path.exists(metrics_path):
        return {
            "trained": False,
            "message": "Models are not trained yet."
        }
    try:
        with open(metrics_path, "r") as f:
            stats = json.load(f)
        stats["trained"] = True
        return stats
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to load metrics: {str(e)}")

@app.post("/api/model/retrain")
def retrain_models():
    try:
        # Run training synchronously (it takes ~2 seconds for our datasets)
        model_trainer.main()
        
        # Reload models in active instances
        email_analyzer.load_model()
        url_analyzer.load_model()
        
        # Get updated metrics
        metrics_path = os.path.join(MODELS_DIR, "model_metrics.json")
        with open(metrics_path, "r") as f:
            stats = json.load(f)
            
        return {
            "success": True,
            "message": "Models retrained and reloaded successfully.",
            "metrics": stats
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Retraining failed: {str(e)}")

# Serve frontend static assets. Ensure frontend folder exists.
os.makedirs(FRONTEND_DIR, exist_ok=True)

# Mount frontend directory for SPA static serving
# We place this at the bottom so it doesn't shadow the api paths
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
