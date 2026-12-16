import os
import sys
from typing import List
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from risk_analyzer import analyze_url_full
from logger_config import get_logger

logger = get_logger("api")
STATIC_INDEX_PATH = os.path.join(CURRENT_DIR, "static", "index.html")
MAX_URL_LENGTH = 2048

app = FastAPI(
    title="CyberSecurity Hybrid URL Analyzer API",
    description="REST API combining Rule-Based Security, SSL/Network Intel, and Live ML Phishing Detection.",
    version="1.2.0"
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


class SingleUrlRequest(BaseModel):
    url: str


class BatchUrlRequest(BaseModel):
    urls: List[str]


@app.get("/", include_in_schema=False)
def serve_web_ui():
    if not os.path.exists(STATIC_INDEX_PATH):
        raise HTTPException(status_code=404, detail="Web UI file not found.")
    return FileResponse(STATIC_INDEX_PATH)


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "CyberSecurity Hybrid URL Analyzer"}


@app.post("/analyze")
def analyze_single_url(payload: SingleUrlRequest):
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    if len(url) > MAX_URL_LENGTH:
        raise HTTPException(status_code=400, detail="URL exceeds maximum allowed length.")
    try:
        logger.info(f"API /analyze request received for: {url}")
        return analyze_url_full(url)
    except Exception as exc:
        logger.error(f"API /analyze error for '{url}': {exc}")
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/analyze/batch")
def analyze_batch_urls(payload: BatchUrlRequest):
    clean_urls = [u.strip() for u in payload.urls if u and u.strip() and len(u.strip()) <= MAX_URL_LENGTH]
    if not clean_urls:
        raise HTTPException(status_code=400, detail="At least one valid URL is required.")
    results = []
    for url in clean_urls:
        try:
            results.append(analyze_url_full(url))
        except Exception as exc:
            logger.error(f"API /analyze/batch error for '{url}': {exc}")
            results.append({"url": url, "error": str(exc)})
    return {"count": len(results), "results": results}