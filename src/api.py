import csv
import io
import json
import os
import sys
from collections import deque
from datetime import datetime, timezone
from typing import List
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from risk_analyzer import analyze_url_full
from logger_config import get_logger

logger = get_logger("api")
STATIC_INDEX_PATH = os.path.join(CURRENT_DIR, "static", "index.html")
MAX_URL_LENGTH = 2048
SCAN_HISTORY = deque(maxlen=20)

app = FastAPI(
    title="CyberSecurity Hybrid URL Analyzer API",
    description="REST API combining Rule-Based Security, SSL/Network Intel, and Live ML Phishing Detection.",
    version="1.4.0"
)


def _record_scan(result: dict) -> None:
    risk = result.get("risk_assessment") or {}
    SCAN_HISTORY.appendleft({
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "url": result.get("url", ""),
        "score": risk.get("score", 0),
        "risk_level": risk.get("risk_level", "UNKNOWN"),
        "ml_probability": result.get("ml_probability")
    })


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


@app.get("/history")
def get_scan_history():
    return {"count": len(SCAN_HISTORY), "history": list(SCAN_HISTORY)}


@app.get("/export")
def export_scan_history(format: str = "json"):
    fmt = format.lower().strip()
    items = list(SCAN_HISTORY)

    if fmt == "json":
        payload = json.dumps({"count": len(items), "history": items}, indent=2)
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=scan_history.json"}
        )

    if fmt == "csv":
        output = io.StringIO()
        fieldnames = ["timestamp", "url", "score", "risk_level", "ml_probability"]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for row in items:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=scan_history.csv"}
        )

    raise HTTPException(status_code=400, detail="Unsupported format. Use 'json' or 'csv'.")


@app.post("/analyze")
def analyze_single_url(payload: SingleUrlRequest):
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    if len(url) > MAX_URL_LENGTH:
        raise HTTPException(status_code=400, detail="URL exceeds maximum allowed length.")
    try:
        logger.info(f"API /analyze request received for: {url}")
        result = analyze_url_full(url)
        _record_scan(result)
        return result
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
            res = analyze_url_full(url)
            _record_scan(res)
            results.append(res)
        except Exception as exc:
            logger.error(f"API /analyze/batch error for '{url}': {exc}")
            results.append({"url": url, "error": str(exc)})
    return {"count": len(results), "results": results}