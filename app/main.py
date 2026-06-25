from fastapi import FastAPI, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
import os
from app.api.router import api_router
from app.config import settings

app = FastAPI(
    title="AI-SOC Data Ingestion Backend",
    description="FastAPI Backend for Log Ingestion, Threat Intelligence, and Alert Auditing",
    version="1.0.0"
)

# Set CORS middleware (allowing cross-origin requests for dashboard, integration scripts)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register main API router under /api/v1 prefix
app.include_router(api_router, prefix="/api/v1")

@app.get("/", status_code=status.HTTP_200_OK, tags=["General"])
def health_check_or_dashboard(request: Request):
    accept = request.headers.get("accept", "")
    if "text/html" in accept:
        dashboard_path = os.path.join(os.path.dirname(__file__), "templates", "index.html")
        if os.path.exists(dashboard_path):
            return FileResponse(dashboard_path)
    return {
        "status": "healthy",
        "environment": settings.ENVIRONMENT,
        "service": "AI-SOC Data Ingestion Backend"
    }

