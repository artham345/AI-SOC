from fastapi import APIRouter
from app.api.v1.logs import router as logs_router
from app.api.v1.intel import router as intel_router
from app.api.v1.alerts import router as alerts_router
from app.api.v1.detection import router as detection_router
from app.api.v1.rag import router as rag_router

api_router = APIRouter()

api_router.include_router(logs_router, prefix="/logs", tags=["Logs Ingestion"])
api_router.include_router(intel_router, prefix="/intel", tags=["Threat Intelligence"])
api_router.include_router(alerts_router, prefix="/alerts", tags=["Alerts Management"])
api_router.include_router(detection_router, prefix="/detection", tags=["ML Detection Layer"])
api_router.include_router(rag_router, prefix="/rag", tags=["RAG Layer"])
