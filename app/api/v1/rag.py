from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from typing import Optional, Dict, Any
from app.database import get_db
from app.services.rag_service import RagService

router = APIRouter()

@router.get("/retrieve", response_model=Dict[str, Any])
def retrieve_threat_context(
    query: Optional[str] = Query(None, description="General threat keyword query"),
    mitre_id: Optional[str] = Query(None, description="MITRE Technique ID, e.g. T1567"),
    cve_id: Optional[str] = Query(None, description="CISA CVE ID, e.g. CVE-2021-44228"),
    db: Session = Depends(get_db)
):
    """
    Retrieves aggregated threat intelligence context (MITRE, CISA KEV, Sigma/Splunk rules)
    based on exact ID mappings or keyword searches, and compiles a Markdown context block.
    """
    context = RagService.retrieve_threat_context(
        db=db,
        query=query,
        mitre_id=mitre_id,
        cve_id=cve_id
    )
    return context
