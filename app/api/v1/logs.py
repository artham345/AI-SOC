from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List
from app.database import get_db
from app.models.logs import NetworkFlow, HostEvent
from app.schemas.logs import (
    NetworkFlowCreate, NetworkFlowResponse,
    HostEventCreate, HostEventResponse,
    LogIngestResponse
)
from app.ml.pipeline import DetectionPipeline

router = APIRouter()

@router.post("/network", response_model=LogIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_network_flows(flows: List[NetworkFlowCreate], db: Session = Depends(get_db)):
    try:
        db_flows = [NetworkFlow(**flow.model_dump()) for flow in flows]
        db.add_all(db_flows)
        db.commit()
        
        # Trigger real-time detection pipeline for each flow
        evaluations = []
        for flow in db_flows:
            result = DetectionPipeline.predict_network_flow(db, flow)
            evaluations.append({
                "log_type": "network",
                "log_id": flow.id,
                "risk_score": result["risk_score"],
                "is_threat": result["risk_score"] > 50.0,
                "classification": result["classification"],
                "alert_triggered": result["alert_triggered"],
                "alert_id": result["alert_id"]
            })
            
        return LogIngestResponse(
            status="success",
            count=len(flows),
            message="Network flows ingested successfully and evaluated by detection layer",
            evaluations=evaluations
        )
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error during network flow ingestion: {str(e)}"
        )

@router.get("/network", response_model=List[NetworkFlowResponse])
def get_network_flows(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    flows = db.query(NetworkFlow).offset(skip).limit(limit).all()
    return flows

@router.post("/host", response_model=LogIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_host_events(events: List[HostEventCreate], db: Session = Depends(get_db)):
    try:
        db_events = [HostEvent(**event.model_dump()) for event in events]
        db.add_all(db_events)
        db.commit()
        
        # Trigger real-time detection pipeline for each host event
        evaluations = []
        for event in db_events:
            result = DetectionPipeline.predict_host_event(db, event)
            evaluations.append({
                "log_type": "host",
                "log_id": event.id,
                "risk_score": result["risk_score"],
                "is_threat": result["risk_score"] > 50.0,
                "classification": result["classification"],
                "alert_triggered": result["alert_triggered"],
                "alert_id": result["alert_id"]
            })
            
        return LogIngestResponse(
            status="success",
            count=len(events),
            message="Host events ingested successfully and evaluated by detection layer",
            evaluations=evaluations
        )
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error during host event ingestion: {str(e)}"
        )

@router.get("/host", response_model=List[HostEventResponse])
def get_host_events(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    events = db.query(HostEvent).offset(skip).limit(limit).all()
    return events
