from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.detection_status import DetectionStatus
from app.ml.pipeline import DetectionPipeline
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from datetime import datetime

router = APIRouter()

# Schema for training response
class ModelTrainingResult(BaseModel):
    status: str
    message: str
    results: Dict[str, Any]

# Schema for detection status response
class DetectionStatusResponse(BaseModel):
    model_name: str
    last_trained_at: datetime
    status: str
    metrics: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None

    class Config:
        from_attributes = True

@router.post("/train", response_model=ModelTrainingResult)
def train_detection_models(db: Session = Depends(get_db)):
    """
    Triggers feature extraction and retrains all three ML models (Autoencoder, Isolation Forest, XGBoost)
    using the historical dataset logs available in the database.
    """
    try:
        results = DetectionPipeline.train_all_models(db)
        return ModelTrainingResult(
            status="success",
            message="Model training complete.",
            results=results
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error occurred during model training: {str(e)}"
        )

@router.get("/status", response_model=List[DetectionStatusResponse])
def get_detection_models_status(db: Session = Depends(get_db)):
    """
    Retrieves the training status, last run timestamps, and performance metrics for each detector model.
    """
    statuses = db.query(DetectionStatus).all()
    return statuses
