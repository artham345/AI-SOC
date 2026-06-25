from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional, Dict, Any

# Alert Schemas
class AlertBase(BaseModel):
    title: str = Field(..., max_length=255)
    description: Optional[str] = None
    severity: str = Field(..., max_length=50) # low, medium, high, critical
    status: Optional[str] = Field("open", max_length=50) # open, investigating, resolved, false_positive
    source_log_type: str = Field(..., max_length=50) # network, host, generic
    source_log_id: Optional[int] = None
    mitre_technique_id: Optional[str] = Field(None, max_length=50)
    cve_id: Optional[str] = Field(None, max_length=50)
    risk_score: Optional[float] = 0.0
    enrichment_data: Optional[Dict[str, Any]] = None
    response_recommendation: Optional[str] = None

class AlertCreate(AlertBase):
    pass

class AlertUpdate(BaseModel):
    status: Optional[str] = Field(None, max_length=50)
    severity: Optional[str] = Field(None, max_length=50)
    risk_score: Optional[float] = None
    enrichment_data: Optional[Dict[str, Any]] = None
    response_recommendation: Optional[str] = None

class AlertResponse(AlertBase):
    id: int
    timestamp: datetime

    model_config = {
        "from_attributes": True
    }
