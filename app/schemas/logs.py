from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional, Dict, Any, List

# Network Flow Schemas
class NetworkFlowBase(BaseModel):
    timestamp: Optional[datetime] = None
    source_ip: str = Field(..., max_length=45)
    source_port: int = Field(..., ge=0, le=65535)
    destination_ip: str = Field(..., max_length=45)
    destination_port: int = Field(..., ge=0, le=65535)
    protocol: str = Field(..., max_length=10)
    flow_duration: int
    total_fwd_packets: int
    total_bwd_packets: int
    total_length_fwd_packets: float
    total_length_bwd_packets: float
    fwd_packet_length_max: float
    fwd_packet_length_min: float
    fwd_packet_length_mean: float
    bwd_packet_length_max: float
    bwd_packet_length_min: float
    bwd_packet_length_mean: float
    flow_bytes_s: float
    flow_packets_s: float
    label: Optional[str] = "BENIGN"
    additional_properties: Optional[Dict[str, Any]] = None

class NetworkFlowCreate(NetworkFlowBase):
    pass

class NetworkFlowResponse(NetworkFlowBase):
    id: int

    model_config = {
        "from_attributes": True
    }

# Host Event Schemas
class HostEventBase(BaseModel):
    timestamp: Optional[datetime] = None
    employee_id: str = Field(..., max_length=50)
    device_id: str = Field(..., max_length=50)
    event_type: str = Field(..., max_length=50) # logon, logoff, file, usb, web, email
    file_path: Optional[str] = Field(None, max_length=512)
    file_size: Optional[int] = None
    usb_serial: Optional[str] = Field(None, max_length=100)
    web_url: Optional[str] = None
    email_to: Optional[str] = None
    email_cc: Optional[str] = None
    email_bcc: Optional[str] = None
    email_subject: Optional[str] = None
    email_size: Optional[int] = None
    email_attachments: Optional[str] = None
    details: Optional[Dict[str, Any]] = None

class HostEventCreate(HostEventBase):
    pass

class HostEventResponse(HostEventBase):
    id: int

    model_config = {
        "from_attributes": True
    }

# Log Evaluation Results
class LogEvaluationResult(BaseModel):
    log_type: str
    log_id: int
    risk_score: float
    is_threat: bool
    classification: Optional[str] = None
    alert_triggered: bool
    alert_id: Optional[int] = None

# Ingestion Success Wrapper
class LogIngestResponse(BaseModel):
    status: str
    count: int
    message: str
    evaluations: Optional[List[LogEvaluationResult]] = None

