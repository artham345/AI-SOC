from sqlalchemy import Column, Integer, String, Text, DateTime, Float, JSON
from app.database import Base
import datetime

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    title = Column(String(255), index=True)
    description = Column(Text, nullable=True)
    severity = Column(String(50), index=True) # low, medium, high, critical
    status = Column(String(50), default="open", index=True) # open, investigating, resolved, false_positive
    source_log_type = Column(String(50), index=True) # network, host, generic
    source_log_id = Column(Integer, nullable=True) # ID referencing network_flows or host_events
    mitre_technique_id = Column(String(50), index=True, nullable=True)
    cve_id = Column(String(50), index=True, nullable=True)
    risk_score = Column(Float, default=0.0, index=True)
    enrichment_data = Column(JSON, nullable=True)
    response_recommendation = Column(Text, nullable=True)
