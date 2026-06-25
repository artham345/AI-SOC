from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from app.database import Base
import datetime

class DetectionStatus(Base):
    __tablename__ = "detection_status"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(100), unique=True, index=True, nullable=False) # autoencoder, isolation_forest, xgboost
    last_trained_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    status = Column(String(50), default="untrained", index=True) # untrained, training, success, failed
    metrics = Column(JSON, nullable=True) # {"loss": 0.01, "accuracy": 0.98, "f1_score": 0.97}
    error_message = Column(Text, nullable=True)
