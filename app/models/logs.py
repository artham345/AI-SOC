from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, Text
from app.database import Base
import datetime

class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    source_ip = Column(String(45), index=True)
    source_port = Column(Integer)
    destination_ip = Column(String(45), index=True)
    destination_port = Column(Integer)
    protocol = Column(String(10))
    flow_duration = Column(Integer) # in microseconds
    total_fwd_packets = Column(Integer)
    total_bwd_packets = Column(Integer)
    total_length_fwd_packets = Column(Float)
    total_length_bwd_packets = Column(Float)
    fwd_packet_length_max = Column(Float)
    fwd_packet_length_min = Column(Float)
    fwd_packet_length_mean = Column(Float)
    bwd_packet_length_max = Column(Float)
    bwd_packet_length_min = Column(Float)
    bwd_packet_length_mean = Column(Float)
    flow_bytes_s = Column(Float)
    flow_packets_s = Column(Float)
    label = Column(String(100), default="BENIGN", index=True)
    additional_properties = Column(JSON, nullable=True)

class HostEvent(Base):
    __tablename__ = "host_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    employee_id = Column(String(50), index=True)
    device_id = Column(String(50), index=True)
    event_type = Column(String(50), index=True) # logon, logoff, file, usb, web, email
    file_path = Column(String(512), nullable=True)
    file_size = Column(Integer, nullable=True)
    usb_serial = Column(String(100), nullable=True)
    web_url = Column(Text, nullable=True)
    email_to = Column(Text, nullable=True)
    email_cc = Column(Text, nullable=True)
    email_bcc = Column(Text, nullable=True)
    email_subject = Column(Text, nullable=True)
    email_size = Column(Integer, nullable=True)
    email_attachments = Column(Text, nullable=True)
    details = Column(JSON, nullable=True)
