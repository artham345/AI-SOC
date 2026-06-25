from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from app.database import Base

class MitreAttack(Base):
    __tablename__ = "mitre_attack"

    id = Column(Integer, primary_key=True, index=True)
    technique_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. T1078 or T1078.001
    name = Column(String(255), index=True)
    description = Column(Text, nullable=True)
    tactics = Column(JSON, nullable=True) # list of tactics, e.g., ["Defense Evasion", "Persistence"]
    platforms = Column(JSON, nullable=True) # e.g., ["Windows", "Linux", "macOS"]
    data_sources = Column(JSON, nullable=True) # e.g., ["Process: Process Creation", "Active Directory: User Account Metadata"]
    sub_techniques = Column(JSON, nullable=True) # list of sub-technique IDs

class CisaKev(Base):
    __tablename__ = "cisa_kev"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. CVE-2023-38606
    vendor_project = Column(String(255), index=True)
    product = Column(String(255), index=True)
    vulnerability_name = Column(String(512), nullable=True)
    date_added = Column(String(50), nullable=True)
    short_description = Column(Text, nullable=True)
    required_action = Column(Text, nullable=True)
    due_date = Column(String(50), nullable=True)
    known_ransomware_campaign_use = Column(String(50), nullable=True)

class SigmaRule(Base):
    __tablename__ = "sigma_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(100), unique=True, index=True, nullable=True) # UUID if present in the rule
    title = Column(String(255), index=True)
    status = Column(String(50), nullable=True)
    description = Column(Text, nullable=True)
    level = Column(String(50), index=True) # low, medium, high, critical
    logsource = Column(JSON, nullable=True) # YAML logsource section
    detection = Column(JSON, nullable=True) # YAML detection section
    references = Column(JSON, nullable=True) # list of reference URLs
    tags = Column(JSON, nullable=True) # list of tags (e.g. attack.t1078)
    raw_yaml = Column(Text, nullable=True)
