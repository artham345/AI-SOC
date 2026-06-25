from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any

# MITRE ATT&CK Schemas
class MitreAttackBase(BaseModel):
    technique_id: str = Field(..., max_length=50)
    name: str = Field(..., max_length=255)
    description: Optional[str] = None
    tactics: Optional[List[str]] = None
    platforms: Optional[List[str]] = None
    data_sources: Optional[List[str]] = None
    sub_techniques: Optional[List[str]] = None

class MitreAttackCreate(MitreAttackBase):
    pass

class MitreAttackResponse(MitreAttackBase):
    id: int

    model_config = {
        "from_attributes": True
    }

# CISA KEV Schemas
class CisaKevBase(BaseModel):
    cve_id: str = Field(..., max_length=50)
    vendor_project: str = Field(..., max_length=255)
    product: str = Field(..., max_length=255)
    vulnerability_name: Optional[str] = Field(None, max_length=512)
    date_added: Optional[str] = Field(None, max_length=50)
    short_description: Optional[str] = None
    required_action: Optional[str] = None
    due_date: Optional[str] = Field(None, max_length=50)
    known_ransomware_campaign_use: Optional[str] = Field(None, max_length=50)

class CisaKevCreate(CisaKevBase):
    pass

class CisaKevResponse(CisaKevBase):
    id: int

    model_config = {
        "from_attributes": True
    }

# Sigma Rule Schemas
class SigmaRuleBase(BaseModel):
    rule_id: Optional[str] = Field(None, max_length=100)
    title: str = Field(..., max_length=255)
    status: Optional[str] = Field(None, max_length=50)
    description: Optional[str] = None
    level: str = Field(..., max_length=50)
    logsource: Optional[Dict[str, Any]] = None
    detection: Optional[Dict[str, Any]] = None
    references: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    raw_yaml: Optional[str] = None

class SigmaRuleCreate(SigmaRuleBase):
    pass

class SigmaRuleResponse(SigmaRuleBase):
    id: int

    model_config = {
        "from_attributes": True
    }

# Threat Intel Bulk Response
class IntelLoadResponse(BaseModel):
    status: str
    type: str
    count: int
    message: str
