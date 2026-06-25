from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List, Optional
from app.database import get_db
from app.models.intel import MitreAttack, CisaKev, SigmaRule
from app.schemas.intel import (
    MitreAttackCreate, MitreAttackResponse,
    CisaKevCreate, CisaKevResponse,
    SigmaRuleCreate, SigmaRuleResponse,
    IntelLoadResponse
)
from app.services.intel_loader import IntelLoaderService

from app.models.alerts import Alert
from app.services.attack_mapper import AttackMapperService

router = APIRouter()

# MITRE ATT&CK Endpoints
@router.get("/mitre/matrix")
def get_mitre_matrix(db: Session = Depends(get_db)):
    """
    Returns all enterprise techniques grouped by standard ATT&CK Tactics.
    Flags which techniques have active rules or triggered alerts.
    """
    try:
        return AttackMapperService.get_tactic_matrix(db)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate matrix: {str(e)}")

@router.get("/mitre/coverage")
def get_mitre_coverage(db: Session = Depends(get_db)):
    """
    Calculates overall and per-tactic detection coverage metrics against MITRE.
    """
    try:
        return AttackMapperService.get_coverage_summary(db)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to calculate coverage: {str(e)}")

@router.get("/mitre/enrich/{alert_id}")
def get_alert_mitre_enrichment(alert_id: int, db: Session = Depends(get_db)):
    """
    Retrieves a security alert and enriches it with detailed MITRE ATT&CK metadata
    (tactics, platforms, data sources, and mitigations).
    """
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert with ID {alert_id} not found")
        
    tech = None
    if alert.mitre_technique_id:
        tech = db.query(MitreAttack).filter(MitreAttack.technique_id == alert.mitre_technique_id.upper()).first()
        
    return {
        "alert": alert,
        "mitre_enrichment": tech
    }

# MITRE ATT&CK Endpoints
@router.post("/mitre", response_model=IntelLoadResponse, status_code=status.HTTP_201_CREATED)
def add_mitre_techniques(techniques: List[MitreAttackCreate], db: Session = Depends(get_db)):
    try:
        count = 0
        for tech in techniques:
            # Check if exists
            existing = db.query(MitreAttack).filter(MitreAttack.technique_id == tech.technique_id).first()
            if existing:
                for key, val in tech.model_dump().items():
                    setattr(existing, key, val)
            else:
                db.add(MitreAttack(**tech.model_dump()))
                count += 1
        db.commit()
        return IntelLoadResponse(status="success", type="MITRE ATT&CK", count=count, message="MITRE techniques saved/updated")
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/mitre", response_model=List[MitreAttackResponse])
def get_mitre_techniques(tactic: Optional[str] = None, skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    query = db.query(MitreAttack)
    if tactic:
        # Since tactics is a JSON array in Postgres, we filter appropriately
        query = query.filter(MitreAttack.tactics.contains([tactic]))
    return query.offset(skip).limit(limit).all()

@router.get("/mitre/{technique_id}", response_model=MitreAttackResponse)
def get_mitre_technique(technique_id: str, db: Session = Depends(get_db)):
    tech = db.query(MitreAttack).filter(MitreAttack.technique_id == technique_id).first()
    if not tech:
        raise HTTPException(status_code=404, detail=f"MITRE technique {technique_id} not found")
    return tech

@router.post("/mitre/load", response_model=IntelLoadResponse)
def trigger_mitre_load(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    # We can trigger it synchronously for validation or in background. Let's run it synchronously first for simple load or use background tasks.
    # To keep response fast, let's run it synchronously or let background task handle it. Let's make a synchronous loader for now so that the user gets the result immediately, but handle errors gracefully.
    try:
        count = IntelLoaderService.load_mitre_attack(db)
        return IntelLoadResponse(status="success", type="MITRE ATT&CK", count=count, message="Fetched and parsed MITRE ATT&CK dataset successfully")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch/parse MITRE ATT&CK: {str(e)}")


# CISA KEV Endpoints
@router.post("/kev", response_model=IntelLoadResponse, status_code=status.HTTP_201_CREATED)
def add_cisa_kev(vulnerabilities: List[CisaKevCreate], db: Session = Depends(get_db)):
    try:
        count = 0
        for vul in vulnerabilities:
            existing = db.query(CisaKev).filter(CisaKev.cve_id == vul.cve_id).first()
            if existing:
                for key, val in vul.model_dump().items():
                    setattr(existing, key, val)
            else:
                db.add(CisaKev(**vul.model_dump()))
                count += 1
        db.commit()
        return IntelLoadResponse(status="success", type="CISA KEV", count=count, message="CISA KEV items saved/updated")
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/kev", response_model=List[CisaKevResponse])
def get_cisa_kev(vendor: Optional[str] = None, skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    query = db.query(CisaKev)
    if vendor:
        query = query.filter(CisaKev.vendor_project.ilike(f"%{vendor}%"))
    return query.offset(skip).limit(limit).all()

@router.get("/kev/{cve_id}", response_model=CisaKevResponse)
def get_cisa_kev_by_cve(cve_id: str, db: Session = Depends(get_db)):
    vul = db.query(CisaKev).filter(CisaKev.cve_id == cve_id).first()
    if not vul:
        raise HTTPException(status_code=404, detail=f"CISA KEV for CVE {cve_id} not found")
    return vul

@router.post("/kev/load", response_model=IntelLoadResponse)
def trigger_kev_load(db: Session = Depends(get_db)):
    try:
        count = IntelLoaderService.load_cisa_kev(db)
        return IntelLoadResponse(status="success", type="CISA KEV", count=count, message="Fetched and parsed CISA KEV feed successfully")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch/parse CISA KEV: {str(e)}")


# Sigma Rules Endpoints
@router.post("/sigma", response_model=IntelLoadResponse, status_code=status.HTTP_201_CREATED)
def add_sigma_rules(rules: List[SigmaRuleCreate], db: Session = Depends(get_db)):
    try:
        count = 0
        for rule in rules:
            existing = None
            if rule.rule_id:
                existing = db.query(SigmaRule).filter(SigmaRule.rule_id == rule.rule_id).first()
            if not existing:
                existing = db.query(SigmaRule).filter(SigmaRule.title == rule.title).first()
            
            if existing:
                for key, val in rule.model_dump().items():
                    setattr(existing, key, val)
            else:
                db.add(SigmaRule(**rule.model_dump()))
                count += 1
        db.commit()
        return IntelLoadResponse(status="success", type="Sigma Rules", count=count, message="Sigma rules saved/updated")
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/sigma", response_model=List[SigmaRuleResponse])
def get_sigma_rules(level: Optional[str] = None, skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    query = db.query(SigmaRule)
    if level:
        query = query.filter(SigmaRule.level.ilike(level))
    return query.offset(skip).limit(limit).all()

@router.post("/sigma/load", response_model=IntelLoadResponse)
def trigger_sigma_load(db: Session = Depends(get_db)):
    try:
        count = IntelLoaderService.load_sample_sigma_rules(db)
        return IntelLoadResponse(status="success", type="Sigma Rules", count=count, message="Created mock/sample Sigma rules successfully")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to load sample Sigma rules: {str(e)}")
