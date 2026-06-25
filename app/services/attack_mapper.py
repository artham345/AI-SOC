import re
from sqlalchemy.orm import Session
from typing import Dict, Any, List, Set
from app.models.intel import MitreAttack, SigmaRule
from app.models.alerts import Alert

class AttackMapperService:
    # Regex to extract MITRE technique IDs (e.g., T1078 or T1567.002)
    TECHNIQUE_ID_REGEX = re.compile(r't\d{4}(?:\.\d{3})?', re.IGNORECASE)

    @staticmethod
    def _extract_technique_ids_from_rule(rule: SigmaRule) -> List[str]:
        """
        Parses rule tags to extract technique IDs (e.g. 'attack.t1567' -> 'T1567')
        """
        tech_ids = []
        tags = rule.tags or []
        for tag in tags:
            match = AttackMapperService.TECHNIQUE_ID_REGEX.search(tag)
            if match:
                # Standardize to uppercase
                tech_ids.append(match.group(0).upper())
        return tech_ids

    @staticmethod
    def get_coverage_summary(db: Session) -> Dict[str, Any]:
        """
        Calculates metrics about detection rule and alert coverage across MITRE techniques.
        """
        # Fetch all database models
        techniques = db.query(MitreAttack).all()
        rules = db.query(SigmaRule).all()
        alerts = db.query(Alert).all()

        total_techniques = len(techniques)
        
        # Determine covered techniques from rules
        rules_covered_techs: Dict[str, List[str]] = {} # tech_id -> list of rule titles
        for rule in rules:
            tech_ids = AttackMapperService._extract_technique_ids_from_rule(rule)
            for tid in tech_ids:
                if tid not in rules_covered_techs:
                    rules_covered_techs[tid] = []
                rules_covered_techs[tid].append(rule.title)

        # Determine covered techniques from alerts
        alerts_covered_techs: Dict[str, int] = {} # tech_id -> count of alerts
        for alert in alerts:
            if alert.mitre_technique_id:
                tid = alert.mitre_technique_id.upper()
                alerts_covered_techs[tid] = alerts_covered_techs.get(tid, 0) + 1

        # Calculate metrics
        covered_by_rules_count = len(rules_covered_techs)
        triggered_in_alerts_count = len(alerts_covered_techs)
        
        # Calculate coverage by tactic
        tactic_counts: Dict[str, Dict[str, int]] = {} # tactic -> {"total": 0, "covered": 0}
        
        for tech in techniques:
            tactics = tech.tactics or ["General"]
            tid = tech.technique_id.upper()
            is_covered = (tid in rules_covered_techs) or (tid in alerts_covered_techs)

            for tactic in tactics:
                if tactic not in tactic_counts:
                    tactic_counts[tactic] = {"total": 0, "covered": 0}
                tactic_counts[tactic]["total"] += 1
                if is_covered:
                    tactic_counts[tactic]["covered"] += 1

        # Compute percentage coverage per tactic
        tactic_coverage = {}
        for tactic, counts in tactic_counts.items():
            total = counts["total"]
            covered = counts["covered"]
            tactic_coverage[tactic] = {
                "total": total,
                "covered": covered,
                "percentage": round((covered / total) * 100.0, 2) if total > 0 else 0.0
            }

        return {
            "metrics": {
                "total_mitre_techniques": total_techniques,
                "techniques_covered_by_rules": covered_by_rules_count,
                "techniques_triggered_in_alerts": triggered_in_alerts_count,
                "overall_coverage_percentage": round((covered_by_rules_count / total_techniques) * 100.0, 2) if total_techniques > 0 else 0.0
            },
            "tactic_coverage": tactic_coverage,
            "covered_techniques_list": sorted(list(set(rules_covered_techs.keys()) | set(alerts_covered_techs.keys())))
        }

    @staticmethod
    def get_tactic_matrix(db: Session) -> Dict[str, List[Dict[str, Any]]]:
        """
        Groups all techniques under standard ATT&CK Tactics.
        Flags each technique with 'has_rule', 'has_alert', and associated metadata.
        """
        techniques = db.query(MitreAttack).all()
        rules = db.query(SigmaRule).all()
        alerts = db.query(Alert).all()

        # Build maps for quick lookup
        rules_map: Dict[str, List[str]] = {} # tech_id -> list of rule titles
        for rule in rules:
            tech_ids = AttackMapperService._extract_technique_ids_from_rule(rule)
            for tid in tech_ids:
                if tid not in rules_map:
                    rules_map[tid] = []
                rules_map[tid].append(rule.title)

        alerts_map: Dict[str, int] = {} # tech_id -> count of alerts
        for alert in alerts:
            if alert.mitre_technique_id:
                tid = alert.mitre_technique_id.upper()
                alerts_map[tid] = alerts_map.get(tid, 0) + 1

        # Standard MITRE ATT&CK tactics list for ordering
        tactic_categories = [
            "Initial Access", "Execution", "Persistence", "Privilege Escalation",
            "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Command and Control", "Exfiltration", "Impact"
        ]

        # Initialize matrix dict
        matrix: Dict[str, List[Dict[str, Any]]] = {tactic: [] for tactic in tactic_categories}
        matrix["General / Other"] = []

        for tech in techniques:
            tid = tech.technique_id.upper()
            tactics = tech.tactics or []
            
            tech_data = {
                "technique_id": tech.technique_id,
                "name": tech.name,
                "description": tech.description[:200] + "..." if tech.description else "",
                "has_rule": tid in rules_map,
                "has_alert": tid in alerts_map,
                "rules_list": rules_map.get(tid, []),
                "alerts_count": alerts_map.get(tid, 0)
            }

            if not tactics:
                matrix["General / Other"].append(tech_data)
            else:
                for tactic in tactics:
                    # Clean/normalize tactic names to match standard lists
                    t_name = tactic.strip()
                    if t_name in matrix:
                        matrix[t_name].append(tech_data)
                    else:
                        # Fallback for custom tactics
                        if t_name not in matrix:
                            matrix[t_name] = []
                        matrix[t_name].append(tech_data)

        # Remove tactics that have 0 techniques to keep matrix clean
        cleaned_matrix = {k: v for k, v in matrix.items() if len(v) > 0}
        return cleaned_matrix
