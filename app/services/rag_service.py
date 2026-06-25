from sqlalchemy.orm import Session
from typing import Dict, Any, List, Optional
from app.models.intel import MitreAttack, CisaKev, SigmaRule

class RagService:
    @staticmethod
    def retrieve_threat_context(
        db: Session,
        query: Optional[str] = None,
        mitre_id: Optional[str] = None,
        cve_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Retrieves threat intelligence context from MITRE ATT&CK, CISA KEV, and Sigma/Splunk rules.
        Compiles it into a structured Markdown block suitable for LLM prompt context.
        """
        mitre_matches: List[MitreAttack] = []
        kev_matches: List[CisaKev] = []
        rules_matches: List[SigmaRule] = []

        # 1. Retrieve MITRE ATT&CK Context
        if mitre_id:
            tech = db.query(MitreAttack).filter(MitreAttack.technique_id.ilike(mitre_id.strip())).first()
            if tech:
                mitre_matches.append(tech)
        elif query:
            # Fallback to keyword search in technique name/description
            techs = db.query(MitreAttack).filter(
                (MitreAttack.name.ilike(f"%{query}%")) | 
                (MitreAttack.description.ilike(f"%{query}%"))
            ).limit(3).all()
            mitre_matches.extend(techs)

        # 2. Retrieve CISA KEV Context
        if cve_id:
            vul = db.query(CisaKev).filter(CisaKev.cve_id.ilike(cve_id.strip())).first()
            if vul:
                kev_matches.append(vul)
        elif query:
            # Fallback to keyword search in CVE id/vulnerability name/description
            vuls = db.query(CisaKev).filter(
                (CisaKev.cve_id.ilike(f"%{query}%")) |
                (CisaKev.vulnerability_name.ilike(f"%{query}%")) |
                (CisaKev.short_description.ilike(f"%{query}%"))
            ).limit(3).all()
            kev_matches.extend(vuls)

        # 3. Retrieve Sigma / Splunk Rules Context
        # Find rules matching the MITRE ID in tags, or matching keyword query
        if mitre_id:
            m_id = mitre_id.strip().lower()
            # Rules with tags like "attack.t1567"
            rules = db.query(SigmaRule).all()
            for r in rules:
                tags = [t.lower() for t in (r.tags or [])]
                if any(m_id in tag for tag in tags):
                    rules_matches.append(r)
        elif query:
            rules = db.query(SigmaRule).filter(
                (SigmaRule.title.ilike(f"%{query}%")) |
                (SigmaRule.description.ilike(f"%{query}%"))
            ).limit(3).all()
            rules_matches.extend(rules)

        # 4. Compile Markdown Prompt Context
        markdown_parts = ["# Threat Intelligence Context (RAG Layer)\n"]

        # Format MITRE ATT&CK section
        if mitre_matches:
            markdown_parts.append("## Mapped MITRE ATT&CK Techniques")
            for tech in mitre_matches:
                tactics_str = ", ".join(tech.tactics) if tech.tactics else "N/A"
                platforms_str = ", ".join(tech.platforms) if tech.platforms else "N/A"
                data_src_str = ", ".join(tech.data_sources) if tech.data_sources else "N/A"
                
                markdown_parts.append(
                    f"### [{tech.technique_id}] {tech.name}\n"
                    f"- **Tactics**: {tactics_str}\n"
                    f"- **Platforms**: {platforms_str}\n"
                    f"- **Data Sources**: {data_src_str}\n"
                    f"- **Description**: {tech.description or 'No description available.'}\n"
                )
        else:
            markdown_parts.append("## Mapped MITRE ATT&CK Techniques\n*No matching MITRE techniques found in context.*\n")

        # Format CISA KEV section
        if kev_matches:
            markdown_parts.append("## Mapped Known Exploited Vulnerabilities (CISA KEV)")
            for vul in kev_matches:
                markdown_parts.append(
                    f"### {vul.cve_id}: {vul.vulnerability_name or 'N/A'}\n"
                    f"- **Vendor/Product**: {vul.vendor_project} - {vul.product}\n"
                    f"- **Ransomware Campaign Use**: {vul.known_ransomware_campaign_use or 'Unknown'}\n"
                    f"- **Required Mitigation Action**: {vul.required_action or 'N/A'}\n"
                    f"- **Short Description**: {vul.short_description or 'No description available.'}\n"
                )
        else:
            markdown_parts.append("## Mapped Known Exploited Vulnerabilities (CISA KEV)\n*No matching CVEs or exploited vulnerabilities found in context.*\n")

        # Format Detection Rules section
        if rules_matches:
            markdown_parts.append("## Active Detection Rules (Sigma & Splunk)")
            for rule in rules_matches:
                tags_str = ", ".join(rule.tags) if rule.tags else "N/A"
                
                # Check if it has a spl_query
                detection_details = ""
                det = rule.detection or {}
                if "spl_query" in det:
                    detection_details = f"- **Splunk SPL Query**: `{det['spl_query']}`"
                elif "selection" in det:
                    detection_details = f"- **Sigma Selection**: `{det['selection']}`"
                    
                markdown_parts.append(
                    f"### {rule.title} (Severity: {rule.level.upper()})\n"
                    f"- **Status**: {rule.status or 'Experimental'}\n"
                    f"- **Tags**: {tags_str}\n"
                    f"- **Description**: {rule.description or 'No description available.'}\n"
                    f"{detection_details}\n"
                )
        else:
            markdown_parts.append("## Active Detection Rules (Sigma & Splunk)\n*No matching detection signatures found in context.*\n")

        context_markdown = "\n".join(markdown_parts)

        # Structure response
        return {
            "context_markdown": context_markdown,
            "metadata": {
                "mitre": [
                    {"technique_id": t.technique_id, "name": t.name} for t in mitre_matches
                ],
                "cisa_kev": [
                    {"cve_id": v.cve_id, "vulnerability_name": v.vulnerability_name} for v in kev_matches
                ],
                "active_rules": [
                    {"title": r.title, "level": r.level, "id": r.rule_id} for r in rules_matches
                ]
            }
        }
