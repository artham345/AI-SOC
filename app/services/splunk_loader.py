import yaml
from sqlalchemy.orm import Session
from app.models.intel import SigmaRule

class SplunkLoaderService:
    @staticmethod
    def load_splunk_rules(db: Session) -> int:
        """
        Seeds mock Splunk Security Content (ESCU) rules into the rules database table.
        """
        splunk_rules = [
            {
                "id": "splunk-93821a-e612-42da-913d-51980ab263a3",
                "title": "Splunk Rule: Web Upload of Large Archive to Cloud Storage",
                "status": "production",
                "description": "Detects web proxy logs indicating large file uploads to cloud file sharing sites (MEGA, Dropbox) mapping to exfiltration.",
                "level": "high",
                "logsource": {
                    "category": "web_proxy",
                    "product": "splunk_escu"
                },
                "detection": {
                    "spl_query": "index=proxy file_size > 10000000 url IN ('*mega.nz*', '*dropbox.com/upload*') | stats count by src_ip, user",
                    "condition": "count > 0"
                },
                "references": [
                    "https://research.splunk.com/endpoint/d54630a6-12a8-11ec-a0f5-acde48001122/"
                ],
                "tags": [
                    "attack.t1567",
                    "splunk.escu",
                    "exfiltration"
                ]
            },
            {
                "id": "splunk-2d1f7c-88ef-417d-8153-f725a33118cf",
                "title": "Splunk Rule: Domain Account Lockouts indicating Brute Force",
                "status": "production",
                "description": "Detects high frequency of Active Directory user lockouts indicating password guessing or credential stuffing.",
                "level": "medium",
                "logsource": {
                    "category": "active_directory",
                    "product": "splunk_escu"
                },
                "detection": {
                    "spl_query": "index=win_eventlog EventCode=4740 | stats count by TargetUserName | where count > 5",
                    "condition": "count > 5"
                },
                "references": [
                    "https://research.splunk.com/endpoint/account_lockout_brute_force/"
                ],
                "tags": [
                    "attack.t1110",
                    "splunk.escu",
                    "credential-access"
                ]
            },
            {
                "id": "splunk-8b92b6-944d-45db-996b-73fa6c888d44",
                "title": "Splunk Rule: PSExec Execution",
                "status": "production",
                "description": "Detects the creation of psexecsvc service on target hosts, indicating lateral movement or execution.",
                "level": "critical",
                "logsource": {
                    "category": "process_creation",
                    "product": "splunk_escu"
                },
                "detection": {
                    "spl_query": "index=sysmon EventID=1 (Image='*\\\\psexec.exe' OR Image='*\\\\psexecsvc.exe') | stats count by host, user",
                    "condition": "count > 0"
                },
                "references": [
                    "https://research.splunk.com/endpoint/psexec_lateral_movement/"
                ],
                "tags": [
                    "attack.t1569.002",
                    "splunk.escu",
                    "execution"
                ]
            }
        ]

        count = 0
        for r_data in splunk_rules:
            rule_id = r_data.get("id")
            existing = db.query(SigmaRule).filter(SigmaRule.rule_id == rule_id).first()
            if not existing:
                existing = db.query(SigmaRule).filter(SigmaRule.title == r_data.get("title")).first()

            if existing:
                existing.status = r_data.get("status")
                existing.description = r_data.get("description")
                existing.level = r_data.get("level")
                existing.logsource = r_data.get("logsource")
                existing.detection = r_data.get("detection")
                existing.references = r_data.get("references")
                existing.tags = r_data.get("tags")
                existing.raw_yaml = yaml.dump(r_data)
            else:
                db_rule = SigmaRule(
                    rule_id=rule_id,
                    title=r_data.get("title"),
                    status=r_data.get("status"),
                    description=r_data.get("description"),
                    level=r_data.get("level"),
                    logsource=r_data.get("logsource"),
                    detection=r_data.get("detection"),
                    references=r_data.get("references"),
                    tags=r_data.get("tags"),
                    raw_yaml=yaml.dump(r_data)
                )
                db.add(db_rule)
                count += 1
        
        db.commit()
        return count
