import requests
import json
import yaml
from sqlalchemy.orm import Session
from app.config import settings
from app.models.intel import MitreAttack, CisaKev, SigmaRule

class IntelLoaderService:
    @staticmethod
    def load_mitre_attack(db: Session) -> int:
        """
        Fetches MITRE ATT&CK Enterprise STIX 2.0 representation,
        parses techniques, and persists them to the database.
        """
        print(f"Fetching MITRE ATT&CK STIX from: {settings.MITRE_ATTACK_STIX_URL}")
        try:
            # Setting a reasonable timeout
            response = requests.get(settings.MITRE_ATTACK_STIX_URL, timeout=15)
            response.raise_for_status()
            data = response.json()
            objects = data.get("objects", [])
        except Exception as e:
            print(f"Network error fetching MITRE ATT&CK, using local seed fallback. Error: {e}")
            # Fallback to local seeding of critical techniques
            objects = IntelLoaderService._get_fallback_mitre_techniques()

        count = 0
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            
            # Skip deprecated/revoked techniques
            if obj.get("x_mitre_deprecated") or obj.get("revoked"):
                continue

            # Resolve Technique ID from external references
            technique_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    technique_id = ref.get("external_id")
                    break

            if not technique_id:
                continue

            # Extract details
            name = obj.get("name")
            description = obj.get("description", "")
            platforms = obj.get("x_mitre_platforms", [])
            data_sources = obj.get("x_mitre_data_sources", [])
            
            # Resolve Tactics
            tactics = []
            for phase in obj.get("kill_chain_phases", []):
                if phase.get("kill_chain_name") == "mitre-attack":
                    # Tactic slug to display name mapping
                    tactic_slug = phase.get("phase_name", "")
                    tactic_name = tactic_slug.replace("-", " ").title()
                    tactics.append(tactic_name)

            # Insert or update
            existing = db.query(MitreAttack).filter(MitreAttack.technique_id == technique_id).first()
            if existing:
                existing.name = name
                existing.description = description
                existing.platforms = platforms
                existing.data_sources = data_sources
                existing.tactics = tactics
            else:
                db_tech = MitreAttack(
                    technique_id=technique_id,
                    name=name,
                    description=description,
                    platforms=platforms,
                    data_sources=data_sources,
                    tactics=tactics,
                    sub_techniques=[]
                )
                db.add(db_tech)
                count += 1

        db.commit()
        return count

    @staticmethod
    def load_cisa_kev(db: Session) -> int:
        """
        Fetches CISA Known Exploited Vulnerabilities feed, parses CVEs, and saves them to the DB.
        """
        print(f"Fetching CISA KEV from: {settings.CISA_KEV_URL}")
        try:
            response = requests.get(settings.CISA_KEV_URL, timeout=15)
            response.raise_for_status()
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
        except Exception as e:
            print(f"Network error fetching CISA KEV, using local seed fallback. Error: {e}")
            vulnerabilities = IntelLoaderService._get_fallback_cisa_kev()

        count = 0
        for vul in vulnerabilities:
            cve_id = vul.get("cveID")
            if not cve_id:
                continue

            vendor_project = vul.get("vendorProject")
            product = vul.get("product")
            vulnerability_name = vul.get("vulnerabilityName")
            date_added = vul.get("dateAdded")
            short_description = vul.get("shortDescription")
            required_action = vul.get("requiredAction")
            due_date = vul.get("dueDate")
            known_ransomware_use = vul.get("knownRansomwareCampaignUse", "Unknown")

            existing = db.query(CisaKev).filter(CisaKev.cve_id == cve_id).first()
            if existing:
                existing.vendor_project = vendor_project
                existing.product = product
                existing.vulnerability_name = vulnerability_name
                existing.date_added = date_added
                existing.short_description = short_description
                existing.required_action = required_action
                existing.due_date = due_date
                existing.known_ransomware_campaign_use = known_ransomware_use
            else:
                db_kev = CisaKev(
                    cve_id=cve_id,
                    vendor_project=vendor_project,
                    product=product,
                    vulnerability_name=vulnerability_name,
                    date_added=date_added,
                    short_description=short_description,
                    required_action=required_action,
                    due_date=due_date,
                    known_ransomware_campaign_use=known_ransomware_use
                )
                db.add(db_kev)
                count += 1

        db.commit()
        return count

    @staticmethod
    def load_sample_sigma_rules(db: Session) -> int:
        """
        Seeds common production-quality Sigma rules for standard detections.
        """
        sample_rules = IntelLoaderService._get_sample_sigma_rules()
        count = 0
        for r_data in sample_rules:
            rule_id = r_data.get("id")
            existing = None
            if rule_id:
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

    @staticmethod
    def _get_fallback_mitre_techniques():
        """Returns standard enterprise techniques as a fallback seed."""
        return [
            {
                "type": "attack-pattern",
                "name": "Valid Accounts",
                "description": "Adversaries may obtain and abuse credentials of existing accounts...",
                "x_mitre_platforms": ["Windows", "Linux", "macOS", "AWS", "Azure"],
                "x_mitre_data_sources": ["User Account: Account Authentication", "Active Directory: User Account Metadata"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "defense-evasion"}, {"kill_chain_name": "mitre-attack", "phase_name": "persistence"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}]
            },
            {
                "type": "attack-pattern",
                "name": "Phishing",
                "description": "Adversaries may send phishing messages to gain access to victim systems...",
                "x_mitre_platforms": ["Windows", "Linux", "macOS", "Office 365"],
                "x_mitre_data_sources": ["Application Log: Application Log Content", "Network Traffic: Network Traffic Flow"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1566"}]
            },
            {
                "type": "attack-pattern",
                "name": "Command and Scripting Interpreter",
                "description": "Adversaries may abuse command and script interpreters to execute commands...",
                "x_mitre_platforms": ["Windows", "Linux", "macOS"],
                "x_mitre_data_sources": ["Process: Process Creation", "Command: Command Execution"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}]
            },
            {
                "type": "attack-pattern",
                "name": "OS Credential Dumping",
                "description": "Adversaries may dump credentials to obtain account login secrets...",
                "x_mitre_platforms": ["Windows", "Linux", "macOS"],
                "x_mitre_data_sources": ["Process: Process Access", "Process: OS API Execution"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1003"}]
            },
            {
                "type": "attack-pattern",
                "name": "Exfiltration Over Web Service",
                "description": "Adversaries may exfiltrate data using external web services like cloud storage...",
                "x_mitre_platforms": ["Windows", "Linux", "macOS"],
                "x_mitre_data_sources": ["Network Traffic: Network Connection Creation", "File: File Access"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "exfiltration"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1567"}]
            }
        ]

    @staticmethod
    def _get_fallback_cisa_kev():
        """Returns critical historical vulnerability CVEs as a fallback seed."""
        return [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "dateAdded": "2021-12-10",
                "shortDescription": "Apache Log4j2 contains an unauthenticated remote code execution vulnerability...",
                "requiredAction": "Apply updates per vendor instructions or mitigate.",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Yes"
            },
            {
                "cveID": "CVE-2023-38606",
                "vendorProject": "Apple",
                "product": "iOS, iPadOS, macOS, watchOS, and tvOS",
                "vulnerabilityName": "Apple Multiple Products Memory Corruption Vulnerability",
                "dateAdded": "2023-07-26",
                "shortDescription": "Apple iOS, iPadOS, macOS, watchOS, and tvOS contain a memory corruption vulnerability...",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2023-08-16",
                "knownRansomwareCampaignUse": "Unknown"
            },
            {
                "cveID": "CVE-2020-1472",
                "vendorProject": "Microsoft",
                "product": "Active Directory / Netlogon",
                "vulnerabilityName": "Microsoft Netlogon Elevation of Privilege Vulnerability (Zerologon)",
                "dateAdded": "2020-09-15",
                "shortDescription": "An elevation of privilege vulnerability exists when an attacker establishes a vulnerable Netlogon secure channel connection...",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2020-09-29",
                "knownRansomwareCampaignUse": "Yes"
            }
        ]

    @staticmethod
    def _get_sample_sigma_rules():
        """Returns standard Sigma rules to seed the DB."""
        return [
            {
                "id": "e45056a3-e612-42da-913d-51980ab263a3",
                "title": "Mimikatz Command Line Execution",
                "status": "experimental",
                "description": "Detects the execution of Mimikatz via command line parameters, indicating credential dumping.",
                "level": "critical",
                "logsource": {
                    "category": "process_creation",
                    "product": "windows"
                },
                "detection": {
                    "selection": {
                        "CommandLine|contains": [
                            "dump",
                            "sekurlsa",
                            "logonpasswords",
                            "lsadump",
                            "mimikatz"
                        ]
                    },
                    "condition": "selection"
                },
                "references": [
                    "https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mimikatz.yml"
                ],
                "tags": [
                    "attack.t1003",
                    "attack.credential-access"
                ]
            },
            {
                "id": "2d1f7c5e-88ef-417d-8153-f725a33118cf",
                "title": "PsExec Execution",
                "status": "stable",
                "description": "Detects remote command execution using Microsoft Sysinternals PsExec utility.",
                "level": "high",
                "logsource": {
                    "category": "process_creation",
                    "product": "windows"
                },
                "detection": {
                    "selection1": {
                        "Image|endswith": "\\psexec.exe"
                    },
                    "selection2": {
                        "Description|contains": "psexec"
                    },
                    "condition": "selection1 or selection2"
                },
                "references": [
                    "https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_psexec.yml"
                ],
                "tags": [
                    "attack.t1569",
                    "attack.execution"
                ]
            },
            {
                "id": "8b92b67d-944d-45db-996b-73fa6c888d44",
                "title": "Unauthorized USB Data Transfer",
                "status": "experimental",
                "description": "Detects host logon events and subsequent file modifications on a USB drive within 5 minutes, mapping to Insider Threat.",
                "level": "medium",
                "logsource": {
                    "category": "file_event",
                    "product": "windows"
                },
                "detection": {
                    "selection": {
                        "event_type": "usb_connect",
                        "file_path|contains": [
                            "D:\\",
                            "E:\\",
                            "F:\\"
                        ]
                    },
                    "condition": "selection"
                },
                "references": [],
                "tags": [
                    "attack.t1052",
                    "attack.exfiltration"
                ]
            }
        ]
