import datetime
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified
from typing import Dict, Any, List
from app.models.alerts import Alert
from app.models.logs import NetworkFlow, HostEvent

class InvestigationService:
    @staticmethod
    def investigate_alert(db: Session, alert: Alert) -> Dict[str, Any]:
        """
        Retrospectively correlates events surrounding an alert.
        Fetches related traffic or host events within a temporal window
        to construct a chronological Security Investigation Report.
        """
        timeline = []
        log_type = alert.source_log_type.lower() if alert.source_log_type else ""
        alert_time = alert.timestamp or datetime.datetime.utcnow()
        
        related_flows = []
        related_events = []
        entity_id = "Unknown"

        # 1. Investigate Network Alerts (±1 hour window on Source IP)
        if log_type == "network":
            # Retrieve baseline flow details
            flow = db.query(NetworkFlow).filter(NetworkFlow.id == alert.source_log_id).first()
            if flow:
                entity_id = flow.source_ip
                start_window = flow.timestamp - datetime.timedelta(hours=1)
                end_window = flow.timestamp + datetime.timedelta(hours=1)
                
                # Fetch all related traffic for this source IP
                related_flows = db.query(NetworkFlow).filter(
                    NetworkFlow.source_ip == entity_id,
                    NetworkFlow.timestamp >= start_window,
                    NetworkFlow.timestamp <= end_window
                ).order_by(NetworkFlow.timestamp.asc()).all()
                
                for f in related_flows:
                    # Mark trigger flow
                    trigger_flag = " [TRIGGER FLOW]" if f.id == flow.id else ""
                    timeline.append({
                        "timestamp": f.timestamp,
                        "description": (
                            f"Network Connection: {f.source_ip}:{f.source_port} -> "
                            f"{f.destination_ip}:{f.destination_port} (Protocol: {f.protocol}, "
                            f"Duration: {f.flow_duration}µs, Total Bytes: {f.total_length_fwd_packets + f.total_length_bwd_packets}B, "
                            f"Label: {f.label}){trigger_flag}"
                        )
                    })
            else:
                timeline.append({"timestamp": alert_time, "description": "Original network flow record not found."})

        # 2. Investigate Host / Insider Threats (±2 hours window on Employee ID)
        elif log_type == "host":
            event = db.query(HostEvent).filter(HostEvent.id == alert.source_log_id).first()
            if event:
                entity_id = event.employee_id
                start_window = event.timestamp - datetime.timedelta(hours=2)
                end_window = event.timestamp + datetime.timedelta(hours=2)
                
                # Fetch user activity history
                related_events = db.query(HostEvent).filter(
                    HostEvent.employee_id == entity_id,
                    HostEvent.timestamp >= start_window,
                    HostEvent.timestamp <= end_window
                ).order_by(HostEvent.timestamp.asc()).all()
                
                for ev in related_events:
                    trigger_flag = " [TRIGGER ANOMALY]" if ev.id == event.id else ""
                    
                    # Custom description based on event type
                    details_str = ""
                    if ev.event_type == "usb":
                        details_str = f"USB connected (Serial: {ev.usb_serial})"
                    elif ev.event_type == "web":
                        details_str = f"Browsed URL: {ev.web_url}"
                    elif ev.event_type == "file":
                        details_str = f"Accessed file: {ev.file_path} ({ev.file_size}B)"
                    elif ev.event_type == "email":
                        details_str = f"Emailed: {ev.email_to} (Subject: '{ev.email_subject}', Attachment: {ev.email_attachments or 'None'})"
                    else:
                        details_str = f"Action: {ev.event_type}"
                        
                    timeline.append({
                        "timestamp": ev.timestamp,
                        "description": f"User Action ({ev.event_type.upper()}): {details_str} on Device {ev.device_id}{trigger_flag}"
                    })
            else:
                timeline.append({"timestamp": alert_time, "description": "Original host event record not found."})

        # 3. Format Report Markdown
        report_lines = [
            f"# Security Investigation Report: Alert ID {alert.id}",
            f"- **Entity Under Investigation**: `{entity_id}` ({'Source IP' if log_type == 'network' else 'Employee ID'})",
            f"- **Associated MITRE ID**: `{alert.mitre_technique_id or 'N/A'}`",
            f"- **Composite Risk Score**: `{alert.risk_score:.2f}`",
            f"- **Report Generated**: `{datetime.datetime.utcnow().isoformat()}`\n",
            "## Retrospective Timeline Event Analysis"
        ]

        if timeline:
            # Ensure chronological order
            timeline.sort(key=lambda x: x["timestamp"])
            for idx, item in enumerate(timeline):
                report_lines.append(f"{idx+1}. **[{item['timestamp'].isoformat()}]** {item['description']}")
        else:
            report_lines.append("*No surrounding events found within the temporal correlation window.*")

        report_markdown = "\n".join(report_lines)

        # 4. Save report in alert database record
        existing_enrich = alert.enrichment_data or {}
        existing_enrich.update({
            "investigation_report": report_markdown,
            "investigation_timestamp": datetime.datetime.utcnow().isoformat(),
            "related_records_count": len(related_flows) + len(related_events)
        })
        alert.enrichment_data = existing_enrich
        flag_modified(alert, "enrichment_data")
        
        db.commit()
        db.refresh(alert)

        return {
            "report_markdown": report_markdown,
            "related_records_count": len(related_flows) + len(related_events)
        }
