import datetime
import random
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from app.models.logs import NetworkFlow, HostEvent

class DatasetLoaderService:
    @staticmethod
    def generate_mock_cicids2017(count: int = 50) -> List[Dict[str, Any]]:
        """
        Generates realistic network flow logs representing CICIDS2017 traffic.
        Includes normal traffic (BENIGN) and attack traffic (DDoS, PortScan, FTP-Patator).
        """
        ips = [
            "192.168.10.3", "192.168.10.5", "192.168.10.8", "192.168.10.9", 
            "192.168.10.15", "172.16.0.1", "10.0.0.15", "8.8.8.8", "205.174.165.73"
        ]
        labels = ["BENIGN", "DDoS", "PortScan", "FTP-Patator", "SSH-Patator"]
        
        flows = []
        now = datetime.datetime.utcnow()

        for i in range(count):
            label = random.choices(labels, weights=[0.70, 0.15, 0.08, 0.04, 0.03])[0]
            
            # Setup properties based on label
            if label == "BENIGN":
                src_ip = random.choice(ips[:5])
                dst_ip = random.choice(ips[7:])
                src_port = random.randint(49152, 65535)
                dst_port = random.choice([80, 443, 53, 123])
                protocol = random.choice(["TCP", "UDP"])
                duration = random.randint(1000, 500000) # microseconds
                tot_fwd = random.randint(2, 20)
                tot_bwd = random.randint(1, 20)
                fwd_len = float(random.randint(100, 5000))
                bwd_len = float(random.randint(100, 10000))
                mean_fwd_len = fwd_len / tot_fwd
                mean_bwd_len = bwd_len / tot_bwd if tot_bwd > 0 else 0
                max_fwd_len = mean_fwd_len * 1.5
                min_fwd_len = mean_fwd_len * 0.5
                max_bwd_len = mean_bwd_len * 1.5
                min_bwd_len = mean_bwd_len * 0.5
                flow_bytes = (fwd_len + bwd_len) / (duration / 1e6)
                flow_pkts = (tot_fwd + tot_bwd) / (duration / 1e6)
            elif label == "DDoS":
                # High volume of packets from an attacker IP to a victim IP on port 80
                src_ip = "205.174.165.73"
                dst_ip = "192.168.10.5"
                src_port = random.randint(1024, 65535)
                dst_port = 80
                protocol = "TCP"
                duration = random.randint(10, 500) # very fast
                tot_fwd = random.randint(5, 50)
                tot_bwd = 0
                fwd_len = float(tot_fwd * 64)
                bwd_len = 0.0
                mean_fwd_len = 64.0
                mean_bwd_len = 0.0
                max_fwd_len = 64.0
                min_fwd_len = 64.0
                max_bwd_len = 0.0
                min_bwd_len = 0.0
                flow_bytes = fwd_len / (duration / 1e6)
                flow_pkts = tot_fwd / (duration / 1e6)
            elif label == "PortScan":
                # Rapid connections to sequential or various ports
                src_ip = "172.16.0.1"
                dst_ip = "192.168.10.8"
                src_port = random.randint(30000, 40000)
                dst_port = random.randint(20, 1024)
                protocol = "TCP"
                duration = random.randint(1, 100)
                tot_fwd = 1
                tot_bwd = 0
                fwd_len = 0.0
                bwd_len = 0.0
                mean_fwd_len = 0.0
                mean_bwd_len = 0.0
                max_fwd_len = 0.0
                min_fwd_len = 0.0
                max_bwd_len = 0.0
                min_bwd_len = 0.0
                flow_bytes = 0.0
                flow_pkts = 1.0 / (duration / 1e6)
            else: # brute force
                src_ip = "172.16.0.1"
                dst_ip = "192.168.10.9"
                src_port = random.randint(40000, 50000)
                dst_port = 22 if label == "SSH-Patator" else 21
                protocol = "TCP"
                duration = random.randint(5000, 20000)
                tot_fwd = random.randint(5, 10)
                tot_bwd = random.randint(4, 8)
                fwd_len = float(tot_fwd * 32)
                bwd_len = float(tot_bwd * 32)
                mean_fwd_len = 32.0
                mean_bwd_len = 32.0
                max_fwd_len = 32.0
                min_fwd_len = 32.0
                max_bwd_len = 32.0
                min_bwd_len = 32.0
                flow_bytes = (fwd_len + bwd_len) / (duration / 1e6)
                flow_pkts = (tot_fwd + tot_bwd) / (duration / 1e6)

            flows.append({
                "timestamp": now - datetime.timedelta(seconds=(count - i)),
                "source_ip": src_ip,
                "source_port": src_port,
                "destination_ip": dst_ip,
                "destination_port": dst_port,
                "protocol": protocol,
                "flow_duration": duration,
                "total_fwd_packets": tot_fwd,
                "total_bwd_packets": tot_bwd,
                "total_length_fwd_packets": fwd_len,
                "total_length_bwd_packets": bwd_len,
                "fwd_packet_length_max": max_fwd_len,
                "fwd_packet_length_min": min_fwd_len,
                "fwd_packet_length_mean": mean_fwd_len,
                "bwd_packet_length_max": max_bwd_len,
                "bwd_packet_length_min": min_bwd_len,
                "bwd_packet_length_mean": mean_bwd_len,
                "flow_bytes_s": flow_bytes,
                "flow_packets_s": flow_pkts,
                "label": label,
                "additional_properties": {"simulated": True, "index": i}
            })

        return flows

    @staticmethod
    def generate_mock_cert(count: int = 50) -> List[Dict[str, Any]]:
        """
        Generates realistic host events mapping to CERT Insider Threat data schema.
        Events: logon, logoff, file, usb, web, email.
        """
        employees = ["EMP0123", "EMP0842", "EMP0991", "EMP0054", "EMP0512"]
        devices = ["PC-1024", "PC-2938", "PC-8122", "PC-0094", "PC-5912"]
        event_types = ["logon", "logoff", "file", "usb", "web", "email"]
        
        # Mappings of employee to device
        emp_dev_map = {employees[i]: devices[i] for i in range(len(employees))}
        
        events = []
        now = datetime.datetime.utcnow()

        for i in range(count):
            emp = random.choice(employees)
            dev = emp_dev_map[emp]
            etype = random.choices(event_types, weights=[0.25, 0.20, 0.20, 0.10, 0.15, 0.10])[0]
            
            timestamp = now - datetime.timedelta(minutes=(count - i) * 3)

            event = {
                "timestamp": timestamp,
                "employee_id": emp,
                "device_id": dev,
                "event_type": etype,
                "file_path": None,
                "file_size": None,
                "usb_serial": None,
                "web_url": None,
                "email_to": None,
                "email_cc": None,
                "email_bcc": None,
                "email_subject": None,
                "email_size": None,
                "email_attachments": None,
                "details": {"source": "CERT_Simulation"}
            }

            # Seed specific events to make them look authentic
            if etype == "logon":
                event["details"]["auth_method"] = "ActiveDirectory"
                event["details"]["ip_address"] = f"10.10.4.{random.randint(10, 150)}"
            elif etype == "logoff":
                event["details"]["session_duration_sec"] = random.randint(1800, 28800)
            elif etype == "file":
                event["file_path"] = random.choice([
                    f"C:\\Users\\{emp}\\Documents\\project_details.docx",
                    f"D:\\Backup\\customer_contact_list.xlsx",
                    f"C:\\Windows\\Temp\\debug.log",
                    f"E:\\financial_shares_Q3.pdf"
                ])
                event["file_size"] = random.randint(1024, 52428800) # up to 50MB
                event["details"]["operation"] = random.choice(["write", "read", "delete"])
            elif etype == "usb":
                event["usb_serial"] = f"USB-{random.randint(100000, 999999)}"
                event["details"]["action"] = random.choice(["connect", "disconnect"])
            elif etype == "web":
                event["web_url"] = random.choice([
                    "https://github.com",
                    "https://stackoverflow.com",
                    "https://google.com",
                    "https://linkedin.com",
                    "https://mega.nz/upload", # suspicious exfiltration URL
                    "https://wikileaks.org",
                    "https://unauthorized-file-share.com"
                ])
                event["details"]["http_method"] = "POST" if "upload" in event["web_url"] else "GET"
                event["details"]["user_agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"
            elif etype == "email":
                event["email_to"] = f"external-partner-{random.randint(1, 5)}@gmail.com"
                if random.random() < 0.2:
                    # suspicious exfil to personal email
                    event["email_to"] = f"{emp.lower()}_personal_account@yahoo.com"
                event["email_subject"] = random.choice([
                    "Status Update",
                    "RE: Weekly Sync",
                    "Draft Document attached",
                    "Confidential: Source Code archive", # suspicious
                    "Important updates"
                ])
                event["email_size"] = random.randint(5000, 15000000) # up to 15MB
                if event["email_size"] > 10000000:
                    event["email_attachments"] = "source_code_backup.zip"
                event["details"]["mail_client"] = "Microsoft Outlook"

            events.append(event)
            
        return events

    @staticmethod
    def seed_datasets(db: Session, count: int = 50) -> Dict[str, int]:
        """
        Seeds network flows and host events in the DB directly.
        """
        flow_data = DatasetLoaderService.generate_mock_cicids2017(count)
        db_flows = [NetworkFlow(**f) for f in flow_data]
        db.add_all(db_flows)

        event_data = DatasetLoaderService.generate_mock_cert(count)
        db_events = [HostEvent(**e) for e in event_data]
        db.add_all(db_events)

        db.commit()
        return {"network_flows": len(flow_data), "host_events": len(event_data)}
