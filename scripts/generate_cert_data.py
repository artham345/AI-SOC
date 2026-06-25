import os
import csv
import random
import datetime

def generate_cert_dataset(dest_path: str, num_records: int = 10000):
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    
    # User lists
    normal_employees = ["EMP0101", "EMP0102", "EMP0103", "EMP0104", "EMP0105", "EMP0201", "EMP0202", "EMP0203"]
    insider_employees = ["EMP0991", "EMP0992"] # The anomalous users
    
    # Device mappings
    devices = {emp: f"PC-{random.randint(1000, 9999)}" for emp in normal_employees + insider_employees}
    
    # Internal email domains
    internal_email = "@corporate.com"
    
    # Normal urls, files
    normal_urls = [
        "https://google.com", "https://stackoverflow.com", "https://github.com", 
        "https://linkedin.com", "https://wikipedia.org", "https://news.ycombinator.com"
    ]
    suspicious_urls = [
        "https://mega.nz/upload", "https://wikileaks.org/submit", 
        "https://unauthorized-file-share.com/upload", "https://dropbox.com/upload"
    ]
    
    normal_files = [
        "C:\\Users\\{emp}\\Documents\\weekly_report.docx",
        "C:\\Users\\{emp}\\Downloads\\meeting_notes.txt",
        "C:\\Users\\{emp}\\Projects\\index.html",
        "C:\\Windows\\Temp\\temp.log"
    ]
    sensitive_files = [
        "C:\\Shares\\Financials\\Q4_Pre_Release_Revenue.xlsx",
        "C:\\Shares\\Engineering\\SourceCode_CorePlatform_Backup.zip",
        "D:\\Secrets\\Customer_Credit_Cards.csv",
        "C:\\Users\\{emp}\\Documents\\Confidential_Strategy_2026.pptx"
    ]

    fieldnames = [
        "timestamp", "employee_id", "device_id", "event_type", 
        "file_path", "file_size", "usb_serial", "web_url", 
        "email_to", "email_cc", "email_bcc", "email_subject", 
        "email_size", "email_attachments", "details"
    ]

    start_time = datetime.datetime.utcnow() - datetime.timedelta(days=14)
    records_written = 0

    with open(dest_path, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()

        for i in range(num_records):
            timestamp = start_time + datetime.timedelta(seconds=(i * 120)) # Spread over 14 days
            hour = timestamp.hour
            is_normal_user = random.random() < 0.97 # 97% normal events

            # Select user
            emp = random.choice(normal_employees) if is_normal_user else random.choice(insider_employees)
            dev = devices[emp]

            # Default values
            row = {
                "timestamp": timestamp.isoformat(),
                "employee_id": emp,
                "device_id": dev,
                "event_type": "",
                "file_path": "",
                "file_size": "",
                "usb_serial": "",
                "web_url": "",
                "email_to": "",
                "email_cc": "",
                "email_bcc": "",
                "email_subject": "",
                "email_size": "",
                "email_attachments": "",
                "details": "{}"
            }

            # Normal behavior profile (mostly business hours: 8am to 6pm)
            if is_normal_user:
                # Force normal users to work mostly during day
                if hour < 7 or hour > 19:
                    # Skip or run standard system logoff
                    row["event_type"] = "logoff"
                    row["details"] = '{"source": "system_auto_logoff"}'
                else:
                    etype = random.choices(["logon", "logoff", "file", "web", "email"], weights=[0.10, 0.10, 0.40, 0.30, 0.10])[0]
                    row["event_type"] = etype
                    if etype == "logon":
                        row["details"] = '{"auth": "ActiveDirectory", "mfa": "passed"}'
                    elif etype == "file":
                        row["file_path"] = random.choice(normal_files).format(emp=emp)
                        row["file_size"] = str(random.randint(1024, 524288)) # small files
                        row["details"] = '{"op": "write"}'
                    elif etype == "web":
                        row["web_url"] = random.choice(normal_urls)
                        row["details"] = '{"method": "GET"}'
                    elif etype == "email":
                        recipient = random.choice(normal_employees)
                        row["email_to"] = f"{recipient.lower()}{internal_email}"
                        row["email_subject"] = "Weekly update"
                        row["email_size"] = str(random.randint(5000, 200000))
            
            # Insider Threat profile (off-hours execution, USB copies, suspicious uploads)
            else:
                # Force anomaly parameters
                etype = random.choices(["logon", "file", "usb", "web", "email"], weights=[0.10, 0.30, 0.20, 0.20, 0.20])[0]
                row["event_type"] = etype
                
                # Make timestamps off-hours for many anomalies
                if random.random() < 0.8:
                    # force 2:00 AM or 11:00 PM
                    anomaly_hour = random.choice([2, 3, 23])
                    timestamp = timestamp.replace(hour=anomaly_hour, minute=random.randint(0, 59))
                    row["timestamp"] = timestamp.isoformat()

                if etype == "logon":
                    row["details"] = '{"auth": "ActiveDirectory", "session": "remote_psexec"}'
                elif etype == "file":
                    row["file_path"] = random.choice(sensitive_files).format(emp=emp)
                    row["file_size"] = str(random.randint(50000000, 500000000)) # large files
                    row["details"] = '{"op": "read"}'
                elif etype == "usb":
                    row["usb_serial"] = f"USB-{random.randint(900000, 999999)}"
                    row["details"] = '{"action": "connect"}'
                elif etype == "web":
                    row["web_url"] = random.choice(suspicious_urls)
                    row["details"] = '{"method": "POST", "bytes_sent": 524288000}'
                elif etype == "email":
                    # Send to personal external account
                    row["email_to"] = f"{emp.lower()}_personal@yahoo.com"
                    row["email_subject"] = "source_code_archive.zip"
                    row["email_size"] = str(random.randint(15000000, 30000000)) # 15-30MB
                    row["email_attachments"] = "source_code.zip"
                    row["details"] = '{"mail_agent": "powershell_smtp"}'
            
            writer.writerow(row)
            records_written += 1

    print(f"Generated {records_written} CERT-style host logs at: {dest_path}")

if __name__ == "__main__":
    dest = os.path.join("data", "cert", "cert_sample.csv")
    generate_cert_dataset(dest, 10000)
