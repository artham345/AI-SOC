import sys
import os
import pandas as pd
import json
import datetime

# Append the project root directory to the python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import SessionLocal
from app.models.logs import HostEvent

def main():
    csv_path = os.path.join("data", "cert", "cert_sample.csv")
    if not os.path.exists(csv_path):
        print(f"Error: {csv_path} does not exist. Please run generate_cert_data.py first.")
        sys.exit(1)

    print(f"Reading CERT dataset from {csv_path}...")
    df = pd.read_csv(csv_path)
    print(f"Successfully read {len(df)} rows.")

    # Fill NaN columns with empty strings or appropriate defaults
    df = df.fillna("")

    records = []
    print("Mapping CSV rows to database models...")
    for idx, row in df.iterrows():
        # Parse timestamp
        timestamp = datetime.datetime.fromisoformat(row["timestamp"])

        # Parse details JSON string
        try:
            details = json.loads(row["details"]) if row["details"] else None
        except Exception:
            details = None

        records.append({
            "timestamp": timestamp,
            "employee_id": str(row["employee_id"]),
            "device_id": str(row["device_id"]),
            "event_type": str(row["event_type"]),
            "file_path": str(row["file_path"]) if row["file_path"] else None,
            "file_size": int(float(row["file_size"])) if row["file_size"] else None,
            "usb_serial": str(row["usb_serial"]) if row["usb_serial"] else None,
            "web_url": str(row["web_url"]) if row["web_url"] else None,
            "email_to": str(row["email_to"]) if row["email_to"] else None,
            "email_cc": str(row["email_cc"]) if row["email_cc"] else None,
            "email_bcc": str(row["email_bcc"]) if row["email_bcc"] else None,
            "email_subject": str(row["email_subject"]) if row["email_subject"] else None,
            "email_size": int(float(row["email_size"])) if row["email_size"] else None,
            "email_attachments": str(row["email_attachments"]) if row["email_attachments"] else None,
            "details": details
        })

    print(f"Bulk-inserting {len(records)} records into host_events table...")
    db = SessionLocal()
    try:
        # Clear existing host events
        db.query(HostEvent).delete()
        db.commit()

        # Bulk insert
        db.bulk_insert_mappings(HostEvent, records)
        db.commit()
        print("Successfully ingested all CERT records into host_events table!")
    except Exception as e:
        db.rollback()
        print(f"Error during bulk insert: {e}")
        sys.exit(1)
    finally:
        db.close()

if __name__ == "__main__":
    main()
