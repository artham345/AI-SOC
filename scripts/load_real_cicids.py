import sys
import os
import pandas as pd
import numpy as np
import datetime
import random

# Append the project root directory to the python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import SessionLocal
from app.models.logs import NetworkFlow

def main():
    csv_path = os.path.join("data", "cicids2017", "CICIDS2017_sample.csv")
    if not os.path.exists(csv_path):
        print(f"Error: {csv_path} does not exist. Please run download_sample_data.py first.")
        sys.exit(1)

    print(f"Reading dataset from {csv_path}...")
    df = pd.read_csv(csv_path)
    print(f"Successfully read {len(df)} rows.")

    # Clean infinite/NaN values in float columns
    float_cols = [
        "Flow Bytes/s", "Flow Packets/s", 
        "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
        "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets"
    ]
    for col in float_cols:
        if col in df.columns:
            df[col] = df[col].replace([np.inf, -np.inf], np.nan)
            df[col] = df[col].fillna(0.0)

    # Clean labels (trim spaces)
    df["Label"] = df["Label"].str.strip()

    # Generate dummy IPs/ports to make database records fully queryable and realistic
    src_ips = ["192.168.10.3", "192.168.10.5", "192.168.10.9", "192.168.10.15", "172.16.0.1"]
    dst_ips = ["205.174.165.73", "192.168.10.8", "8.8.8.8", "10.0.0.15"]
    protocols = ["TCP", "UDP"]

    records = []
    now = datetime.datetime.utcnow()

    print("Mapping CSV headers to database models...")
    for idx, row in df.iterrows():
        # Clean label and set realistic IP depending on Label (DDoS, etc.)
        label = row["Label"]
        if label == "DDoS":
            src_ip = "205.174.165.73" # Attack IP
            dst_ip = "192.168.10.5" # Victim IP
            src_port = random.randint(1024, 65535)
            dst_port = 80
            protocol = "TCP"
        elif label == "PortScan":
            src_ip = "172.16.0.1"
            dst_ip = "192.168.10.8"
            src_port = random.randint(30000, 40000)
            dst_port = random.randint(20, 1000)
            protocol = "TCP"
        else:
            src_ip = random.choice(src_ips)
            dst_ip = random.choice(dst_ips)
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([80, 443, 53, 22])
            protocol = random.choice(protocols)

        timestamp = now - datetime.timedelta(seconds=(len(df) - idx))

        records.append({
            "timestamp": timestamp,
            "source_ip": src_ip,
            "source_port": src_port,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": protocol,
            "flow_duration": int(row["Flow Duration"]),
            "total_fwd_packets": int(row["Total Fwd Packets"]),
            "total_bwd_packets": int(row["Total Backward Packets"]),
            "total_length_fwd_packets": float(row["Total Length of Fwd Packets"]),
            "total_length_bwd_packets": float(row["Total Length of Bwd Packets"]),
            "fwd_packet_length_max": float(row["Fwd Packet Length Max"]),
            "fwd_packet_length_min": float(row["Fwd Packet Length Min"]),
            "fwd_packet_length_mean": float(row["Fwd Packet Length Mean"]),
            "bwd_packet_length_max": float(row["Bwd Packet Length Max"]),
            "bwd_packet_length_min": float(row["Bwd Packet Length Min"]),
            "bwd_packet_length_mean": float(row["Bwd Packet Length Mean"]),
            "flow_bytes_s": float(row["Flow Bytes/s"]),
            "flow_packets_s": float(row["Flow Packets/s"]),
            "label": label,
            "additional_properties": {"source": "Real_CICIDS2017_CSV"}
        })

    print(f"Bulk-inserting {len(records)} records into the database...")
    db = SessionLocal()
    try:
        # Clear existing simulated network flows to avoid contamination
        db.query(NetworkFlow).delete()
        db.commit()
        
        # Optimized bulk insert using SQLAlchemy core mappings
        db.bulk_insert_mappings(NetworkFlow, records)
        db.commit()
        print("Successfully ingested all records into network_flows table!")
    except Exception as e:
        db.rollback()
        print(f"Error during bulk insert: {e}")
        sys.exit(1)
    finally:
        db.close()

if __name__ == "__main__":
    main()
