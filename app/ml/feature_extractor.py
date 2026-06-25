import numpy as np
import pandas as pd
from typing import List, Dict, Any, Tuple
from app.models.logs import NetworkFlow, HostEvent

class FeatureExtractor:
    # Selected numerical features for Network Flow (CICIDS2017)
    NETWORK_FEATURES = [
        "flow_duration",
        "total_fwd_packets",
        "total_bwd_packets",
        "total_length_fwd_packets",
        "total_length_bwd_packets",
        "fwd_packet_length_max",
        "fwd_packet_length_min",
        "fwd_packet_length_mean",
        "bwd_packet_length_max",
        "bwd_packet_length_min",
        "bwd_packet_length_mean",
        "flow_bytes_s",
        "flow_packets_s"
    ]

    @staticmethod
    def extract_network_features_df(flows: List[NetworkFlow]) -> Tuple[pd.DataFrame, List[str]]:
        """
        Converts a list of NetworkFlow ORM objects to a feature DataFrame and labels.
        """
        data = []
        labels = []
        for flow in flows:
            row = {}
            for col in FeatureExtractor.NETWORK_FEATURES:
                val = getattr(flow, col)
                # Handle infinity or NaN values
                if val is None or np.isnan(val) or np.isinf(val):
                    val = 0.0
                row[col] = float(val)
            data.append(row)
            labels.append(flow.label if flow.label else "BENIGN")
        
        df = pd.DataFrame(data)
        # Ensure all columns exist, fill NaNs
        for col in FeatureExtractor.NETWORK_FEATURES:
            if col not in df.columns:
                df[col] = 0.0
        df = df.fillna(0.0)
        return df, labels

    @staticmethod
    def extract_single_network_flow(flow: NetworkFlow) -> np.ndarray:
        """
        Extracts feature vector from a single NetworkFlow object.
        """
        vector = []
        for col in FeatureExtractor.NETWORK_FEATURES:
            val = getattr(flow, col)
            if val is None or np.isnan(val) or np.isinf(val):
                val = 0.0
            vector.append(float(val))
        return np.array(vector, dtype=np.float32).reshape(1, -1)

    @staticmethod
    def extract_host_features_df(events: List[HostEvent]) -> pd.DataFrame:
        """
        Converts a list of HostEvent ORM objects to a feature DataFrame for the Autoencoder.
        Vector dimension: 10
        """
        data = []
        for ev in events:
            vector = FeatureExtractor._extract_single_host_vector(ev)
            data.append(vector)
            
        df = pd.DataFrame(data)
        return df

    @staticmethod
    def extract_single_host_event(event: HostEvent) -> np.ndarray:
        """
        Extracts feature vector from a single HostEvent object.
        """
        vector = FeatureExtractor._extract_single_host_vector(event)
        # Convert dictionary values to a list in sorted key order or just raw list
        vals = [
            vector["hour_of_day"],
            vector["is_off_hours"],
            vector["event_type_logon"],
            vector["event_type_file"],
            vector["event_type_usb"],
            vector["event_type_web"],
            vector["event_type_email"],
            vector["suspicious_web_url"],
            vector["large_email_attachment"],
            vector["external_email_domain"]
        ]
        return np.array(vals, dtype=np.float32).reshape(1, -1)

    @staticmethod
    def _extract_single_host_vector(ev: HostEvent) -> Dict[str, float]:
        """
        Helper to construct a 10-dimensional numerical representation of a Host Event.
        """
        # 1. Hour of day (normalized 0-1)
        ts = ev.timestamp
        hour = ts.hour if ts else 12
        hour_norm = hour / 23.0
        
        # 2. Off-hours indicator (off-hours defined as before 7AM or after 7PM local time)
        is_off_hours = 1.0 if (hour < 7 or hour > 19) else 0.0
        
        # 3-7. Event Type One-hot indicators
        etype = ev.event_type.lower() if ev.event_type else ""
        event_type_logon = 1.0 if etype == "logon" else 0.0
        event_type_file = 1.0 if etype == "file" else 0.0
        event_type_usb = 1.0 if etype == "usb" else 0.0
        event_type_web = 1.0 if etype == "web" else 0.0
        event_type_email = 1.0 if etype == "email" else 0.0
        
        # 8. Suspicious Web URL indicator
        suspicious_web_url = 0.0
        if etype == "web" and ev.web_url:
            susp_keywords = ["mega.nz", "wikileaks", "upload", "unauthorized", "drive.google.com/sharing"]
            if any(kw in ev.web_url.lower() for kw in susp_keywords):
                suspicious_web_url = 1.0
                
        # 9. Large email attachment indicator
        large_email_attachment = 0.0
        if etype == "email":
            size = ev.email_size if ev.email_size else 0
            if size > 10 * 1024 * 1024 or ev.email_attachments: # > 10MB or has attachments
                large_email_attachment = 1.0
                
        # 10. External email domain indicator
        external_email_domain = 0.0
        if etype == "email" and ev.email_to:
            # Assuming internal domain is corporate company.com, others are external
            to_lower = ev.email_to.lower()
            if any(domain in to_lower for domain in ["gmail.com", "yahoo.com", "external", "outlook.com"]):
                external_email_domain = 1.0
                
        return {
            "hour_of_day": hour_norm,
            "is_off_hours": is_off_hours,
            "event_type_logon": event_type_logon,
            "event_type_file": event_type_file,
            "event_type_usb": event_type_usb,
            "event_type_web": event_type_web,
            "event_type_email": event_type_email,
            "suspicious_web_url": suspicious_web_url,
            "large_email_attachment": large_email_attachment,
            "external_email_domain": external_email_domain
        }
