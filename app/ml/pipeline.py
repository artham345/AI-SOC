import datetime
from sqlalchemy.orm import Session
from app.models.logs import NetworkFlow, HostEvent
from app.models.alerts import Alert
from app.models.detection_status import DetectionStatus

from app.ml.feature_extractor import FeatureExtractor
from app.ml.autoencoder import AutoencoderModel
from app.ml.isolation_forest import IsolationForestModel
from app.ml.xgboost_classifier import XGBoostClassifierModel

# Instantiate model managers (they cache states internally)
autoencoder_mgr = AutoencoderModel()
isolation_forest_mgr = IsolationForestModel()
xgboost_mgr = XGBoostClassifierModel()

# Load models if they exist on disk (for warm start)
autoencoder_mgr.load()
isolation_forest_mgr.load()
xgboost_mgr.load()

class DetectionPipeline:
    @staticmethod
    def train_all_models(db: Session) -> dict:
        """
        Pulls historical logs, trains all models, updates performance metrics, 
        and updates the 'detection_status' table.
        """
        results = {}
        
        # 1. Train Autoencoder on Host Events
        print("Training ANN Autoencoder on Host Events...")
        host_events = db.query(HostEvent).all()
        ae_status = db.query(DetectionStatus).filter(DetectionStatus.model_name == "autoencoder").first()
        if not ae_status:
            ae_status = DetectionStatus(model_name="autoencoder")
            db.add(ae_status)
            
        if len(host_events) < 10:
            ae_status.status = "failed"
            ae_status.error_message = "Not enough host event samples to train (minimum 10 required)."
            ae_status.last_trained_at = datetime.datetime.utcnow()
            db.commit()
            results["autoencoder"] = {"status": "failed", "error": "Insufficient samples"}
        else:
            try:
                ae_status.status = "training"
                db.commit()
                
                # Extract features
                df_host = FeatureExtractor.extract_host_features_df(host_events)
                X_host = df_host.values
                
                # Train
                train_metrics = autoencoder_mgr.train(X_host, epochs=30, batch_size=8)
                autoencoder_mgr.load() # reload to eval mode
                
                ae_status.status = "success"
                ae_status.metrics = train_metrics
                ae_status.error_message = None
                ae_status.last_trained_at = datetime.datetime.utcnow()
                db.commit()
                results["autoencoder"] = {"status": "success", "metrics": train_metrics}
            except Exception as e:
                db.rollback()
                ae_status.status = "failed"
                ae_status.error_message = str(e)
                ae_status.last_trained_at = datetime.datetime.utcnow()
                db.commit()
                results["autoencoder"] = {"status": "failed", "error": str(e)}

        # 2. Train Isolation Forest on Network Flows
        print("Training Isolation Forest on Network Flows...")
        network_flows = db.query(NetworkFlow).all()
        if_status = db.query(DetectionStatus).filter(DetectionStatus.model_name == "isolation_forest").first()
        if not if_status:
            if_status = DetectionStatus(model_name="isolation_forest")
            db.add(if_status)
            
        if len(network_flows) < 10:
            if_status.status = "failed"
            if_status.error_message = "Not enough network flow samples to train (minimum 10 required)."
            if_status.last_trained_at = datetime.datetime.utcnow()
            db.commit()
            results["isolation_forest"] = {"status": "failed", "error": "Insufficient samples"}
        else:
            try:
                if_status.status = "training"
                db.commit()
                
                # Extract features
                df_net, _ = FeatureExtractor.extract_network_features_df(network_flows)
                X_net = df_net.values
                
                # Train
                train_metrics = isolation_forest_mgr.train(X_net)
                isolation_forest_mgr.load() # reload
                
                if_status.status = "success"
                if_status.metrics = train_metrics
                if_status.error_message = None
                if_status.last_trained_at = datetime.datetime.utcnow()
                db.commit()
                results["isolation_forest"] = {"status": "success", "metrics": train_metrics}
            except Exception as e:
                db.rollback()
                if_status.status = "failed"
                if_status.error_message = str(e)
                if_status.last_trained_at = datetime.datetime.utcnow()
                db.commit()
                results["isolation_forest"] = {"status": "failed", "error": str(e)}

        # 3. Train XGBoost on Network Flows
        print("Training XGBoost Classifier on Network Flows...")
        xgb_status = db.query(DetectionStatus).filter(DetectionStatus.model_name == "xgboost").first()
        if not xgb_status:
            xgb_status = DetectionStatus(model_name="xgboost")
            db.add(xgb_status)
            
        if len(network_flows) < 10:
            xgb_status.status = "failed"
            xgb_status.error_message = "Not enough network flow samples to train (minimum 10 required)."
            xgb_status.last_trained_at = datetime.datetime.utcnow()
            db.commit()
            results["xgboost"] = {"status": "failed", "error": "Insufficient samples"}
        else:
            try:
                xgb_status.status = "training"
                db.commit()
                
                # Extract features and labels
                df_net, labels = FeatureExtractor.extract_network_features_df(network_flows)
                X_net = df_net.values
                
                # Train
                train_metrics = xgboost_mgr.train(X_net, labels)
                xgboost_mgr.load() # reload
                
                xgb_status.status = "success"
                xgb_status.metrics = train_metrics
                xgb_status.error_message = None
                xgb_status.last_trained_at = datetime.datetime.utcnow()
                db.commit()
                results["xgboost"] = {"status": "success", "metrics": train_metrics}
            except Exception as e:
                db.rollback()
                xgb_status.status = "failed"
                xgb_status.error_message = str(e)
                xgb_status.last_trained_at = datetime.datetime.utcnow()
                db.commit()
                results["xgboost"] = {"status": "failed", "error": str(e)}

        return results

    @staticmethod
    def predict_network_flow(db: Session, flow: NetworkFlow) -> dict:
        """
        Runs real-time anomaly detection and classification on an incoming network flow.
        Generates an Alert in the database if the risk score exceeds 50.0.
        """
        # Ensure models are loaded
        if not isolation_forest_mgr.model or not xgboost_mgr.model:
            # Try loading
            if not isolation_forest_mgr.load() or not xgboost_mgr.load():
                # Models not ready, skip prediction
                return {
                    "risk_score": 0.0,
                    "alert_triggered": False,
                    "alert_id": None,
                    "classification": None
                }

        try:
            x = FeatureExtractor.extract_single_network_flow(flow)
            
            # Anomaly detection (Isolation Forest)
            raw_anomaly, risk_anomaly = isolation_forest_mgr.predict_anomaly_score(x)
            
            # Classification (XGBoost)
            label, prob, risk_classify = xgboost_mgr.predict_attack_type(x)
            
            # Weighted Risk Score: 40% Anomaly + 60% Classification
            final_risk = 0.4 * risk_anomaly + 0.6 * risk_classify
            
            # Cap final risk between 0 and 100
            final_risk = float(max(0.0, min(100.0, final_risk)))

            alert_id = None
            # If risk is elevated, trigger alert creation
            if final_risk > 50.0:
                severity = "medium"
                if final_risk > 85.0:
                    severity = "critical"
                elif final_risk > 70.0:
                    severity = "high"

                # Map classification label to MITRE ATT&CK Technique ID
                mitre_id = None
                label_lower = label.lower()
                if "ddos" in label_lower or "dos" in label_lower:
                    mitre_id = "T1498" # Network Denial of Service
                elif "portscan" in label_lower or "scan" in label_lower:
                    mitre_id = "T1046" # Network Service Discovery
                elif "bruteforce" in label_lower or "patator" in label_lower:
                    mitre_id = "T1110" # Brute Force
                elif "bot" in label_lower:
                    mitre_id = "T1071" # Command and Control: Application Layer Protocol
                elif "webattack" in label_lower or "web" in label_lower:
                    mitre_id = "T1190" # Exploit Public-Facing Application
                elif "infiltration" in label_lower:
                    mitre_id = "T1210" # Exploitation of Remote Services

                alert_title = f"ML Alert: Elevated Network Risk ({label})" if label != "BENIGN" else "ML Alert: Anomalous Network Traffic"
                
                desc = (
                    f"Flow from {flow.source_ip}:{flow.source_port} to {flow.destination_ip}:{flow.destination_port} "
                    f"flagged by ML pipeline. Isolation Forest score: {raw_anomaly:.4f}. "
                    f"XGBoost classification: {label} ({prob:.2%})."
                )
                
                enrich = {
                    "anomaly_score": raw_anomaly,
                    "xgboost_label": label,
                    "xgboost_probability": prob,
                    "risk_anomaly": risk_anomaly,
                    "risk_classify": risk_classify,
                    "risk_score": final_risk
                }

                alert = Alert(
                    title=alert_title,
                    description=desc,
                    severity=severity,
                    status="open",
                    source_log_type="network",
                    source_log_id=flow.id,
                    mitre_technique_id=mitre_id,
                    risk_score=final_risk,
                    enrichment_data=enrich,
                    response_recommendation=DetectionPipeline._get_network_recommendation(label)
                )
                db.add(alert)
                db.commit()
                db.refresh(alert)
                alert_id = alert.id

            return {
                "risk_score": final_risk,
                "alert_triggered": final_risk > 50.0,
                "alert_id": alert_id,
                "classification": label
            }
        except Exception as e:
            print(f"Error in network flow prediction pipeline: {e}")
            return {
                "risk_score": 0.0,
                "alert_triggered": False,
                "alert_id": None,
                "classification": None
            }

    @staticmethod
    def predict_host_event(db: Session, event: HostEvent) -> dict:
        """
        Runs real-time Autoencoder reconstruction anomaly detection on an incoming host event,
        combined with heuristic rules for explicit threat indicators.
        Generates an Alert in the database if the risk score exceeds 50.0.
        """
        if not autoencoder_mgr.model:
            if not autoencoder_mgr.load():
                return {
                    "risk_score": 0.0,
                    "alert_triggered": False,
                    "alert_id": None,
                    "classification": None
                }

        try:
            x = FeatureExtractor.extract_single_host_event(event)
            
            # Reconstruction anomaly detection
            mse, risk_score = autoencoder_mgr.predict_anomaly_score(x)
            
            # Heuristic Rule Checks
            heuristic_risk = 0.0
            heuristic_triggered = False
            heuristic_mitre_id = None
            heuristic_desc_add = ""
            heuristic_title_override = None

            details = event.details or {}
            
            # Heuristic 1: Multiple Failed Logins / Brute Force (T1110)
            failed_attempts = details.get("failed_attempts") or details.get("failed_logins") or details.get("failed")
            if isinstance(failed_attempts, str):
                try:
                    failed_attempts = int(failed_attempts)
                except ValueError:
                    failed_attempts = 0

            if failed_attempts and isinstance(failed_attempts, (int, float)) and failed_attempts > 3:
                heuristic_triggered = True
                heuristic_mitre_id = "T1110"
                if failed_attempts >= 10:
                    heuristic_risk = 90.0
                else:
                    heuristic_risk = 75.0
                heuristic_desc_add = f" Detected {failed_attempts} failed login attempts in log details, indicating potential brute force activity."
                heuristic_title_override = f"Heuristic Alert: Brute Force Attempt ({failed_attempts} Failed Logins)"

            # Heuristic 2: Explicit threat indicators or MITRE techniques
            mitre_tech = details.get("mitre_technique") or details.get("mitre_technique_id")
            if mitre_tech:
                mitre_tech_str = str(mitre_tech).upper()
                if mitre_tech_str == "T1110" and not heuristic_triggered:
                    heuristic_triggered = True
                    heuristic_risk = 85.0
                    heuristic_mitre_id = "T1110"
                    heuristic_title_override = "Heuristic Alert: Brute Force Activity (T1110)"

            # Combine ML anomaly score and heuristic checks
            if heuristic_triggered:
                risk_score = max(risk_score, heuristic_risk)

            alert_id = None
            # If risk is elevated, trigger alert creation
            if risk_score > 50.0:
                severity = "medium"
                if risk_score > 85.0:
                    severity = "critical"
                elif risk_score > 70.0:
                    severity = "high"

                # Map host event type to MITRE ATT&CK Technique ID
                mitre_id = heuristic_mitre_id
                
                is_exfil = "mega.nz" in str(event.web_url) or "unauthorized" in str(event.web_url) or "source_code" in str(event.email_attachments)
                
                if not mitre_id:
                    if event.event_type == "usb":
                        mitre_id = "T1052.001" # Exfiltration Over Physical Medium
                    elif event.event_type == "web" and is_exfil:
                        mitre_id = "T1567" # Exfiltration Over Web Service
                    elif event.event_type == "email" and is_exfil:
                        mitre_id = "T1567.002" # Exfiltration Over Web Service: Exfiltration to Cloud Storage/Email
                    elif event.event_type == "logon" and event.timestamp and (event.timestamp.hour < 7 or event.timestamp.hour > 19):
                        mitre_id = "T1078" # Valid Accounts (abnormal logon times)

                desc = (
                    f"Host action ({event.event_type}) for user {event.employee_id} on device {event.device_id} "
                    f"flagged by detection layer. Reconstruction error: {mse:.6f}."
                )
                if heuristic_triggered:
                    desc += heuristic_desc_add

                # Add specific descriptive notes based on logs
                if event.web_url:
                    desc += f" Accessed URL: {event.web_url}."
                if event.file_path:
                    desc += f" Modified File: {event.file_path}."
                if event.email_attachments:
                    desc += f" Email attachment: {event.email_attachments}."

                enrich = {
                    "reconstruction_error": mse,
                    "risk_score": risk_score,
                    "is_off_hours": event.timestamp.hour < 7 or event.timestamp.hour > 19 if event.timestamp else False
                }
                if details:
                    enrich["details"] = details

                alert_title = heuristic_title_override or f"ML Alert: Host Anomaly ({event.event_type.upper()})"

                alert = Alert(
                    title=alert_title,
                    description=desc,
                    severity=severity,
                    status="open",
                    source_log_type="host",
                    source_log_id=event.id,
                    mitre_technique_id=mitre_id,
                    risk_score=risk_score,
                    enrichment_data=enrich,
                    response_recommendation=DetectionPipeline._get_host_recommendation(event.event_type, is_exfil, mitre_id)
                )
                db.add(alert)
                db.commit()
                db.refresh(alert)
                alert_id = alert.id

            return {
                "risk_score": risk_score,
                "alert_triggered": risk_score > 50.0,
                "alert_id": alert_id,
                "classification": "BRUTE_FORCE" if mitre_id == "T1110" else (event.event_type.upper() if risk_score > 50.0 else "NORMAL")
            }
        except Exception as e:
            print(f"Error in host event prediction pipeline: {e}")
            return {
                "risk_score": 0.0,
                "alert_triggered": False,
                "alert_id": None,
                "classification": None
            }

    @staticmethod
    def _get_network_recommendation(label: str) -> str:
        """Returns standard response playbook steps for network security alerts."""
        if label == "DDoS":
            return "1. Enable DDoS mitigation profile on border firewalls.\n2. Rate-limit target IP address connection pools.\n3. Coordinate upstream traffic scrubbers with ISP."
        elif label == "PortScan":
            return "1. Dynamically block scanning source IP address on edge firewalls.\n2. Audit targeted service ports for vulnerabilities.\n3. Verify host logs for authentication attempts from source IP."
        elif "Patator" in label:
            return "1. Temporarily lock accounts targeted by brute-force authentication attempts.\n2. Block brute-forcing source IP address.\n3. Enforce multi-factor authentication (MFA)."
        return "1. Perform traffic analysis on suspicious IP flow.\n2. Monitor endpoint connections for outbound connections."

    @staticmethod
    def _get_host_recommendation(etype: str, is_exfil: bool, mitre_id: str = None) -> str:
        """Returns standard response playbook steps for host/insider threat alerts."""
        if mitre_id == "T1110":
            return "1. Lock the targeted account in Active Directory to prevent further abuse.\n2. Block the source IP address at the firewall.\n3. Audit host event logs for any successful logons from the same source IP."
        if is_exfil:
            return "1. Immediately lock user account in Active Directory.\n2. Isolate host endpoint from corporate network.\n3. Conduct forensics audit on USB connections and web history."
        if etype == "logon":
            return "1. Query employee regarding off-hours logins.\n2. Audit logon type (VPN, RDP, console) and location coordinates.\n3. Verify session activity records."
        if etype == "usb":
            return "1. Audit files copied to physical device.\n2. Verify device alignment with corporate USB whitelists."
        return "1. Review host execution logs.\n2. Monitor user activity indicators on SIEM dashboard."
