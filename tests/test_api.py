import sys
import os
import pytest
from fastapi.testclient import TestClient

# Append the project root directory to the python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.main import app

client = TestClient(app)

def test_health_check():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert "environment" in response.json()

def test_get_network_flows():
    response = client.get("/api/v1/logs/network?limit=5")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    # The database was seeded, so we expect some records
    assert len(data) > 0
    assert "source_ip" in data[0]
    assert "destination_ip" in data[0]

def test_get_host_events():
    response = client.get("/api/v1/logs/host?limit=5")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "employee_id" in data[0]
    assert "event_type" in data[0]

def test_get_mitre_techniques():
    response = client.get("/api/v1/intel/mitre?limit=5")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "technique_id" in data[0]

def test_get_cisa_kev():
    response = client.get("/api/v1/intel/kev?limit=5")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "cve_id" in data[0]

def test_get_sigma_rules():
    response = client.get("/api/v1/intel/sigma?limit=5")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "title" in data[0]
    assert "level" in data[0]

def test_alert_lifecycle():
    # 1. Create Alert
    alert_payload = {
        "title": "Suspicious USB Exfiltration",
        "description": "User copied multiple files to USB drive and uploaded to MEGA",
        "severity": "high",
        "status": "open",
        "source_log_type": "host",
        "source_log_id": 42,
        "mitre_technique_id": "T1567",
        "cve_id": None,
        "risk_score": 75.5,
        "enrichment_data": {"device": "PC-1024", "department": "R&D"},
        "response_recommendation": "Isolate host and revoke active sessions."
    }
    
    response = client.post("/api/v1/alerts", json=alert_payload)
    assert response.status_code == 201
    created_alert = response.json()
    assert created_alert["title"] == alert_payload["title"]
    assert created_alert["id"] is not None
    alert_id = created_alert["id"]

    # 2. Get Alert by ID
    response = client.get(f"/api/v1/alerts/{alert_id}")
    assert response.status_code == 200
    fetched_alert = response.json()
    assert fetched_alert["id"] == alert_id
    assert fetched_alert["risk_score"] == 75.5

    # 3. Update Alert Status
    update_payload = {
        "status": "investigating",
        "risk_score": 85.0
    }
    response = client.put(f"/api/v1/alerts/{alert_id}", json=update_payload)
    assert response.status_code == 200
    updated_alert = response.json()
    assert updated_alert["status"] == "investigating"
    assert updated_alert["risk_score"] == 85.0

    # 4. List Alerts and filter
    response = client.get("/api/v1/alerts?status=investigating")
    assert response.status_code == 200
    alerts_list = response.json()
    assert any(a["id"] == alert_id for a in alerts_list)

def test_detection_status():
    response = client.get("/api/v1/detection/status")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    # Verify we have trained status
    assert any(m["model_name"] == "autoencoder" and m["status"] == "success" for m in data)

def test_realtime_network_flow_alert():
    # Ingest a malicious DDoS flow payload
    ddos_payload = [{
        "timestamp": "2026-06-23T23:00:00",
        "source_ip": "205.174.165.73",
        "source_port": 50412,
        "destination_ip": "192.168.10.5",
        "destination_port": 80,
        "protocol": "TCP",
        "flow_duration": 100,
        "total_fwd_packets": 50,
        "total_bwd_packets": 0,
        "total_length_fwd_packets": 3200.0,
        "total_length_bwd_packets": 0.0,
        "fwd_packet_length_max": 64.0,
        "fwd_packet_length_min": 64.0,
        "fwd_packet_length_mean": 64.0,
        "bwd_packet_length_max": 0.0,
        "bwd_packet_length_min": 0.0,
        "bwd_packet_length_mean": 0.0,
        "flow_bytes_s": 32000000.0,
        "flow_packets_s": 500000.0,
        "label": "DDoS"
    }]
    
    # Trigger ingestion
    response = client.post("/api/v1/logs/network", json=ddos_payload)
    assert response.status_code == 201
    
    # Query alerts to verify an alert was automatically triggered by the ML pipeline
    response = client.get("/api/v1/alerts")
    assert response.status_code == 200
    alerts = response.json()
    # Check if a DDoS alert exists with risk score > 50
    ddos_alerts = [a for a in alerts if "DDoS" in a["title"] or "DDoS" in a["description"]]
    assert len(ddos_alerts) > 0
    assert ddos_alerts[0]["risk_score"] > 50.0
    assert ddos_alerts[0]["mitre_technique_id"] == "T1498"

def test_realtime_host_anomaly_alert():
    # Ingest a highly suspicious off-hours file upload event to Mega
    host_payload = [{
        "timestamp": "2026-06-23T02:30:00", # 2:30 AM (off-hours)
        "employee_id": "EMP0123",
        "device_id": "PC-1024",
        "event_type": "web",
        "web_url": "https://mega.nz/upload/confidential_project_files.zip",
        "details": {"action": "upload", "size_bytes": 52428800}
    }]
    
    # Trigger Ingestion
    response = client.post("/api/v1/logs/host", json=host_payload)
    assert response.status_code == 201
    
    # Query alerts to verify an alert was automatically triggered by the Autoencoder
    response = client.get("/api/v1/alerts")
    assert response.status_code == 200
    host_alerts = [a for a in response.json() if "Host Anomaly" in a["title"] or "Autoencoder" in a["description"]]
    assert len(host_alerts) > 0
    assert host_alerts[0]["risk_score"] > 50.0
    assert host_alerts[0]["mitre_technique_id"] == "T1567"

def test_mitre_matrix_and_coverage():
    # 1. Verify coverage stats endpoint
    response = client.get("/api/v1/intel/mitre/coverage")
    assert response.status_code == 200
    coverage = response.json()
    assert "metrics" in coverage
    assert "tactic_coverage" in coverage
    assert "covered_techniques_list" in coverage
    assert coverage["metrics"]["techniques_covered_by_rules"] > 0
    assert "T1567" in coverage["covered_techniques_list"]

    # 2. Verify matrix representation endpoint
    response = client.get("/api/v1/intel/mitre/matrix")
    assert response.status_code == 200
    matrix = response.json()
    assert "Exfiltration" in matrix
    exfil_techniques = matrix["Exfiltration"]
    exfil_t1567 = [t for t in exfil_techniques if t["technique_id"] == "T1567"]
    assert len(exfil_t1567) > 0
    assert exfil_t1567[0]["has_rule"] is True

    # 3. Verify alert enrichment endpoint
    response = client.get("/api/v1/alerts?limit=1")
    assert response.status_code == 200
    alerts = response.json()
    if alerts:
        alert_id = alerts[0]["id"]
        response = client.get(f"/api/v1/intel/mitre/enrich/{alert_id}")
        assert response.status_code == 200
        enrichment = response.json()
        assert "alert" in enrichment
        assert "mitre_enrichment" in enrichment

def test_rag_retrieval():
    # 1. Test exact MITRE technique lookup
    response = client.get("/api/v1/rag/retrieve?mitre_id=T1567")
    assert response.status_code == 200
    data = response.json()
    assert "context_markdown" in data
    assert "metadata" in data
    assert "Exfiltration" in data["context_markdown"]
    # Check that it pulls Splunk upload rules mapped to T1567
    assert any("Upload" in r["title"] for r in data["metadata"]["active_rules"])

    # 2. Test exact CVE lookup
    response = client.get("/api/v1/rag/retrieve?cve_id=CVE-2021-44228")
    assert response.status_code == 200
    data = response.json()
    assert "CVE-2021-44228" in data["context_markdown"]
    assert "Log4j" in data["context_markdown"]

    # 3. Test keyword search fallback
    response = client.get("/api/v1/rag/retrieve?query=DDoS")
    assert response.status_code == 200
    data = response.json()
    assert "DDoS" in data["context_markdown"]

def test_llm_analyst_triage():
    # 1. Ingest a network flow triggering an alert
    ddos_payload = [{
        "timestamp": "2026-06-23T23:00:00",
        "source_ip": "205.174.165.73",
        "source_port": 80,
        "destination_ip": "192.168.10.5",
        "destination_port": 80,
        "protocol": "TCP",
        "flow_duration": 100,
        "total_fwd_packets": 50,
        "total_bwd_packets": 0,
        "total_length_fwd_packets": 3200.0,
        "total_length_bwd_packets": 0.0,
        "fwd_packet_length_max": 64.0,
        "fwd_packet_length_min": 64.0,
        "fwd_packet_length_mean": 64.0,
        "bwd_packet_length_max": 0.0,
        "bwd_packet_length_min": 0.0,
        "bwd_packet_length_mean": 0.0,
        "flow_bytes_s": 32000000.0,
        "flow_packets_s": 500000.0,
        "label": "DDoS"
    }]
    client.post("/api/v1/logs/network", json=ddos_payload)

    # 2. Get the created alert ID
    response = client.get("/api/v1/alerts")
    assert response.status_code == 200
    alerts = response.json()
    assert len(alerts) > 0
    alert_id = alerts[0]["id"]

    # 3. Post to analyze endpoint
    response = client.post(f"/api/v1/alerts/{alert_id}/analyze")
    assert response.status_code == 200
    analyzed_alert = response.json()
    assert analyzed_alert["id"] == alert_id
    assert analyzed_alert["status"] == "investigating"
    assert "llm_analysis" in analyzed_alert["enrichment_data"]
    assert analyzed_alert["enrichment_data"]["llm_analysis"]["triage_decision"] == "True Positive"
    assert "summary" in analyzed_alert["enrichment_data"]["llm_analysis"]
    assert len(analyzed_alert["response_recommendation"]) > 0

def test_automated_investigation():
    # 1. Fetch an alert to investigate
    response = client.get("/api/v1/alerts?limit=1")
    assert response.status_code == 200
    alerts = response.json()
    if alerts:
        alert_id = alerts[0]["id"]
        # 2. Trigger automated investigation timeline correlation
        response = client.post(f"/api/v1/alerts/{alert_id}/investigate")
        assert response.status_code == 200
        result = response.json()
        assert "report_markdown" in result
        assert "related_records_count" in result
        assert result["related_records_count"] >= 0
        assert "# Security Investigation Report" in result["report_markdown"]
        
        # 3. Verify alert has updated investigation_report inside DB
        response = client.get(f"/api/v1/alerts/{alert_id}")
        assert response.status_code == 200
        alert = response.json()
        assert "investigation_report" in alert["enrichment_data"]


def test_brute_force_heuristic_alert():
    # Ingest the user's sample raw log containing 15 failed logins followed by success
    raw_payload = [{
        "timestamp": "2026-06-24T14:35:01Z",
        "employee_id": "jdoe",
        "device_id": "DC01",
        "event_type": "logon",
        "details": {
            "alert_name": "Multiple Failed Logins Followed By Success",
            "severity": "high",
            "src_ip": "203.0.113.55",
            "target_user": "jdoe",
            "failed_attempts": 15,
            "success": True,
            "host": "DC01",
            "rule_id": "AUTH-001",
            "mitre_technique": "T1110"
        }
    }]
    
    # Trigger Ingestion
    response = client.post("/api/v1/logs/host", json=raw_payload)
    assert response.status_code == 201
    res_data = response.json()
    assert res_data["status"] == "success"
    assert len(res_data["evaluations"]) == 1
    
    eval_res = res_data["evaluations"][0]
    assert eval_res["is_threat"] is True
    assert eval_res["risk_score"] >= 85.0
    assert eval_res["classification"] == "BRUTE_FORCE"
    assert eval_res["alert_triggered"] is True
    assert eval_res["alert_id"] is not None
    
    # Query the alert in the database
    alert_id = eval_res["alert_id"]
    response = client.get(f"/api/v1/alerts/{alert_id}")
    assert response.status_code == 200
    alert = response.json()
    
    assert "Brute Force" in alert["title"]
    assert alert["mitre_technique_id"] == "T1110"
    assert alert["severity"] == "critical"
    assert "15 failed login attempts" in alert["description"]
    assert "Lock the targeted account" in alert["response_recommendation"]
