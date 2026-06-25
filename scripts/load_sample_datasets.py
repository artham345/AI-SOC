import sys
import os

# Append the project root directory to the python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import SessionLocal
from app.services.intel_loader import IntelLoaderService
from app.services.dataset_loader import DatasetLoaderService
from app.services.splunk_loader import SplunkLoaderService

def main():
    print("Initializing Seeding Process...")
    db = SessionLocal()
    try:
        # Load threat intelligence
        print("\n--- Seeding Threat Intelligence ---")
        
        print("Loading MITRE ATT&CK techniques...")
        tech_count = IntelLoaderService.load_mitre_attack(db)
        print(f"Loaded/Updated {tech_count} MITRE ATT&CK techniques.")

        print("Loading CISA Known Exploited Vulnerabilities (KEV)...")
        kev_count = IntelLoaderService.load_cisa_kev(db)
        print(f"Loaded/Updated {kev_count} CISA KEV records.")

        print("Loading Sigma rules...")
        sigma_count = IntelLoaderService.load_sample_sigma_rules(db)
        print(f"Loaded/Updated {sigma_count} Sigma rules.")

        print("Loading Splunk Security Content rules...")
        splunk_count = SplunkLoaderService.load_splunk_rules(db)
        print(f"Loaded/Updated {splunk_count} Splunk rules.")

        # Load simulated dataset logs
        print("\n--- Seeding Network Flows & Host Events (CICIDS2017 & CERT) ---")
        counts = DatasetLoaderService.seed_datasets(db, count=100)
        print(f"Loaded {counts['network_flows']} network flow records.")
        print(f"Loaded {counts['host_events']} host event records.")

        print("\nSeeding completed successfully!")
    except Exception as e:
        print(f"\nError seeding data: {e}")
        sys.exit(1)
    finally:
        db.close()

if __name__ == "__main__":
    main()
