import sys
import os

# Append the project root directory to the python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import engine, Base
# Import models to ensure they register on Base.metadata
from app.models.logs import NetworkFlow, HostEvent
from app.models.intel import MitreAttack, CisaKev, SigmaRule
from app.models.alerts import Alert
from app.models.detection_status import DetectionStatus

def init_db():
    print("Connecting to database to initialize tables...")
    try:
        Base.metadata.create_all(bind=engine)
        print("Database tables initialized successfully!")
    except Exception as e:
        print(f"Error initializing database: {e}")
        sys.exit(1)

if __name__ == "__main__":
    init_db()
