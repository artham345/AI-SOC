import sys
import os
import json

# Append the project root directory to the python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import SessionLocal
from app.ml.pipeline import DetectionPipeline

def main():
    print("Initializing Model Training Pipeline...")
    db = SessionLocal()
    try:
        results = DetectionPipeline.train_all_models(db)
        print("\n=== Training Completed ===")
        print(json.dumps(results, indent=2))
    except Exception as e:
        print(f"Error during training: {e}")
        sys.exit(1)
    finally:
        db.close()

if __name__ == "__main__":
    main()
