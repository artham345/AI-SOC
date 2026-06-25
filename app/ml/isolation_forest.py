import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from typing import Dict, Any, Tuple

class IsolationForestModel:
    def __init__(self, model_dir: str = "models_cache"):
        self.model_dir = model_dir
        self.model_path = os.path.join(model_dir, "isolation_forest.joblib")
        self.model = None
        self.scaler = None
        
        os.makedirs(self.model_dir, exist_ok=True)

    def train(self, X_train: np.ndarray, contamination: float = 0.05) -> Dict[str, Any]:
        """
        Fits a StandardScaler and an IsolationForest on network feature vectors.
        """
        # Fit scaler
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X_train)
        
        # Fit Isolation Forest
        self.model = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X_scaled)
        
        # Save model and scaler
        joblib.dump({"model": self.model, "scaler": self.scaler}, self.model_path)
        
        return {
            "contamination": contamination,
            "features_scaled": X_train.shape[1],
            "samples": X_train.shape[0]
        }

    def load(self) -> bool:
        """
        Loads the model and scaler from disk.
        """
        if os.path.exists(self.model_path):
            try:
                artifacts = joblib.load(self.model_path)
                self.model = artifacts["model"]
                self.scaler = artifacts["scaler"]
                return True
            except Exception as e:
                print(f"Error loading Isolation Forest: {e}")
                return False
        return False

    def predict_anomaly_score(self, x: np.ndarray) -> Tuple[float, float]:
        """
        Returns the raw anomaly score and a normalized risk score [0, 100].
        x shape: (1, n_features)
        """
        if not self.model or not self.scaler:
            raise ValueError("Model not loaded or trained.")
            
        x_scaled = self.scaler.transform(x)
        
        # raw decision function score (outliers have negative values)
        # score_samples returns negative anomaly scores (lower means more anomalous)
        raw_score = float(self.model.score_samples(x_scaled)[0])
        
        # Normalize to 0-100 scale:
        # Typical scikit-learn isolation forest score_samples outputs:
        # Inliers range from -0.4 to -0.6
        # Outliers range from -0.65 to -0.85
        # Let's map this to [0, 100]:
        offset = -0.50
        if raw_score >= offset:
            risk_score = 0.0
        else:
            # -0.75 or below should map to 100
            diff = offset - raw_score # e.g. -0.50 - (-0.75) = 0.25
            risk_score = min(100.0, diff * 400.0) # 0.25 * 400 = 100.0
            
        return raw_score, risk_score
