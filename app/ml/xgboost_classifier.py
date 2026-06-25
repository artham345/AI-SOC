import os
import joblib
import numpy as np
from xgboost import XGBClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from typing import Dict, Any, Tuple, List

class XGBoostClassifierModel:
    def __init__(self, model_dir: str = "models_cache"):
        self.model_dir = model_dir
        self.model_path = os.path.join(model_dir, "xgboost_classifier.joblib")
        self.model = None
        self.scaler = None
        self.encoder = None
        
        os.makedirs(self.model_dir, exist_ok=True)

    def train(self, X_train: np.ndarray, y_train: List[str]) -> Dict[str, Any]:
        """
        Trains a StandardScaler, LabelEncoder, and XGBClassifier on network flow datasets.
        """
        # Fit scaler
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X_train)
        
        # Fit encoder
        self.encoder = LabelEncoder()
        y_encoded = self.encoder.fit_transform(y_train)
        
        # Train XGBoost
        num_classes = len(self.encoder.classes_)
        objective = "binary:logistic" if num_classes <= 2 else "multi:softprob"
        
        self.model = XGBClassifier(
            n_estimators=50,
            max_depth=4,
            learning_rate=0.1,
            objective=objective,
            eval_metric="logloss",
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X_scaled, y_encoded)
        
        # Save artifacts
        joblib.dump({
            "model": self.model,
            "scaler": self.scaler,
            "encoder": self.encoder
        }, self.model_path)
        
        # Evaluate self-training accuracy as a sanity metric
        y_pred = self.model.predict(X_scaled)
        accuracy = float(np.mean(y_pred == y_encoded))
        
        return {
            "classes": [str(c) for c in self.encoder.classes_],
            "samples": X_train.shape[0],
            "train_accuracy": accuracy
        }

    def load(self) -> bool:
        """
        Loads the model, scaler, and label encoder from disk.
        """
        if os.path.exists(self.model_path):
            try:
                artifacts = joblib.load(self.model_path)
                self.model = artifacts["model"]
                self.scaler = artifacts["scaler"]
                self.encoder = artifacts["encoder"]
                return True
            except Exception as e:
                print(f"Error loading XGBoost classifier: {e}")
                return False
        return False

    def predict_attack_type(self, x: np.ndarray) -> Tuple[str, float, float]:
        """
        Predicts the class label, its probability, and a risk score [0, 100].
        x shape: (1, n_features)
        """
        if not self.model or not self.scaler or not self.encoder:
            raise ValueError("Model not loaded or trained.")
            
        x_scaled = self.scaler.transform(x)
        
        # Get probability distributions
        probs = self.model.predict_proba(x_scaled)[0]
        pred_idx = int(np.argmax(probs))
        pred_prob = float(probs[pred_idx])
        pred_label = str(self.encoder.classes_[pred_idx])
        
        # Risk Score Calculation
        if pred_label == "BENIGN":
            # Risk is 1 - BENIGN probability. So if BENIGN probability is 99%, risk is 1%.
            # If BENIGN probability drops to 40%, risk is 60%.
            risk_score = (1.0 - pred_prob) * 100.0
        else:
            # If classified as an attack, risk is the probability of that attack * 100
            risk_score = pred_prob * 100.0
            
        return pred_label, pred_prob, float(risk_score)
