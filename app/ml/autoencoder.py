import torch
import torch.nn as nn
import torch.optim as optim
import numpy as np
import os
from typing import Dict, Any, Tuple

class AutoencoderNet(nn.Module):
    def __init__(self, input_dim: int = 10):
        super(AutoencoderNet, self).__init__()
        
        # Encoder: 10 -> 6 -> 3
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 6),
            nn.ReLU(),
            nn.Linear(6, 3),
            nn.ReLU()
        )
        
        # Decoder: 3 -> 6 -> 10
        self.decoder = nn.Sequential(
            nn.Linear(3, 6),
            nn.ReLU(),
            nn.Linear(6, input_dim),
            nn.Sigmoid() # Bounds reconstructed outputs between 0 and 1
        )

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded

class AutoencoderModel:
    def __init__(self, input_dim: int = 10, model_dir: str = "models_cache"):
        self.input_dim = input_dim
        self.model_dir = model_dir
        self.model_path = os.path.join(model_dir, "autoencoder.pth")
        self.model = AutoencoderNet(input_dim)
        
        # Create models_cache directory if it doesn't exist
        os.makedirs(self.model_dir, exist_ok=True)

    def train(self, X_train: np.ndarray, epochs: int = 30, batch_size: int = 8, lr: float = 0.01) -> Dict[str, Any]:
        """
        Trains the Autoencoder on the provided feature matrix.
        """
        self.model.train()
        criterion = nn.MSELoss()
        optimizer = optim.Adam(self.model.parameters(), lr=lr)
        
        # Convert to torch tensor
        inputs = torch.tensor(X_train, dtype=torch.float32)
        dataset_size = len(X_train)
        
        losses = []
        for epoch in range(epochs):
            # Shuffle inputs
            permutation = torch.randperm(inputs.size()[0])
            epoch_loss = 0.0
            
            for i in range(0, dataset_size, batch_size):
                indices = permutation[i:i+batch_size]
                batch_x = inputs[indices]
                
                # Forward pass
                outputs = self.model(batch_x)
                loss = criterion(outputs, batch_x)
                
                # Backward pass
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()
                
                epoch_loss += loss.item() * len(batch_x)
                
            epoch_loss /= dataset_size
            losses.append(epoch_loss)
            
        # Save model state
        torch.save(self.model.state_dict(), self.model_path)
        
        return {
            "epochs": epochs,
            "final_loss": float(losses[-1]),
            "loss_history": [float(l) for l in losses]
        }

    def load(self) -> bool:
        """
        Loads the model weights if they exist.
        """
        if os.path.exists(self.model_path):
            try:
                self.model.load_state_dict(torch.load(self.model_path))
                self.model.eval()
                return True
            except Exception as e:
                print(f"Error loading Autoencoder weights: {e}")
                return False
        return False

    def predict_anomaly_score(self, x: np.ndarray) -> Tuple[float, float]:
        """
        Returns the reconstruction error (MSE) and a normalized risk score [0, 100].
        x shape: (1, input_dim)
        """
        self.model.eval()
        with torch.no_grad():
            tensor_x = torch.tensor(x, dtype=torch.float32)
            reconstructed = self.model(tensor_x)
            
            # Compute MSE
            mse = torch.mean((tensor_x - reconstructed) ** 2).item()
            
            # Map reconstruction error to 0-100 risk score
            # A threshold of ~0.05 is standard. Scale it:
            risk_score = min(100.0, mse * 500.0) # e.g. MSE of 0.20 maps to 100
            
            return float(mse), float(risk_score)
