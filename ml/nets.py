"""Réseaux PyTorch partagés par l'entraînement classique et l'apprentissage fédéré."""
from __future__ import annotations

import torch
from torch import nn


class AutoEncoder(nn.Module):
    """30 -> 16 -> 8 -> 16 -> 30, ReLU, perte MSE (cahier des charges, section 8).

    La couche de sortie est linéaire : les features standardisées sont négatives
    pour moitié environ, une ReLU finale ne pourrait pas les reconstruire.
    """

    def __init__(self, n_features: int):
        super().__init__()
        self.encoder = nn.Sequential(nn.Linear(n_features, 16), nn.ReLU(), nn.Linear(16, 8), nn.ReLU())
        self.decoder = nn.Sequential(nn.Linear(8, 16), nn.ReLU(), nn.Linear(16, n_features))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class MLP(nn.Module):
    """Référence de comparaison pour le classifieur (section 8)."""

    def __init__(self, n_features: int, n_classes: int):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(n_features, 64), nn.ReLU(), nn.Dropout(0.1),
            nn.Linear(64, 32), nn.ReLU(),
            nn.Linear(32, n_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def reconstruction_error(model: nn.Module, x, batch: int = 8192):
    """Erreur quadratique moyenne par ligne, en numpy."""
    import numpy as np

    model.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(x), batch):
            chunk = torch.as_tensor(x[i : i + batch])
            out.append(((model(chunk) - chunk) ** 2).mean(dim=1).numpy())
    return np.concatenate(out) if out else np.zeros(0, dtype=np.float32)
