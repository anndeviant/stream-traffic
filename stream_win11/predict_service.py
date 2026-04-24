from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

try:
    from artifact_loader import ArtifactBundle, load_artifacts
    from feature_extraction import FEATURE_COLUMNS, extract_feature_vector
except ModuleNotFoundError:
    from .artifact_loader import ArtifactBundle, load_artifacts
    from .feature_extraction import FEATURE_COLUMNS, extract_feature_vector


@dataclass
class PredictionResult:
    predicted_label: int
    predicted_category: str
    confidence: float
    feature_vector: dict[str, float]


class FlowPredictor:
    def __init__(self, base_dir: Path | None = None):
        self.base_dir = (
            base_dir if base_dir is not None else Path(__file__).resolve().parent
        )
        self.bundle: ArtifactBundle | None = None
        self.enabled = False
        self.error_message = ""

        try:
            self.bundle = load_artifacts(self.base_dir)
            self.enabled = True
        except Exception as exc:
            self.enabled = False
            self.error_message = str(exc)

    def _predict_raw(self, model: Any, x_scaled: np.ndarray) -> np.ndarray:
        prediction = model.predict(x_scaled)

        arr = np.asarray(prediction)
        if arr.ndim == 2:
            return arr[0]

        if arr.ndim == 1:
            # Binary classifiers sometimes return a single probability.
            if arr.size == 1:
                p1 = float(arr[0])
                p0 = max(0.0, 1.0 - p1)
                return np.asarray([p0, p1], dtype=float)
            return arr

        raise ValueError("Model output shape tidak didukung untuk inferensi")

    def predict_flow(self, flow_record: dict) -> PredictionResult | None:
        if not self.enabled or self.bundle is None:
            return None

        feature_map = extract_feature_vector(flow_record)
        row = [feature_map[col] for col in FEATURE_COLUMNS]
        frame = pd.DataFrame([row], columns=FEATURE_COLUMNS)

        x_scaled = self.bundle.scaler.transform(frame)
        probs = self._predict_raw(self.bundle.model, x_scaled)

        if probs.size == 0:
            raise ValueError("Output prediksi kosong")

        label_idx = int(np.argmax(probs))
        confidence = float(probs[label_idx])
        category = self.bundle.label_mapping.get(label_idx, "unknown")

        return PredictionResult(
            predicted_label=label_idx,
            predicted_category=category,
            confidence=confidence,
            feature_vector=feature_map,
        )
