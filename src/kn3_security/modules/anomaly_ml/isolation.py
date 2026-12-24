"""Deteccion de anomalias con Isolation Forest opcional y respaldo Z-score en stdlib."""

from __future__ import annotations

from statistics import mean, pstdev


class AnomalyScorer:
    """Usa IsolationForest (scikit-learn) si esta disponible o Z-score multivariable basico."""

    def __init__(self, contamination: float = 0.05) -> None:
        self.contamination = max(0.01, min(float(contamination), 0.25))
        self._model = None
        self._baseline_means: list[float] = []
        self._baseline_stds: list[float] = []
        self._backend = "zscore"

    @property
    def backend(self) -> str:
        return self._backend

    def fit(self, samples: list[list[float]]) -> None:
        if len(samples) < 5:
            raise ValueError("Se requieren al menos 5 muestras para ajustar la linea base.")
        dims = len(samples[0])
        if dims == 0 or any(len(row) != dims for row in samples):
            raise ValueError("Todas las muestras deben tener la misma dimension no vacia.")

        try:
            from sklearn.ensemble import IsolationForest  # type: ignore[import-not-found]
        except ImportError:
            self._backend = "zscore"
            self._baseline_means = [mean(row[i] for row in samples) for i in range(dims)]
            self._baseline_stds = [pstdev(row[i] for row in samples) for i in range(dims)]
            return

        self._backend = "isolation_forest"
        self._model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
        )
        self._model.fit(samples)

    def predict_is_anomaly(self, vector: list[float]) -> tuple[bool, float]:
        """Devuelve (es_anomalia, puntaje_anomalia_mayor_es_mas_raro)."""
        if self._backend == "isolation_forest" and self._model is not None:
            pred = int(self._model.predict([vector])[0])
            raw_score = float(self._model.decision_function([vector])[0])
            return pred == -1, round(-raw_score, 4)

        if not self._baseline_means:
            raise RuntimeError("Debe llamar a fit() antes de evaluar nuevas muestras.")

        max_z = 0.0
        for val, avg, std in zip(vector, self._baseline_means, self._baseline_stds):
            if std > 0:
                z = abs(val - avg) / std
                max_z = max(max_z, z)
        return max_z >= 3.0, round(max_z, 4)
