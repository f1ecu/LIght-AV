"""AI model loader for LightAV.

Supports ONNX Runtime, TensorFlow Lite (if available), and a Mock model fallback.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional, Protocol, Tuple

import numpy as np

try:  # Optional heavy dependency
    import onnxruntime as ort  # type: ignore
except Exception:  # pragma: no cover - optional
    ort = None  # type: ignore

try:  # Optional, may not be available in all environments
    from tflite_runtime.interpreter import Interpreter  # type: ignore
except Exception:  # pragma: no cover - optional
    Interpreter = None  # type: ignore


class BaseModel(Protocol):
    def predict_proba(self, features: np.ndarray) -> np.ndarray:
        """Return probabilities of the positive (malicious) class.

        features: shape (N, F)
        return: shape (N,) or (N, 1)
        """


@dataclass
class ONNXModel:
    session: "ort.InferenceSession"
    input_name: str
    output_index: int = 0

    def predict_proba(self, features: np.ndarray) -> np.ndarray:  # type: ignore[override]
        inputs = {self.input_name: features.astype(np.float32)}
        outputs = self.session.run(None, inputs)
        out = outputs[self.output_index]
        out = np.array(out)
        if out.ndim == 2 and out.shape[1] == 2:
            # Assume [p(benign), p(malicious)]
            return out[:, 1]
        return out.reshape(-1)


@dataclass
class TFLiteModel:
    interpreter: "Interpreter"

    def predict_proba(self, features: np.ndarray) -> np.ndarray:  # type: ignore[override]
        input_details = self.interpreter.get_input_details()
        output_details = self.interpreter.get_output_details()
        self.interpreter.resize_tensor_input(input_details[0]["index"], features.shape)
        self.interpreter.allocate_tensors()
        self.interpreter.set_tensor(input_details[0]["index"], features.astype(np.float32))
        self.interpreter.invoke()
        out = self.interpreter.get_tensor(output_details[0]["index"])  # type: ignore[index]
        out = np.array(out)
        if out.ndim == 2 and out.shape[1] == 2:
            return out[:, 1]
        return out.reshape(-1)


class MockModel:
    """Heuristic mock model for environments without real models.

    Produces a probability based on a few feature heuristics.
    """

    def predict_proba(self, features: np.ndarray) -> np.ndarray:  # type: ignore[override]
        # Expect features shape (N, F). Use a simple weighted combination.
        if features.ndim == 1:
            features = features.reshape(1, -1)
        size_log = features[:, 0] if features.shape[1] > 0 else 0.0
        entropy = features[:, 1] if features.shape[1] > 1 else 0.0
        entropy_head = features[:, 2] if features.shape[1] > 2 else 0.0
        entropy_tail = features[:, 3] if features.shape[1] > 3 else 0.0
        susp_kw = features[:, 6] if features.shape[1] > 6 else 0.0
        has_mz = features[:, 8] if features.shape[1] > 8 else 0.0
        has_elf = features[:, 9] if features.shape[1] > 9 else 0.0
        nonprint_ratio = features[:, 10] if features.shape[1] > 10 else 0.0
        script_score = features[:, 11] if features.shape[1] > 11 else 0.0

        linear = (
            0.10 * np.array(size_log)
            + 0.20 * np.array(entropy)
            + 0.05 * np.array(entropy_head)
            + 0.05 * np.array(entropy_tail)
            + 0.25 * np.array(susp_kw)
            + 0.10 * np.array(nonprint_ratio)
            + 0.15 * np.maximum(has_mz, has_elf)
            + 0.10 * np.array(script_score)
        )
        # Normalize and squash to (0,1)
        linear = np.nan_to_num(linear)
        proba = 1 / (1 + np.exp(-linear + 3.0))  # shift to reduce FPs
        return proba.reshape(-1)


def _find_first_existing(*paths: str) -> Optional[str]:
    for p in paths:
        if p and os.path.exists(p):
            return p
    return None


def load_model(
    model_dir: str = "models",
    prefer: Optional[str] = None,
) -> Tuple[BaseModel, str]:
    """Load an AI model with the best available backend.

    Returns a (model, backend_name) tuple. Backends: 'onnx', 'tflite', 'mock'.
    """
    prefer = (prefer or "").lower() or None

    # Try preferred backend first
    if prefer in {"onnx", "tflite"}:
        model, backend = _try_backend(model_dir, prefer)
        if model is not None:
            return model, backend

    # Fallback chain: ONNX -> TFLite -> Mock
    for backend in ("onnx", "tflite"):
        model, name = _try_backend(model_dir, backend)
        if model is not None:
            return model, name

    # Mock fallback
    return MockModel(), "mock"


def _try_backend(model_dir: str, backend: str) -> Tuple[Optional[BaseModel], str]:
    backend = backend.lower()
    if backend == "onnx":
        if ort is None:
            return None, backend
        onnx_path = _find_first_existing(
            os.path.join(model_dir, "lightav.onnx"),
            os.path.join(model_dir, "model.onnx"),
        )
        if not onnx_path:
            return None, backend
        sess = ort.InferenceSession(onnx_path, providers=["CPUExecutionProvider"])  # type: ignore[arg-type]
        input_name = sess.get_inputs()[0].name
        return ONNXModel(session=sess, input_name=input_name), "onnx"

    if backend == "tflite":
        if Interpreter is None:
            return None, backend
        tflite_path = _find_first_existing(
            os.path.join(model_dir, "lightav.tflite"),
            os.path.join(model_dir, "model.tflite"),
        )
        if not tflite_path:
            return None, backend
        interpreter = Interpreter(model_path=tflite_path)
        return TFLiteModel(interpreter=interpreter), "tflite"

    return None, backend
