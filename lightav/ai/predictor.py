"""Predictor and feature extraction for LightAV."""
from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass
from typing import List, Tuple

import numpy as np

from .model_loader import BaseModel


SUSPICIOUS_KEYWORDS = [
    b"powershell", b"wscript", b"cscript", b"cmd.exe", b"eval(", b"base64",
    b"CreateObject", b"VirtualAlloc", b"WriteProcessMemory", b"ShellExecute",
    b"MZ", b".text", b".data", b"/bin/sh", b"rm -rf", b"nc -e",
]

PRINTABLE_RE = re.compile(rb"[\x20-\x7E]")


@dataclass
class ModelPrediction:
    probability: float  # probability of malicious (0..1)
    backend: str


class FeatureExtractor:
    """Extract fixed-length, numeric features from files for model inference.

    Feature order (length 16):
      0 size_log10
      1 entropy_full
      2 entropy_head1k
      3 entropy_tail1k
      4 ratio_null_bytes
      5 ratio_high_bytes (>0xF0)
      6 suspicious_keyword_score (0..1)
      7 extension_hash_bucket (0..1)
      8 has_mz (0/1)
      9 has_elf (0/1)
      10 nonprintable_ratio (0..1)
      11 script_score (0..1) for script-like files
      12 ascii_print_ratio (0..1)
      13 unique_byte_ratio (0..1)
      14 mean_byte
      15 std_byte
    """

    @staticmethod
    def read_file_head_tail(file_path: str, max_bytes: int = 2 * 1024 * 1024) -> bytes:
        size = os.path.getsize(file_path)
        if max_bytes >= size:
            with open(file_path, "rb") as f:
                return f.read()
        head = min(max_bytes // 2, size)
        tail = min(max_bytes - head, size - head)
        with open(file_path, "rb") as f:
            head_bytes = f.read(head)
            if tail <= 0:
                return head_bytes
            f.seek(-tail, os.SEEK_END)
            tail_bytes = f.read(tail)
        return head_bytes + tail_bytes

    @staticmethod
    def shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).astype(np.float64)
        probs = counts / counts.sum() if counts.sum() > 0 else counts
        nz = probs[probs > 0]
        return float(-np.sum(nz * np.log2(nz)))

    @staticmethod
    def extract_features(file_path: str) -> np.ndarray:
        data = FeatureExtractor.read_file_head_tail(file_path)
        size = float(os.path.getsize(file_path))
        size_log10 = math.log10(size + 1.0)

        head = data[:1024]
        tail = data[-1024:] if len(data) > 1024 else data

        entropy_full = FeatureExtractor.shannon_entropy(data)
        entropy_head = FeatureExtractor.shannon_entropy(head)
        entropy_tail = FeatureExtractor.shannon_entropy(tail)

        arr = np.frombuffer(data, dtype=np.uint8)
        ratio_null = float((arr == 0).mean()) if arr.size else 0.0
        ratio_high = float((arr >= 0xF0).mean()) if arr.size else 0.0

        # Printable and non-printable byte ratios
        printable_count = len(PRINTABLE_RE.findall(data))
        ascii_print_ratio = float(printable_count / max(len(data), 1))
        nonprint_ratio = float((len(data) - printable_count) / max(len(data), 1))

        unique_byte_ratio = float(np.unique(arr).size / 256.0) if arr.size else 0.0
        mean_byte = float(arr.mean()) if arr.size else 0.0
        std_byte = float(arr.std()) if arr.size else 0.0

        has_mz = 1.0 if data[:2] == b"MZ" else 0.0
        has_elf = 1.0 if data[:4] == b"\x7fELF" else 0.0

        susp_hits = sum(1 for k in SUSPICIOUS_KEYWORDS if k in data)
        suspicious_keyword_score = min(susp_hits / 8.0, 1.0)

        # Simple script detection by extension and shebang
        _, ext = os.path.splitext(file_path.lower())
        script_exts = {".js", ".vbs", ".ps1", ".sh", ".py", ".bat"}
        is_script = 1.0 if (ext in script_exts or data.startswith(b"#!")) else 0.0

        # Hash extension into [0,1]
        ext_hash = (abs(hash(ext)) % 1000) / 1000.0 if ext else 0.0

        features = np.array(
            [
                size_log10,
                entropy_full,
                entropy_head,
                entropy_tail,
                ratio_null,
                ratio_high,
                suspicious_keyword_score,
                ext_hash,
                has_mz,
                has_elf,
                nonprint_ratio,
                is_script,
                ascii_print_ratio,
                unique_byte_ratio,
                mean_byte / 255.0,
                std_byte / 128.0,
            ],
            dtype=np.float32,
        )
        return features


class Predictor:
    """Predictor wrapper that extracts features and queries the model."""

    def __init__(self, model: BaseModel, backend: str) -> None:
        self._model = model
        self._backend = backend

    @property
    def backend(self) -> str:
        return self._backend

    def predict_file(self, file_path: str) -> ModelPrediction:
        feats = FeatureExtractor.extract_features(file_path).reshape(1, -1)
        proba = float(self._model.predict_proba(feats)[0])
        proba = max(0.0, min(1.0, proba))
        return ModelPrediction(probability=proba, backend=self._backend)
