"""
LightAV AI Predictor
Classifies files as malicious or safe using loaded ML models.
"""

import os
import math
from pathlib import Path
from typing import Tuple, Dict, List
import numpy as np
from collections import Counter


class MalwarePredictor:
    """
    Uses AI models to classify files as malicious or safe.
    Extracts features and performs inference.
    """
    
    def __init__(self, model_loader):
        """
        Initialize the predictor.
        
        Args:
            model_loader: ModelLoader instance with loaded model
        """
        self.model_loader = model_loader
    
    def extract_features(self, file_path: str) -> np.ndarray:
        """
        Extract features from a file for ML model input.
        
        Features include:
        - Entropy
        - File size
        - Byte distribution statistics
        - Header analysis
        
        Args:
            file_path: Path to the file
            
        Returns:
            Feature vector as numpy array
        """
        try:
            with open(file_path, 'rb') as f:
                data = f.read(min(100000, os.path.getsize(file_path)))  # Max 100KB
            
            if len(data) == 0:
                return np.zeros(10)
            
            # Feature 1: Entropy
            entropy = self._calculate_entropy(data)
            
            # Feature 2: File size (normalized)
            file_size = os.path.getsize(file_path)
            size_normalized = math.log10(file_size + 1)
            
            # Feature 3-4: Byte value statistics
            byte_mean = np.mean([b for b in data])
            byte_std = np.std([b for b in data])
            
            # Feature 5: Printable character ratio
            printable_ratio = sum(1 for b in data if 32 <= b <= 126) / len(data)
            
            # Feature 6: Null byte ratio
            null_ratio = sum(1 for b in data if b == 0) / len(data)
            
            # Feature 7-8: High byte ratio (>127)
            high_byte_ratio = sum(1 for b in data if b > 127) / len(data)
            
            # Feature 9: Longest sequence of same byte
            longest_seq = self._longest_sequence(data)
            
            # Feature 10: Extension-based feature
            ext_feature = self._get_extension_feature(file_path)
            
            features = np.array([
                entropy,
                size_normalized,
                byte_mean,
                byte_std,
                printable_ratio,
                null_ratio,
                high_byte_ratio,
                longest_seq,
                ext_feature,
                0.0  # Placeholder for additional feature
            ])
            
            return features
            
        except Exception as e:
            print(f"Error extracting features from {file_path}: {e}")
            return np.zeros(10)
    
    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """
        Calculate Shannon entropy of data.
        
        Args:
            data: Byte data
            
        Returns:
            Entropy value (0-8)
        """
        if len(data) == 0:
            return 0.0
        
        # Count byte frequencies
        counter = Counter(data)
        length = len(data)
        
        # Calculate entropy
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    @staticmethod
    def _longest_sequence(data: bytes) -> float:
        """
        Find longest sequence of repeated bytes.
        
        Args:
            data: Byte data
            
        Returns:
            Normalized longest sequence length
        """
        if len(data) == 0:
            return 0.0
        
        max_seq = 1
        current_seq = 1
        
        for i in range(1, min(len(data), 10000)):  # Limit for performance
            if data[i] == data[i-1]:
                current_seq += 1
                max_seq = max(max_seq, current_seq)
            else:
                current_seq = 1
        
        return min(max_seq / 100.0, 1.0)  # Normalize
    
    @staticmethod
    def _get_extension_feature(file_path: str) -> float:
        """
        Get feature value based on file extension.
        
        Args:
            file_path: Path to file
            
        Returns:
            Extension feature value
        """
        ext = Path(file_path).suffix.lower()
        
        # Executable extensions (higher risk)
        executable_exts = {'.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs', 
                          '.js', '.jar', '.sh', '.bin'}
        if ext in executable_exts:
            return 0.8
        
        # Script extensions (medium risk)
        script_exts = {'.py', '.pl', '.rb', '.ps1', '.vb'}
        if ext in script_exts:
            return 0.5
        
        # Document extensions (lower risk)
        doc_exts = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'}
        if ext in doc_exts:
            return 0.3
        
        # Archive extensions
        archive_exts = {'.zip', '.rar', '.7z', '.tar', '.gz'}
        if ext in archive_exts:
            return 0.4
        
        # Safe extensions
        return 0.1
    
    def predict(self, file_path: str) -> Tuple[bool, float]:
        """
        Predict if a file is malicious.
        
        Args:
            file_path: Path to the file
            
        Returns:
            Tuple of (is_malicious, confidence)
        """
        if not self.model_loader.is_loaded():
            # Fallback to heuristic-based detection
            return self._heuristic_detection(file_path)
        
        # Extract features
        features = self.extract_features(file_path)
        features_2d = features.reshape(1, -1)
        
        model_type = self.model_loader.model_type
        
        try:
            if model_type == "onnx":
                # ONNX Runtime prediction
                input_name = self.model_loader.model.get_inputs()[0].name
                output = self.model_loader.model.run(None, {input_name: features_2d.astype(np.float32)})
                prediction = output[0][0]
                confidence = output[1][0][1] if len(output) > 1 else 0.5
                
            elif model_type == "tflite":
                # TFLite prediction
                input_details = self.model_loader.model.get_input_details()
                output_details = self.model_loader.model.get_output_details()
                self.model_loader.model.set_tensor(input_details[0]['index'], features_2d.astype(np.float32))
                self.model_loader.model.invoke()
                output = self.model_loader.model.get_tensor(output_details[0]['index'])
                prediction = output[0][0]
                confidence = abs(prediction)
                
            elif model_type == "sklearn":
                # Scikit-learn prediction
                prediction = self.model_loader.model.predict(features_2d)[0]
                if hasattr(self.model_loader.model, 'predict_proba'):
                    proba = self.model_loader.model.predict_proba(features_2d)[0]
                    confidence = proba[1]  # Probability of malicious class
                else:
                    confidence = 0.7 if prediction == 1 else 0.3
                    
            elif model_type == "lightgbm":
                # LightGBM prediction
                prediction = self.model_loader.model.predict(features_2d)[0]
                confidence = abs(prediction)
                prediction = 1 if prediction > 0.5 else 0
                
            elif model_type == "mock":
                # Mock model prediction
                proba = self.model_loader.model.predict_proba(features_2d)[0]
                prediction = 1 if proba[1] > 0.5 else 0
                confidence = proba[1]
            
            else:
                return self._heuristic_detection(file_path)
            
            is_malicious = bool(prediction)
            confidence = float(confidence)
            
            # Ensure confidence is in valid range
            confidence = max(0.0, min(1.0, confidence))
            
            return is_malicious, confidence
            
        except Exception as e:
            print(f"Error during prediction: {e}")
            return self._heuristic_detection(file_path)
    
    def _heuristic_detection(self, file_path: str) -> Tuple[bool, float]:
        """
        Fallback heuristic-based detection when no model is available.
        
        Args:
            file_path: Path to file
            
        Returns:
            Tuple of (is_malicious, confidence)
        """
        features = self.extract_features(file_path)
        
        # Simple heuristic rules
        entropy = features[0]
        ext_feature = features[8]
        
        # High entropy + executable extension = suspicious
        if entropy > 7.5 and ext_feature > 0.5:
            return True, 0.75
        
        # Very high entropy
        if entropy > 7.8:
            return True, 0.65
        
        # Executable with medium-high entropy
        if ext_feature > 0.7 and entropy > 7.0:
            return True, 0.60
        
        # Default: safe
        return False, 0.85
    
    def batch_predict(self, file_paths: List[str]) -> List[Tuple[bool, float]]:
        """
        Predict multiple files.
        
        Args:
            file_paths: List of file paths
            
        Returns:
            List of (is_malicious, confidence) tuples
        """
        return [self.predict(fp) for fp in file_paths]
