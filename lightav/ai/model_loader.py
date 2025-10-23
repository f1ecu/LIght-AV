"""
LightAV AI Model Loader
Loads pretrained ML models (LightGBM, RandomForest, LSTM) with ONNX/TFLite support.
"""

import os
from pathlib import Path
from typing import Optional, Any, Dict
import pickle
import numpy as np


class ModelLoader:
    """
    Loads and manages AI models for malware detection.
    Supports ONNX Runtime, TensorFlow Lite, and scikit-learn models.
    """
    
    def __init__(self, model_dir: str = "lightav/models"):
        """
        Initialize the model loader.
        
        Args:
            model_dir: Directory containing model files
        """
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.model: Optional[Any] = None
        self.model_type: Optional[str] = None
        self.runtime: Optional[Any] = None
        
    def load_onnx_model(self, model_path: str) -> bool:
        """
        Load an ONNX model using ONNX Runtime.
        
        Args:
            model_path: Path to ONNX model file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            import onnxruntime as ort
            self.runtime = ort.InferenceSession(model_path)
            self.model_type = "onnx"
            self.model = self.runtime
            return True
        except ImportError:
            print("ONNX Runtime not available. Install with: pip install onnxruntime")
            return False
        except Exception as e:
            print(f"Error loading ONNX model: {e}")
            return False
    
    def load_tflite_model(self, model_path: str) -> bool:
        """
        Load a TensorFlow Lite model.
        
        Args:
            model_path: Path to TFLite model file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            import tensorflow as tf
            self.model = tf.lite.Interpreter(model_path=model_path)
            self.model.allocate_tensors()
            self.model_type = "tflite"
            return True
        except ImportError:
            print("TensorFlow Lite not available. Install with: pip install tensorflow")
            return False
        except Exception as e:
            print(f"Error loading TFLite model: {e}")
            return False
    
    def load_sklearn_model(self, model_path: str) -> bool:
        """
        Load a scikit-learn model (RandomForest, etc).
        
        Args:
            model_path: Path to pickle file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            with open(model_path, 'rb') as f:
                self.model = pickle.load(f)
            self.model_type = "sklearn"
            return True
        except Exception as e:
            print(f"Error loading sklearn model: {e}")
            return False
    
    def load_lightgbm_model(self, model_path: str) -> bool:
        """
        Load a LightGBM model.
        
        Args:
            model_path: Path to LightGBM model file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            import lightgbm as lgb
            self.model = lgb.Booster(model_file=model_path)
            self.model_type = "lightgbm"
            return True
        except ImportError:
            print("LightGBM not available. Install with: pip install lightgbm")
            return False
        except Exception as e:
            print(f"Error loading LightGBM model: {e}")
            return False
    
    def auto_load_model(self) -> bool:
        """
        Automatically detect and load available model.
        
        Returns:
            True if a model was loaded, False otherwise
        """
        # Search for model files
        for model_file in self.model_dir.glob("*"):
            ext = model_file.suffix.lower()
            
            if ext == ".onnx":
                if self.load_onnx_model(str(model_file)):
                    print(f"Loaded ONNX model: {model_file.name}")
                    return True
            elif ext == ".tflite":
                if self.load_tflite_model(str(model_file)):
                    print(f"Loaded TFLite model: {model_file.name}")
                    return True
            elif ext == ".pkl" or ext == ".pickle":
                if self.load_sklearn_model(str(model_file)):
                    print(f"Loaded sklearn model: {model_file.name}")
                    return True
            elif ext == ".txt" or ext == ".model":
                if self.load_lightgbm_model(str(model_file)):
                    print(f"Loaded LightGBM model: {model_file.name}")
                    return True
        
        return False
    
    def create_mock_model(self) -> None:
        """
        Create a mock model for demonstration purposes.
        This model uses simple heuristics for detection.
        """
        class MockModel:
            """Mock ML model using simple heuristics."""
            
            @staticmethod
            def predict(features: np.ndarray) -> np.ndarray:
                """
                Mock prediction based on simple heuristics.
                
                Args:
                    features: Feature vector
                    
                Returns:
                    Predictions (0=safe, 1=malicious)
                """
                # Simple heuristic: if entropy > 7.5, likely compressed/encrypted
                predictions = []
                for feature_vec in features:
                    if len(feature_vec) > 0:
                        # Use first feature as entropy proxy
                        entropy = feature_vec[0] if feature_vec[0] <= 8 else 0
                        # Higher entropy -> more suspicious
                        is_malicious = 1 if entropy > 7.5 else 0
                        predictions.append(is_malicious)
                    else:
                        predictions.append(0)
                return np.array(predictions)
            
            @staticmethod
            def predict_proba(features: np.ndarray) -> np.ndarray:
                """
                Mock probability prediction.
                
                Args:
                    features: Feature vector
                    
                Returns:
                    Probability matrix [[prob_safe, prob_malicious], ...]
                """
                predictions = MockModel.predict(features)
                probas = []
                for pred in predictions:
                    if pred == 1:
                        probas.append([0.2, 0.8])  # 80% confidence malicious
                    else:
                        probas.append([0.9, 0.1])  # 90% confidence safe
                return np.array(probas)
        
        self.model = MockModel()
        self.model_type = "mock"
        print("Created mock model for demonstration")
    
    def get_model_info(self) -> Dict[str, Any]:
        """
        Get information about the loaded model.
        
        Returns:
            Dictionary with model information
        """
        return {
            'type': self.model_type,
            'loaded': self.model is not None,
            'model_dir': str(self.model_dir)
        }
    
    def is_loaded(self) -> bool:
        """Check if a model is loaded."""
        return self.model is not None
