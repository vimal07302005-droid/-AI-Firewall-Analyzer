import pandas as pd
import joblib
import os
import sys

# Ensure we can import from preprocessing
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from preprocessing.clean_data import clean_firewall_data

class ThreatPredictor:
    def __init__(self, model_dir='model'):
        # Load the saved model, scaler, and encoders
        try:
            self.model = joblib.load(os.path.join(model_dir, 'model.pkl'))
            self.scaler = joblib.load(os.path.join(model_dir, 'scaler.pkl'))
            self.encoders = joblib.load(os.path.join(model_dir, 'encoders.pkl'))
        except FileNotFoundError:
            print("Warning: Model files not found. Ensure train_model.py has been run.")
            self.model = None

    def predict(self, df):
        """
        Takes a dataframe of raw firewall logs, processes them, 
        and returns the dataframe with an added 'Risk Level' column.
        """
        if self.model is None:
            df['Risk Level'] = 'Unknown'
            return df
            
        # Keep original to return later
        original_df = df.copy()
        
        # Clean
        df = clean_firewall_data(df)
        
        # Engineer features manually since we need to handle unseen labels safely
        # If a protocol wasn't seen during training, we default to 0
        protocol_encoder = self.encoders['protocol']
        
        def safe_encode(val, encoder):
            if val in encoder.classes_:
                return encoder.transform([val])[0]
            else:
                return 0 # Default fallback
                
        df['Protocol_Encoded'] = df['Protocol'].apply(lambda x: safe_encode(x, protocol_encoder))
        
        feature_cols = ['Source Port', 'Destination Port', 'Protocol_Encoded']
        
        # If columns are missing, return unknown
        for col in feature_cols:
            if col not in df.columns:
                original_df['Risk Level'] = 'Error'
                return original_df
                
        X = df[feature_cols]
        X_scaled = self.scaler.transform(X)
        
        # Predict (-1 is anomaly, 1 is normal)
        predictions = self.model.predict(X_scaled)
        anomaly_scores = self.model.score_samples(X_scaled)
        
        risk_levels = []
        for pred, score in zip(predictions, anomaly_scores):
            if pred == 1:
                risk_levels.append('Low')
            else:
                # If it's an anomaly, determine severity based on score
                # The lower the score, the more abnormal
                if score < -0.6:
                    risk_levels.append('High')
                else:
                    risk_levels.append('Medium')
                    
        original_df['Risk Level'] = risk_levels
        return original_df
