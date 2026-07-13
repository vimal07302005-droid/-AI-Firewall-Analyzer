import pandas as pd
import joblib
import os
import sys
import numpy as np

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
        and returns the dataframe with added 'Risk Level', 'Attack Type', and 'Confidence Score' columns.
        """
        if self.model is None:
            df['Risk Level'] = 'Unknown'
            df['Attack Type'] = 'Unknown'
            df['Confidence Score'] = 0.0
            return df
            
        # Keep original to return later
        original_df = df.copy()
        
        # Clean
        df = clean_firewall_data(df)
        
        protocol_encoder = self.encoders['protocol']
        action_encoder = self.encoders['action']
        target_encoder = self.encoders['target']
        
        def safe_encode(val, encoder):
            if val in encoder.classes_:
                return encoder.transform([val])[0]
            else:
                return 0 # Default fallback
                
        df['Protocol_Encoded'] = df['Protocol'].apply(lambda x: safe_encode(x, protocol_encoder))
        df['Action_Encoded'] = df['Action'].apply(lambda x: safe_encode(x, action_encoder))
        
        feature_cols = ['Source Port', 'Destination Port', 'Protocol_Encoded', 'Action_Encoded']
        
        # If columns are missing, return unknown
        for col in feature_cols:
            if col not in df.columns:
                original_df['Risk Level'] = 'Error'
                original_df['Attack Type'] = 'Error'
                original_df['Confidence Score'] = 0.0
                return original_df
                
        X = df[feature_cols]
        X_scaled = self.scaler.transform(X)
        
        # Predict attack type encoded values
        predictions_encoded = self.model.predict(X_scaled)
        probabilities = self.model.predict_proba(X_scaled)
        
        # Map back to string labels
        predictions_labels = target_encoder.inverse_transform(predictions_encoded)
        
        risk_levels = []
        confidence_scores = []
        
        for i, label in enumerate(predictions_labels):
            confidence = np.max(probabilities[i]) * 100
            confidence_scores.append(round(confidence, 2))
            
            if label == 'Normal':
                risk_levels.append('Low')
            elif label == 'Port Scan':
                risk_levels.append('Medium')
            else:
                # DDoS, Brute Force, SQL Injection
                risk_levels.append('High')
                    
        original_df['Attack Type'] = predictions_labels
        original_df['Risk Level'] = risk_levels
        original_df['Confidence Score'] = confidence_scores
        
        return original_df
