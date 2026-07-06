import pandas as pd
from sklearn.preprocessing import LabelEncoder

def engineer_features(df):
    """
    Transforms raw firewall data into numerical features suitable for ML.
    Returns the feature matrix X and a fitted LabelEncoder for Protocol and Action if needed.
    """
    features = df.copy()
    
    # Label encode categorical columns
    le_protocol = LabelEncoder()
    le_action = LabelEncoder()
    
    if 'Protocol' in features.columns:
        features['Protocol_Encoded'] = le_protocol.fit_transform(features['Protocol'])
    
    if 'Action' in features.columns:
        features['Action_Encoded'] = le_action.fit_transform(features['Action'])
        
    # We will only use Port numbers and encoded protocols for anomaly detection
    # IP addresses are dropped for the model training to avoid overfitting, but we use ports and protocol
    
    feature_cols = ['Source Port', 'Destination Port', 'Protocol_Encoded']
    
    X = features[feature_cols]
    
    return X, le_protocol, le_action
