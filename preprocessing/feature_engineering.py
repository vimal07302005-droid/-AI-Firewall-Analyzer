import pandas as pd
from sklearn.preprocessing import LabelEncoder

def engineer_features(df):
    """
    Transforms raw firewall data into numerical features suitable for ML.
    Returns the feature matrix X, target array y (if available), and fitted LabelEncoders.
    """
    features = df.copy()
    
    # Label encode categorical columns
    le_protocol = LabelEncoder()
    le_action = LabelEncoder()
    le_target = LabelEncoder()
    
    if 'Protocol' in features.columns:
        features['Protocol_Encoded'] = le_protocol.fit_transform(features['Protocol'])
    
    if 'Action' in features.columns:
        features['Action_Encoded'] = le_action.fit_transform(features['Action'])
        
    feature_cols = ['Source Port', 'Destination Port', 'Protocol_Encoded', 'Action_Encoded']
    X = features[feature_cols]
    
    y = None
    if 'Target_Attack_Type' in features.columns:
        y = le_target.fit_transform(features['Target_Attack_Type'])
    
    return X, y, le_protocol, le_action, le_target
