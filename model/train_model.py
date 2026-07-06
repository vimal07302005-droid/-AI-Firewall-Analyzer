import pandas as pd
import joblib
import os
import sys
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# Add parent directory to path to import local modules
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from preprocessing.clean_data import clean_firewall_data
from preprocessing.feature_engineering import engineer_features

def train_and_save_model(dataset_path='../dataset/firewall_logs.csv', model_dir='.'):
    """
    Trains an Isolation Forest anomaly detection model and saves it.
    """
    print(f"Loading data from {dataset_path}...")
    try:
        df = pd.read_csv(dataset_path)
    except FileNotFoundError:
        print(f"Error: Dataset not found at {dataset_path}. Please run dataset_generator.py first.")
        return

    print("Cleaning data...")
    df = clean_firewall_data(df)
    
    print("Engineering features...")
    X, le_protocol, le_action = engineer_features(df)
    
    print("Scaling features...")
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    print("Training Isolation Forest model...")
    # contamination=0.1 means we expect roughly 10% of our data to be anomalous (attacks)
    model = IsolationForest(n_estimators=100, contamination=0.1, random_state=42)
    model.fit(X_scaled)
    
    # Ensure model directory exists
    os.makedirs(model_dir, exist_ok=True)
    
    # Save the model and scaler
    model_path = os.path.join(model_dir, 'model.pkl')
    scaler_path = os.path.join(model_dir, 'scaler.pkl')
    encoders_path = os.path.join(model_dir, 'encoders.pkl')
    
    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)
    joblib.dump({'protocol': le_protocol, 'action': le_action}, encoders_path)
    
    print(f"Model saved successfully to {model_path}")
    print(f"Scaler saved successfully to {scaler_path}")
    print(f"Encoders saved successfully to {encoders_path}")

if __name__ == "__main__":
    # Resolve paths correctly when run from the model directory
    script_dir = os.path.dirname(__file__)
    dataset_file = os.path.join(script_dir, '..', 'dataset', 'firewall_logs.csv')
    train_and_save_model(dataset_path=dataset_file, model_dir=script_dir)
