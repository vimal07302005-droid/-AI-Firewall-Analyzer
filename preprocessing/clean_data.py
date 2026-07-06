import pandas as pd

def clean_firewall_data(df):
    """
    Cleans the firewall logs dataframe.
    - Drops missing values
    - Converts timestamp to datetime
    """
    # Drop rows with any missing data
    df = df.dropna()
    
    # Convert Timestamp to datetime objects
    if 'Timestamp' in df.columns:
        df['Timestamp'] = pd.to_datetime(df['Timestamp'])
        
    return df
