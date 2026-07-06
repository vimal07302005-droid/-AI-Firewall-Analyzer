import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import json

def generate_dashboard_charts(df):
    """
    Takes a DataFrame of firewall logs and generates Plotly charts as JSON.
    """
    if df.empty:
        return None, None
        
    charts = {}
    
    # 1. Traffic Overview (Allowed vs Blocked)
    action_counts = df['action'].value_counts().reset_index()
    action_counts.columns = ['Action', 'Count']
    fig_action = px.pie(action_counts, values='Count', names='Action', 
                        title='Allowed vs Blocked Traffic',
                        color='Action',
                        color_discrete_map={'Allow':'#198754', 'Drop':'#dc3545', 'Deny': '#dc3545'})
    charts['action_pie'] = json.dumps(fig_action, default=str)
    
    # 2. Risk Level Distribution
    risk_counts = df['risk_level'].value_counts().reset_index()
    risk_counts.columns = ['Risk', 'Count']
    fig_risk = px.bar(risk_counts, x='Risk', y='Count', 
                      title='Risk Level Distribution',
                      color='Risk',
                      color_discrete_map={'Low':'#198754', 'Medium':'#ffc107', 'High':'#dc3545'})
    charts['risk_bar'] = json.dumps(fig_risk, default=str)
    
    # 3. Protocol Distribution
    proto_counts = df['protocol'].value_counts().reset_index()
    proto_counts.columns = ['Protocol', 'Count']
    fig_proto = px.pie(proto_counts, values='Count', names='Protocol', 
                       title='Protocol Distribution', hole=0.4)
    charts['proto_donut'] = json.dumps(fig_proto, default=str)

    return charts
