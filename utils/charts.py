import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import json

def generate_dashboard_charts(df):
    """
    Takes a DataFrame of SIEM logs and generates Plotly charts as JSON.
    """
    if df.empty:
        return None
        
    charts = {}
    
    # 1. Traffic Overview (Allowed vs Blocked)
    action_counts = df['action'].value_counts().reset_index()
    action_counts.columns = ['Action', 'Count']
    fig_action = px.pie(action_counts, values='Count', names='Action', 
                        title='Traffic Disposition',
                        color='Action',
                        color_discrete_map={'Allow':'#198754', 'Drop':'#dc3545', 'Deny': '#dc3545'})
    
    # Update layout for modern dark/light themes
    fig_action.update_layout(margin=dict(t=40, b=10, l=10, r=10), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
    charts['action_pie'] = fig_action.to_json()
    
    # 2. Attack Types Distribution
    if 'attack_type' in df.columns:
        attack_counts = df['attack_type'].value_counts().reset_index()
        attack_counts.columns = ['Attack Type', 'Count']
        fig_attack = px.bar(attack_counts, x='Attack Type', y='Count', 
                          title='Threat Classification (AI)',
                          color='Attack Type')
        fig_attack.update_layout(margin=dict(t=40, b=10, l=10, r=10), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
        charts['attack_bar'] = fig_attack.to_json()
    
    # 3. Risk Level Gauge (Overall Health)
    high_risk_ratio = len(df[df['risk_level'] == 'High']) / len(df) * 100 if len(df) > 0 else 0
    fig_gauge = go.Figure(go.Indicator(
        mode = "gauge+number",
        value = high_risk_ratio,
        title = {'text': "Network Threat Score (%)"},
        gauge = {'axis': {'range': [None, 100]},
                 'bar': {'color': "darkred"},
                 'steps' : [
                     {'range': [0, 20], 'color': "lightgreen"},
                     {'range': [20, 50], 'color': "gold"},
                     {'range': [50, 100], 'color': "salmon"}]}
    ))
    fig_gauge.update_layout(margin=dict(t=40, b=10, l=10, r=10), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
    charts['risk_gauge'] = fig_gauge.to_json()
    
    # 4. Protocol Distribution
    proto_counts = df['protocol'].value_counts().reset_index()
    proto_counts.columns = ['Protocol', 'Count']
    fig_proto = px.pie(proto_counts, values='Count', names='Protocol', 
                       title='Protocol Usage', hole=0.5)
    fig_proto.update_layout(margin=dict(t=40, b=10, l=10, r=10), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
    charts['proto_donut'] = fig_proto.to_json()

    return charts
