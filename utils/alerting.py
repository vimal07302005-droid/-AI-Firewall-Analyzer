from utils.database import db, Alert, LogEvent

def generate_alerts(log_events):
    """
    Simulates an alerting engine by scanning log events and creating Alerts
    for any High Risk events. In a production environment, this would also 
    trigger SMTP Email or Telegram API calls.
    """
    new_alerts = []
    
    for log in log_events:
        if log.risk_level == 'High':
            alert = Alert(
                log_event_id=log.id,
                message=f"CRITICAL: {log.attack_type} detected from {log.source_ip} to {log.dest_ip} on port {log.dest_port}",
                severity='Critical'
            )
            new_alerts.append(alert)
            # Simulated Action: print to console (this could easily be replaced with a real requests.post to Telegram)
            print(f"[SIEM ALERT] Triggered: {alert.message}")
            
    if new_alerts:
        db.session.add_all(new_alerts)
        db.session.commit()
    
    return len(new_alerts)
