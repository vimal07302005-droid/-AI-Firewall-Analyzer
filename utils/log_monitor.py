import time
import os
import pandas as pd
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from utils.database import db, LogEvent
from utils.predictor import ThreatPredictor

class LogFileHandler(FileSystemEventHandler):
    def __init__(self, predictor, app_context):
        self.predictor = predictor
        self.app_context = app_context

    def on_created(self, event):
        # We only care about new CSV log files
        if event.is_directory or not event.src_path.endswith('.csv'):
            return
            
        print(f"[SIEM Monitor] New log file detected: {event.src_path}")
        self.process_log_file(event.src_path)

    def process_log_file(self, filepath):
        try:
            # Wait a brief moment to ensure file is fully written before reading
            time.sleep(1) 
            
            df = pd.read_csv(filepath)
            scored_df = self.predictor.predict(df)
            
            from utils.threat_intel import enrich_ip
            with self.app_context():
                # Save to Database
                for _, row in scored_df.iterrows():
                    source_ip = str(row['Source IP'])
                    intel = enrich_ip(source_ip)
                    
                    log_entry = LogEvent(
                        timestamp=str(row['Timestamp']),
                        source_ip=source_ip,
                        dest_ip=str(row['Destination IP']),
                        source_port=int(row['Source Port']),
                        dest_port=int(row['Destination Port']),
                        protocol=str(row['Protocol']),
                        action=str(row['Action']),
                        risk_level=str(row.get('Risk Level', 'Unknown')),
                        attack_type=str(row.get('Attack Type', 'Unknown')),
                        confidence_score=float(row.get('Confidence Score', 0.0)),
                        country=intel['country'],
                        isp=intel['isp']
                    )
                    db.session.add(log_entry)
                db.session.commit()
                
                # Generate Alerts for live monitoring
                from utils.alerting import generate_alerts
                recent_logs = LogEvent.query.order_by(LogEvent.id.desc()).limit(len(scored_df)).all()
                num_alerts = generate_alerts(recent_logs)
                
                print(f"[SIEM Monitor] Successfully processed {len(scored_df)} logs from {os.path.basename(filepath)}. Generated {num_alerts} alerts.")
                
        except Exception as e:
            print(f"[SIEM Monitor] Error processing {filepath}: {str(e)}")

def start_monitoring(monitor_dir, app_context):
    os.makedirs(monitor_dir, exist_ok=True)
    
    # Initialize Predictor
    model_dir = os.path.join(os.path.dirname(__file__), '..', 'model')
    predictor = ThreatPredictor(model_dir=model_dir)
    
    event_handler = LogFileHandler(predictor, app_context)
    observer = Observer()
    observer.schedule(event_handler, monitor_dir, recursive=False)
    
    print(f"[SIEM Monitor] Started monitoring directory: {monitor_dir}")
    observer.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
