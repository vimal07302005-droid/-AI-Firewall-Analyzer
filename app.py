from flask import Flask, render_template, redirect, url_for, flash, request
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.utils import secure_filename
import pandas as pd
import json
import os

from config import Config
from utils.database import db, User, LogEvent, Alert, Incident, ThreatIntel
from utils.predictor import ThreatPredictor
from utils.charts import generate_dashboard_charts

app = Flask(__name__)
app.config.from_object(Config)

# Initialize the predictor once when the app starts
predictor = ThreatPredictor(model_dir=os.path.join(app.config['BASE_DIR'], 'model'))

# Initialize extensions
db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Ensure required directories exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['REPORT_FOLDER'], exist_ok=True)
os.makedirs(os.path.join(app.config['BASE_DIR'], 'database'), exist_ok=True)

with app.app_context():
    db.create_all()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            login_user(user)
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('dashboard'))
        else:
            flash('Login Unsuccessful. Please check username and password', 'danger')
            
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('Username already exists. Please choose a different one.', 'warning')
            return redirect(url_for('register'))
            
        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        
        flash('Your account has been created! You can now log in.', 'success')
        return redirect(url_for('login'))
        
    return render_template('register.html')

@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    # Fetch data from DB
    logs = LogEvent.query.all()
    
    # Calculate Stats
    total_logs = len(logs)
    allowed = sum(1 for log in logs if log.action.lower() == 'allow')
    blocked = sum(1 for log in logs if log.action.lower() in ['drop', 'deny'])
    high_risk = sum(1 for log in logs if log.risk_level == 'High')
    
    # Get top suspicious IPs (High Risk)
    suspicious_logs = [log for log in logs if log.risk_level == 'High']
    ip_counts = {}
    for log in suspicious_logs:
        ip_counts[log.source_ip] = ip_counts.get(log.source_ip, 0) + 1
    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    
    # Get recent live threats for the feed
    recent_threats = LogEvent.query.filter_by(risk_level='High').order_by(LogEvent.id.desc()).limit(10).all()
    
    # Generate Charts
    if total_logs > 0:
        df = pd.DataFrame([{
            'action': log.action,
            'risk_level': log.risk_level,
            'protocol': log.protocol,
            'attack_type': getattr(log, 'attack_type', 'Unknown')
        } for log in logs])
        charts = generate_dashboard_charts(df)
    else:
        charts = None
        
    return render_template('dashboard.html', 
                           total_logs=total_logs, 
                           allowed=allowed, 
                           blocked=blocked, 
                           high_risk=high_risk,
                           top_ips=top_ips,
                           recent_threats=recent_threats,
                           charts=charts)

@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    if request.method == 'POST':
        if 'logFile' not in request.files:
            flash('No file part', 'danger')
            return redirect(request.url)
            
        file = request.files['logFile']
        if file.filename == '':
            flash('No selected file', 'danger')
            return redirect(request.url)
            
        if file and file.filename.endswith('.csv'):
            filename = secure_filename(file.filename)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            
            try:
                # 1. Read CSV
                df = pd.read_csv(filepath)
                
                # 2. Run AI Prediction
                scored_df = predictor.predict(df)
                
                from utils.threat_intel import enrich_ip
                # 3. Save to Database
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
                        risk_level=str(row['Risk Level']),
                        attack_type=str(row['Attack Type']),
                        confidence_score=float(row['Confidence Score']),
                        country=intel['country'],
                        isp=intel['isp']
                    )
                    db.session.add(log_entry)
                    
                db.session.commit()
                
                # Generate Alerts for any newly inserted high-risk logs
                from utils.alerting import generate_alerts
                # Fetch the freshly inserted logs to pass to the alerter
                # A robust way is to just pass the logs we just created, but we need their IDs.
                # Since we just committed, we can query the latest ones.
                recent_logs = LogEvent.query.order_by(LogEvent.id.desc()).limit(len(scored_df)).all()
                num_alerts = generate_alerts(recent_logs)
                
                flash(f'Successfully analyzed {len(scored_df)} logs. Generated {num_alerts} alerts!', 'success')
                return redirect(url_for('dashboard'))
                
            except Exception as e:
                db.session.rollback()
                flash(f'Error processing file: {str(e)}', 'danger')
                return redirect(request.url)
        else:
            flash('Invalid file type. Please upload a .csv file.', 'danger')
            
    return render_template('upload.html')

@app.route('/report')
@login_required
def report():
    logs = LogEvent.query.order_by(LogEvent.id.desc()).limit(100).all()
    return render_template('report.html', logs=logs)

@app.route('/search', methods=['GET'])
@login_required
def search():
    query = LogEvent.query
    
    ip_filter = request.args.get('ip')
    if ip_filter:
        query = query.filter((LogEvent.source_ip == ip_filter) | (LogEvent.dest_ip == ip_filter))
        
    attack_filter = request.args.get('attack')
    if attack_filter:
        query = query.filter(LogEvent.attack_type == attack_filter)
        
    risk_filter = request.args.get('risk')
    if risk_filter:
        query = query.filter(LogEvent.risk_level == risk_filter)
        
    results = query.order_by(LogEvent.id.desc()).limit(200).all()
    
    return render_template('search.html', results=results)

@app.route('/incidents', methods=['GET', 'POST'])
@login_required
def incidents():
    if request.method == 'POST':
        title = request.form.get('title')
        description = request.form.get('description')
        severity = request.form.get('severity')
        
        new_incident = Incident(
            title=title,
            description=description,
            severity=severity,
            assigned_to=current_user.id
        )
        db.session.add(new_incident)
        db.session.commit()
        flash('Incident successfully created and assigned to you.', 'success')
        return redirect(url_for('incidents'))
        
    all_incidents = Incident.query.order_by(Incident.created_at.desc()).all()
    return render_template('incidents.html', incidents=all_incidents)

@app.route('/incident/<int:id>/update', methods=['POST'])
@login_required
def update_incident(id):
    incident = Incident.query.get_or_404(id)
    new_status = request.form.get('status')
    if new_status:
        incident.status = new_status
        db.session.commit()
        flash(f'Incident #{id} status updated to {new_status}.', 'success')
    return redirect(url_for('incidents'))

@app.route('/alerts')
@login_required
def alerts():
    all_alerts = Alert.query.order_by(Alert.created_at.desc()).limit(100).all()
    return render_template('alerts.html', alerts=all_alerts)

@app.route('/alert/<int:alert_id>/read', methods=['POST'])
@login_required
def mark_alert_read(alert_id):
    alert = Alert.query.get_or_404(alert_id)
    alert.is_read = True
    db.session.commit()
    return redirect(url_for('alerts'))

from flask import send_file, Response
from utils.pdf_report import generate_pdf_report
import csv
from io import StringIO

@app.route('/export/pdf')
@login_required
def export_pdf():
    logs = LogEvent.query.order_by(LogEvent.id.desc()).all()
    if not logs:
        flash("No data to export.", "warning")
        return redirect(url_for('report'))
        
    output_path = os.path.join(app.config['REPORT_FOLDER'], 'security_report.pdf')
    generate_pdf_report(logs, output_path)
    
    return send_file(output_path, as_attachment=True, download_name='Firewall_Security_Report.pdf')

@app.route('/export/csv')
@login_required
def export_csv():
    logs = LogEvent.query.order_by(LogEvent.id.desc()).all()
    
    def generate():
        data = StringIO()
        writer = csv.writer(data)
        writer.writerow(['Timestamp', 'Source IP', 'Destination IP', 'Source Port', 'Destination Port', 'Protocol', 'Action', 'Risk Level'])
        yield data.getvalue()
        data.seek(0)
        data.truncate(0)
        
        for log in logs:
            writer.writerow([
                log.timestamp, log.source_ip, log.dest_ip, 
                log.source_port, log.dest_port, log.protocol, 
                log.action, log.risk_level
            ])
            yield data.getvalue()
            data.seek(0)
            data.truncate(0)
            
    response = Response(generate(), mimetype='text/csv')
    response.headers.set("Content-Disposition", "attachment", filename="firewall_logs_export.csv")
    return response

import threading
from utils.log_monitor import start_monitoring

if __name__ == '__main__':
    # Start SIEM live log monitor in background
    live_logs_dir = os.path.join(app.config['BASE_DIR'], 'live_logs')
    monitor_thread = threading.Thread(target=start_monitoring, args=(live_logs_dir, app.app_context), daemon=True)
    monitor_thread.start()
    
    app.run(debug=True, port=5000, use_reloader=False) # Disable reloader so it doesn't spawn twice
