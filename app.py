from flask import Flask, render_template, redirect, url_for, flash, request
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.utils import secure_filename
import pandas as pd
import json
import os

from config import Config
from utils.database import db, User, FirewallLog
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
    logs = FirewallLog.query.all()
    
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
    
    # Generate Charts
    if total_logs > 0:
        df = pd.DataFrame([{
            'action': log.action,
            'risk_level': log.risk_level,
            'protocol': log.protocol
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
                
                # 3. Save to Database
                for _, row in scored_df.iterrows():
                    log_entry = FirewallLog(
                        timestamp=str(row['Timestamp']),
                        source_ip=str(row['Source IP']),
                        dest_ip=str(row['Destination IP']),
                        source_port=int(row['Source Port']),
                        dest_port=int(row['Destination Port']),
                        protocol=str(row['Protocol']),
                        action=str(row['Action']),
                        risk_level=str(row['Risk Level'])
                    )
                    db.session.add(log_entry)
                db.session.commit()
                
                flash(f'Successfully analyzed {len(scored_df)} logs using AI!', 'success')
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
    logs = FirewallLog.query.order_by(FirewallLog.id.desc()).limit(100).all()
    return render_template('report.html', logs=logs)

from flask import send_file, Response
from utils.pdf_report import generate_pdf_report
import csv
from io import StringIO

@app.route('/export/pdf')
@login_required
def export_pdf():
    logs = FirewallLog.query.order_by(FirewallLog.id.desc()).all()
    if not logs:
        flash("No data to export.", "warning")
        return redirect(url_for('report'))
        
    output_path = os.path.join(app.config['REPORT_FOLDER'], 'security_report.pdf')
    generate_pdf_report(logs, output_path)
    
    return send_file(output_path, as_attachment=True, download_name='Firewall_Security_Report.pdf')

@app.route('/export/csv')
@login_required
def export_csv():
    logs = FirewallLog.query.order_by(FirewallLog.id.desc()).all()
    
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

if __name__ == '__main__':
    app.run(debug=True, port=5000)
