from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

db = SQLAlchemy()

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(50), default='analyst') # admin, analyst
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class LogEvent(db.Model):
    __tablename__ = 'log_events'
    id = db.Column(db.Integer, primary_key=True)
    source_type = db.Column(db.String(50), default='Firewall') # Firewall, IDS, Syslog, Auth
    timestamp = db.Column(db.String(50))
    source_ip = db.Column(db.String(50))
    dest_ip = db.Column(db.String(50))
    source_port = db.Column(db.Integer)
    dest_port = db.Column(db.Integer)
    protocol = db.Column(db.String(20))
    action = db.Column(db.String(20))
    
    # AI Predictions
    risk_level = db.Column(db.String(20)) # Low, Medium, High
    attack_type = db.Column(db.String(50), default='Normal') # Brute Force, DDoS, Port Scan, etc.
    confidence_score = db.Column(db.Float, default=0.0)
    
    # Enrichment
    country = db.Column(db.String(100), nullable=True)
    isp = db.Column(db.String(100), nullable=True)

class Alert(db.Model):
    __tablename__ = 'alerts'
    id = db.Column(db.Integer, primary_key=True)
    log_event_id = db.Column(db.Integer, db.ForeignKey('log_events.id'))
    message = db.Column(db.String(255))
    severity = db.Column(db.String(20)) # High, Critical
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_read = db.Column(db.Boolean, default=False)
    
    log_event = db.relationship('LogEvent', backref='alerts')

class Incident(db.Model):
    __tablename__ = 'incidents'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    status = db.Column(db.String(50), default='Open') # Open, In Progress, Resolved, Closed
    severity = db.Column(db.String(50), default='Medium')
    assigned_to = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    assignee = db.relationship('User', backref='incidents')

class ThreatIntel(db.Model):
    __tablename__ = 'threat_intel'
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), unique=True, nullable=False)
    reputation = db.Column(db.String(50)) # Malicious, Suspicious, Safe
    threat_score = db.Column(db.Integer, default=0) # 0 to 100
    country = db.Column(db.String(100))
    isp = db.Column(db.String(100))
    attack_category = db.Column(db.String(100))
    last_updated = db.Column(db.DateTime, default=datetime.utcnow)
