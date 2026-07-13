import random
from utils.database import db, ThreatIntel

# Mock database of bad actors
MOCK_THREAT_INTEL = {
    "185.15.59.224": {"reputation": "Malicious", "score": 95, "country": "Russia", "isp": "BadHost Ltd.", "category": "Botnet"},
    "104.24.112.99": {"reputation": "Malicious", "score": 88, "country": "China", "isp": "ChinaNet", "category": "Scanner"},
    "45.22.19.11": {"reputation": "Suspicious", "score": 65, "country": "Brazil", "isp": "TelecomSA", "category": "Spam"},
    "172.64.199.12": {"reputation": "Safe", "score": 0, "country": "USA", "isp": "Cloudflare", "category": "CDN"},
}

def enrich_ip(ip_address):
    """
    Simulates querying a Threat Intelligence platform (like VirusTotal or AlienVault).
    If the IP is in our mock database, we return the data. 
    Otherwise, we randomly assign safe/unknown data for the presentation.
    """
    # Check our local ThreatIntel database first
    existing = ThreatIntel.query.filter_by(ip_address=ip_address).first()
    if existing:
        return {
            "reputation": existing.reputation,
            "threat_score": existing.threat_score,
            "country": existing.country,
            "isp": existing.isp
        }
        
    # Check hardcoded mock intel
    if ip_address in MOCK_THREAT_INTEL:
        data = MOCK_THREAT_INTEL[ip_address]
        # Save to DB to cache it
        new_intel = ThreatIntel(
            ip_address=ip_address,
            reputation=data["reputation"],
            threat_score=data["score"],
            country=data["country"],
            isp=data["isp"],
            attack_category=data["category"]
        )
        db.session.add(new_intel)
        db.session.commit()
        return data
        
    # Simulate a "Safe/Unknown" response for other IPs
    countries = ['USA', 'UK', 'Germany', 'India', 'Japan', 'Canada']
    data = {
        "reputation": "Unknown",
        "threat_score": random.randint(0, 15),
        "country": random.choice(countries),
        "isp": "Local ISP"
    }
    
    return data
