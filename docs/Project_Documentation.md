# AI-Powered Mini SIEM Platform
## Final Year Engineering Project Documentation

### 1. Abstract
The "AI-Powered Mini SIEM Platform" is an enterprise-grade cybersecurity solution designed to ingest, monitor, and analyze network firewall logs in real-time. By leveraging a Random Forest Machine Learning classifier, the system autonomously identifies and categorizes zero-day threats such as DDoS, Brute Force, and SQL Injection attacks without relying on static signature rules. The platform features an integrated Threat Intelligence module to enrich suspicious IPs, an automated Alerting engine, and a full Incident Management workflow, closely mirroring industry-standard Security Operations Center (SOC) environments.

### 2. System Architecture

```mermaid
graph TD
    A[Firewall/Log Source] -->|Streams CSV Logs| B(Watchdog Log Monitor)
    A -->|Manual Upload| C(Flask Web Server)
    B --> C
    
    C --> D{Threat Intelligence Engine}
    D -->|Enriches IP Data| E[Random Forest AI Classifier]
    
    E -->|Classifies Attack Type & Risk| F[(SQLite Database)]
    
    F --> G[SIEM Dashboard]
    F --> H[Advanced Search]
    F --> I[Alerting Engine]
    
    I -->|Generates Alerts| J[Incident Management System]
```

### 3. Entity Relationship (ER) Diagram

```mermaid
erDiagram
    USER ||--o{ INCIDENT : "Assigned To"
    LOG_EVENT ||--o| ALERT : "Triggers"
    LOG_EVENT ||--o| THREAT_INTEL : "Enriched By"

    USER {
        int id PK
        string username
        string password_hash
    }

    LOG_EVENT {
        int id PK
        string timestamp
        string source_ip
        string dest_ip
        int source_port
        int dest_port
        string protocol
        string action
        string risk_level
        string attack_type
        float confidence_score
        string country
        string isp
    }

    ALERT {
        int id PK
        int log_event_id FK
        string message
        string severity
        boolean is_read
        datetime created_at
    }

    INCIDENT {
        int id PK
        string title
        string description
        string severity
        string status
        int assigned_to FK
        datetime created_at
    }

    THREAT_INTEL {
        int id PK
        string ip_address
        string reputation
        int threat_score
        string country
        string isp
        string attack_category
    }
```

### 4. Machine Learning Pipeline (Random Forest)

1. **Data Ingestion:** Reads raw network traffic features (Ports, Protocol, Action).
2. **Feature Engineering:** Converts categorical string data (like 'TCP') into numerical values using `LabelEncoder`.
3. **Scaling:** Uses `StandardScaler` to normalize numerical port values so large port numbers don't skew the AI.
4. **Classification (Random Forest):** An ensemble of decision trees analyzes the features and votes on the classification (Normal, Port Scan, Brute Force, DDoS, SQL Injection).
5. **Confidence Scoring:** Outputs a probability percentage (e.g., 98% confident it is a Brute Force attack).

### 5. Expected Viva Questions & Answers

**Q1: How does your project differ from a standard log viewer?**
*Answer:* A standard log viewer just displays data. Our platform acts as a Mini SIEM. It ingests logs in real-time, uses an AI model (Random Forest) to classify the exact type of attack, enriches the attacker's IP with Threat Intelligence, and automatically generates alerts and incident tickets for analysts to investigate.

**Q2: Why did you choose Random Forest over Isolation Forest?**
*Answer:* Initially, we used Isolation Forest, which is great for finding general "anomalies." However, to build a true SIEM, we needed Explainable AI. Random Forest is a supervised learning algorithm that allows us to train the model on specific attack signatures (DDoS, SQLi, etc.), allowing the system to tell the analyst *exactly* what type of attack is happening, rather than just flagging it as "weird."

**Q3: How does the Real-Time Monitoring work?**
*Answer:* We implemented a background `watchdog` thread in Python. Instead of requiring a user to manually click "Upload" on the website, the watchdog constantly monitors a `live_logs/` folder. The moment a firewall drops a new CSV file into that folder, the watchdog instantly parses it and runs the AI prediction in the background.

**Q4: How does the Threat Intelligence module work?**
*Answer:* When a high-risk IP is detected, the Threat Intel module intercepts it. In our architecture, it queries a local database to fetch the attacker's ISP, Country, and Reputation Score. This architecture is designed so that it can be instantly swapped out with a real API like VirusTotal in a production environment.
