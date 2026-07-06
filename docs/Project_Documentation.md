# AI-Powered Firewall Log Analyzer and Network Threat Detection System
## Project Documentation for Final Year Engineering Project

---

### 1. Abstract
With the rapid increase in cyber attacks, traditional rule-based firewalls often fail to detect sophisticated, zero-day anomalies in network traffic. This project presents an "AI-Powered Firewall Log Analyzer and Network Threat Detection System" that leverages Machine Learning to identify malicious activities such as port scanning, brute-force attacks, and DDoS attempts. Using an Isolation Forest anomaly detection algorithm, the system scores network logs in real-time, assigning a risk level (Low, Medium, High) to each connection. The system features a Flask-based web dashboard providing interactive visualizations of traffic, suspicious IP tracking, and automated PDF report generation, offering a comprehensive, intelligent security monitoring solution for modern networks.

---

### 2. Problem Statement
Network administrators rely on firewall logs to monitor and secure their infrastructure. However, as network traffic grows exponentially, manually analyzing thousands of logs to identify subtle attack patterns becomes impossible. Existing systems often rely on static rules, missing novel threats. There is a critical need for an automated, intelligent system that can parse massive log files, detect behavioral anomalies using machine learning, and present actionable insights through an intuitive dashboard.

---

### 3. Objectives
1. To develop a robust log parser capable of extracting key network parameters (IPs, Ports, Protocols) from firewall logs.
2. To implement a Machine Learning model (Isolation Forest) for real-time anomaly detection.
3. To design an interactive web dashboard for visualizing network traffic and risk distributions.
4. To automate the generation of security reports in PDF and CSV formats.

---

### 4. Scope
The scope of this project includes the development of a web application for offline/batch analysis of firewall logs. It covers data preprocessing, feature engineering, ML model training, and data visualization. While it does not act as an inline active firewall (it does not block packets itself), it acts as an intelligent analyzer for post-event forensics and threat hunting.

---

### 5. System Architecture
The system follows a 3-tier architecture:
1. **Presentation Layer (Frontend):** HTML, CSS, Bootstrap, JavaScript, Plotly (for charts). Handles user interaction and data visualization.
2. **Application Layer (Backend):** Python, Flask. Handles file uploads, user authentication, and coordinates the ML model.
3. **Data & AI Layer:** SQLite (for storing parsed logs and user data) and Scikit-Learn (Isolation Forest model for threat prediction).

---

### 6. Data Flow Diagram (DFD)

**Level 0 (Context Diagram):**
[User] --> (Uploads Logs) --> [System] --> (Generates Reports & Charts) --> [User]

**Level 1 DFD:**
1. User authenticates into the system.
2. User uploads `firewall_logs.csv`.
3. The system parses the CSV and sends data to the ML Module.
4. ML Module predicts Risk Level and returns scored data.
5. Scored data is saved to SQLite Database.
6. Dashboard fetches data from SQLite and renders Plotly charts.
7. Report module queries SQLite to generate PDF.

---

### 7. ER Diagram (Entity-Relationship)
**Entity 1: User**
- id (PK)
- username
- password_hash

**Entity 2: FirewallLog**
- id (PK)
- timestamp
- source_ip
- dest_ip
- source_port
- dest_port
- protocol
- action
- risk_level

*Relationship: 1 User can analyze Many FirewallLogs (Implicit via session).*

---

### 8. Algorithm (Isolation Forest)
The system uses the Isolation Forest algorithm for anomaly detection:
1. **Input:** Extracted features (Source Port, Destination Port, Protocol_Encoded).
2. **Process:** 
   - The algorithm randomly selects a feature and a split value to isolate observations.
   - It builds an ensemble of Random Trees (a Forest).
   - Anomalies (attacks) are few and different, meaning they require fewer splits to be isolated.
3. **Output:** Anomaly Score.
   - If Score < Threshold: Mark as High Risk (Anomaly).
   - If Score >= Threshold: Mark as Low Risk (Normal).

---

### 9. Future Enhancements
- **Real-time integration:** Connecting the system directly to a live pfSense or iptables firewall stream via Syslog instead of batch CSV uploads.
- **Deep Learning:** Using Autoencoders or LSTMs for sequential packet analysis.
- **Alerting System:** Sending automated SMS or Email alerts when High Risk IPs are detected.

---

### 10. Conclusion
The AI-Powered Firewall Log Analyzer successfully bridges the gap between traditional network logging and intelligent threat detection. By utilizing machine learning, the system can uncover hidden attack patterns that would normally evade human analysis. The intuitive dashboard and automated reporting make it a highly practical tool for cybersecurity professionals and network administrators.

---
---

## Project Presentation (PPT Outline - 15 Slides)

**Slide 1: Title Slide**
- Project Title
- Submitted by [Your Name]
- Guided by [Mentor Name]

**Slide 2: Introduction**
- What is Firewall Log Analysis?
- The need for AI in Cybersecurity.

**Slide 3: Problem Statement**
- Manual log review is tedious.
- Zero-day attacks bypass traditional rules.

**Slide 4: Objectives**
- Automate log parsing.
- Detect anomalies using ML.
- Visualize data on a web dashboard.

**Slide 5: Literature Survey**
- Briefly mention 2-3 existing systems (e.g., Splunk, ELK stack) and how this project provides a lightweight, ML-first open-source alternative.

**Slide 6: Proposed System**
- Flask Backend + Bootstrap Frontend + Scikit-Learn AI.

**Slide 7: System Architecture**
- Diagram of 3-tier architecture (Frontend -> Flask -> SQLite & ML).

**Slide 8: The Dataset**
- Structure of the logs: Timestamp, IPs, Ports, Protocol, Action.

**Slide 9: Machine Learning Model**
- Algorithm used: Isolation Forest.
- Why? Best for unsupervised anomaly detection without needing heavily labeled data.

**Slide 10: Data Flow Diagram**
- Show the flow from File Upload -> ML Prediction -> Database -> Dashboard.

**Slide 11: Key Features**
- Secure Login.
- Interactive Plotly Charts.
- PDF/CSV Export.

**Slide 12: Screenshots (Dashboard)**
- (Insert screenshot of your dashboard here)

**Slide 13: Results & Testing**
- Model accuracy/performance.
- Successfully flagged synthetic brute-force and port scans.

**Slide 14: Future Scope**
- Live Syslog integration.
- Email alerting.

**Slide 15: Conclusion & References**
- Summary of achievements.
- Questions?

---
---

## Viva Questions and Answers

**Q1. Why did you choose Isolation Forest over other algorithms like SVM or KNN?**
**A:** Firewall logs often lack clear "attack" labels for every possible new threat, making supervised learning hard. Isolation Forest is an unsupervised anomaly detection algorithm that excels at finding outliers (attacks) in massive datasets quickly, without needing perfectly labeled training data.

**Q2. How is the password secured in the database?**
**A:** Passwords are not stored in plain text. We use the `werkzeug.security` library to generate a strong cryptographic hash of the password before saving it to SQLite.

**Q3. What features from the firewall log did the AI use to determine a threat?**
**A:** We primarily used Source Port, Destination Port, and the Protocol. Attackers scanning a network usually hit unusual destination ports (like port 1) or cycle through hundreds of ports rapidly, which the Isolation Forest easily isolates as anomalous behavior.

**Q4. Can this system stop an attack?**
**A:** Currently, this is a passive analysis tool (an Intrusion Detection System / Log Analyzer). It identifies and reports threats. To stop an attack, it would need to be integrated as an Intrusion Prevention System (IPS) that writes rules back to the physical firewall.

---
---

## Resume Project Description

**AI-Powered Firewall Log Analyzer** | *Python, Flask, Scikit-Learn, SQLite, Bootstrap*
- Developed a full-stack cybersecurity web application to automate the analysis of network firewall logs.
- Engineered a Machine Learning pipeline using Scikit-Learn's Isolation Forest algorithm to detect network anomalies, port scans, and brute-force attacks without manual rule creation.
- Designed an interactive dashboard using Plotly.js to visualize traffic flow and highlight high-risk IP addresses.
- Implemented secure user authentication and automated PDF/CSV security report generation.
