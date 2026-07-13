import os
from reportlab.lib.pagesizes import letter, landscape
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from datetime import datetime

def generate_pdf_report(logs, output_path):
    """
    Generates a comprehensive SIEM PDF report from the firewall logs.
    """
    # Ensure directory exists
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    # Use landscape for wider table
    doc = SimpleDocTemplate(output_path, pagesize=landscape(letter))
    elements = []
    
    styles = getSampleStyleSheet()
    title_style = styles['Heading1']
    normal_style = styles['Normal']
    
    # Title
    elements.append(Paragraph("Enterprise SIEM Security Report", title_style))
    elements.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal_style))
    elements.append(Spacer(1, 12))
    
    # Summary stats
    total = len(logs)
    high_risk = sum(1 for log in logs if log.risk_level == 'High')
    ddos = sum(1 for log in logs if getattr(log, 'attack_type', '') == 'DDoS')
    brute = sum(1 for log in logs if getattr(log, 'attack_type', '') == 'Brute Force')
    sqli = sum(1 for log in logs if getattr(log, 'attack_type', '') == 'SQL Injection')
    
    elements.append(Paragraph(f"<b>Total Events Analyzed:</b> {total}", normal_style))
    elements.append(Paragraph(f"<b>High Risk Threats (AI Detected):</b> <font color=red>{high_risk}</font>", normal_style))
    elements.append(Paragraph(f"<b>DDoS Attacks:</b> {ddos} | <b>Brute Force:</b> {brute} | <b>SQLi:</b> {sqli}", normal_style))
    elements.append(Spacer(1, 24))
    
    # Table data
    data = [['Timestamp', 'Source IP', 'Dest IP', 'Country', 'ISP', 'AI Attack Type', 'Confidence', 'Risk']]
    
    # Add up to 500 logs to the PDF to avoid it being too huge
    for log in logs[:500]:
        data.append([
            log.timestamp,
            log.source_ip,
            log.dest_ip,
            getattr(log, 'country', 'N/A')[:10], # Truncate to fit
            getattr(log, 'isp', 'N/A')[:15],
            getattr(log, 'attack_type', 'Unknown'),
            f"{getattr(log, 'confidence_score', 0)}%",
            log.risk_level
        ])
        
    table = Table(data, colWidths=[110, 90, 90, 70, 100, 100, 70, 50])
    
    # Table style
    style = TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.darkslategray),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.aliceblue),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
    ])
    
    # Color code risk levels
    for i, row in enumerate(data[1:], start=1):
        if row[7] == 'High':
            style.add('TEXTCOLOR', (7, i), (7, i), colors.red)
            style.add('FONTNAME', (7, i), (7, i), 'Helvetica-Bold')
        elif row[7] == 'Medium':
            style.add('TEXTCOLOR', (7, i), (7, i), colors.darkorange)
        else:
            style.add('TEXTCOLOR', (7, i), (7, i), colors.green)
            
    table.setStyle(style)
    elements.append(table)
    
    if len(logs) > 500:
        elements.append(Spacer(1, 12))
        elements.append(Paragraph("<i>* Only the first 500 records are shown in this report to conserve space. Check SIEM Dashboard for full telemetry.</i>", normal_style))
        
    doc.build(elements)
    return output_path
