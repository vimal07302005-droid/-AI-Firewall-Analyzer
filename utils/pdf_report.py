import os
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors

def generate_pdf_report(logs, output_path):
    """
    Generates a PDF report from the firewall logs.
    """
    # Ensure directory exists
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    doc = SimpleDocTemplate(output_path, pagesize=letter)
    elements = []
    
    styles = getSampleStyleSheet()
    title_style = styles['Heading1']
    normal_style = styles['Normal']
    
    # Title
    elements.append(Paragraph("AI-Powered Firewall Security Report", title_style))
    elements.append(Spacer(1, 12))
    
    # Summary stats
    total = len(logs)
    high_risk = sum(1 for log in logs if log.risk_level == 'High')
    
    elements.append(Paragraph(f"Total Logs Analyzed: {total}", normal_style))
    elements.append(Paragraph(f"High Risk Threats Detected: {high_risk}", normal_style))
    elements.append(Spacer(1, 24))
    
    # Table data
    data = [['Timestamp', 'Source IP', 'Destination IP', 'Action', 'Risk Level']]
    
    # Add up to 500 logs to the PDF to avoid it being too huge
    for log in logs[:500]:
        data.append([
            log.timestamp,
            log.source_ip,
            log.dest_ip,
            log.action,
            log.risk_level
        ])
        
    table = Table(data, colWidths=[120, 100, 100, 60, 80])
    
    # Table style
    style = TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ])
    
    # Color code risk levels
    for i, row in enumerate(data[1:], start=1):
        if row[4] == 'High':
            style.add('TEXTCOLOR', (4, i), (4, i), colors.red)
        elif row[4] == 'Medium':
            style.add('TEXTCOLOR', (4, i), (4, i), colors.orange)
        else:
            style.add('TEXTCOLOR', (4, i), (4, i), colors.green)
            
    table.setStyle(style)
    elements.append(table)
    
    if len(logs) > 500:
        elements.append(Spacer(1, 12))
        elements.append(Paragraph("* Only the first 500 records are shown in this report to conserve space.", normal_style))
        
    doc.build(elements)
    return output_path
