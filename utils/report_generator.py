from fpdf import FPDF
import pandas as pd
from datetime import datetime
import matplotlib.pyplot as plt
import io

def generate_forensic_report(data, report_type="Technical Deep Dive"):
    pdf = FPDF()
    pdf.add_page()
    
    # Title
    pdf.set_font('Arial', 'B', 16)
    pdf.cell(0, 10, 'Network Forensic Analysis Report', 0, 1, 'C')
    pdf.ln(5)
    
    # Metadata
    pdf.set_font('Arial', '', 12)
    pdf.cell(0, 10, f'Report Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', 0, 1)
    pdf.cell(0, 10, f'Report Type: {report_type}', 0, 1)
    pdf.cell(0, 10, f'Total Suspicious Packets Analyzed: {len(data)}', 0, 1)
    pdf.ln(10)

    # --- Executive Summary Section ---
    pdf.set_font('Arial', 'B', 14)
    pdf.cell(0, 10, 'Executive Summary', 0, 1)
    pdf.set_font('Arial', '', 12)

    attack_types = {1: 'DDoS', 2: 'Port Scan', 3: 'Brute Force'}
    data['attack_type'] = data['prediction'].map(attack_types)
    attack_counts = data['attack_type'].value_counts()
    
    summary_text = f"The analysis identified {len(data)} suspicious packets. The primary threats detected were: "
    for attack, count in attack_counts.items():
        summary_text += f"{count} instances of {attack}, "
    summary_text = summary_text.rstrip(', ') + "."
    pdf.multi_cell(0, 7, summary_text)
    
    # Add a pie chart of attack distribution
    if not attack_counts.empty:
        fig, ax = plt.subplots(figsize=(6, 4))
        attack_counts.plot(kind='pie', ax=ax, autopct='%1.1f%%', startangle=90,
                           labels=attack_counts.index, textprops={'fontsize': 10})
        ax.set_ylabel('')
        ax.set_title('Distribution of Detected Threats')
        
        img_buffer = io.BytesIO()
        fig.savefig(img_buffer, format='png', bbox_inches='tight')
        plt.close(fig)
        
        pdf.image(img_buffer, x=pdf.get_x() + 50, y=pdf.get_y() + 5, w=100)
        pdf.ln(70) # Add space after the image

    # --- Technical Deep Dive Section (Conditional) ---
    if report_type == "Technical Deep Dive":
        pdf.add_page()
        pdf.set_font('Arial', 'B', 14)
        pdf.cell(0, 10, 'Technical Deep Dive', 0, 1)
        pdf.set_font('Arial', '', 9)
        
        # Table Header
        col_widths = {'timestamp': 45, 'src_ip': 30, 'dst_ip': 30, 'dst_port': 15, 'packet_size': 20, 'attack_type': 30}
        for header, width in col_widths.items():
            pdf.cell(width, 10, header.replace('_', ' ').title(), 1, 0, 'C')
        pdf.ln()

        # Table Rows (show top 50 suspicious packets)
        for _, row in data.head(50).iterrows():
            pdf.cell(col_widths['timestamp'], 8, str(row['timestamp'].strftime('%Y-%m-%d %H:%M')), 1)
            pdf.cell(col_widths['src_ip'], 8, str(row['src_ip']), 1)
            pdf.cell(col_widths['dst_ip'], 8, str(row['dst_ip']), 1)
            pdf.cell(col_widths['dst_port'], 8, str(row['dst_port']), 1)
            pdf.cell(col_widths['packet_size'], 8, str(row['packet_size']), 1)
            pdf.cell(col_widths['attack_type'], 8, str(row['attack_type']), 1)
            pdf.ln()
    
    # --- Recommendations Section ---
    pdf.add_page()
    pdf.set_font('Arial', 'B', 14)
    pdf.cell(0, 10, 'Security Recommendations', 0, 1)
    pdf.set_font('Arial', '', 12)
    
    recommendations = [
        "1. Immediately block the source IPs identified in the 'Technical Deep Dive' section at the network firewall.",
        "2. Review firewall egress rules to prevent data exfiltration from compromised internal hosts.",
        "3. Implement rate-limiting on public-facing services to mitigate brute-force and DDoS attacks.",
        "4. If not already in place, deploy a dedicated Intrusion Prevention System (IPS) for automated threat response.",
        "5. Conduct a vulnerability scan on the destination IPs/ports to identify and patch any underlying weaknesses."
    ]
    
    for rec in recommendations:
        pdf.multi_cell(0, 7, rec, 0, 1)
        
    return pdf.output(dest='S').encode('latin1')