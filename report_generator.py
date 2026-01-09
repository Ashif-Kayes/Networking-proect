from fpdf import FPDF
from datetime import datetime

class DNSReport(FPDF):
    def header(self):
        self.set_font('Arial', 'B', 15)
        self.cell(0, 10, 'DNS Analysis Report', 0, 1, 'C')
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.cell(0, 10, f'Page {self.page_no()}', 0, 0, 'C')

def generate_dns_report(filename, domain, record_type, servers, comparison_text, trace_data=None):
    pdf = DNSReport()
    pdf.add_page()
    pdf.set_font("Arial", size=11)

    # Info Section
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(0, 10, "Target Details:", 0, 1)
    pdf.set_font("Arial", size=11)
    pdf.cell(0, 6, f"Domain: {domain}", 0, 1)
    pdf.cell(0, 6, f"Record Type: {record_type}", 0, 1)
    pdf.cell(0, 6, f"Servers Queried: {', '.join(servers)}", 0, 1)
    pdf.cell(0, 6, f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
    pdf.ln(5)

    # Resolution/Comparison Results
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(0, 10, "Resolution & Comparison Results:", 0, 1)
    pdf.set_font("Courier", size=9) # Monospace for alignment
    
    # Handle multi-line text properly
    for line in comparison_text.split('\n'):
        # Sanitize line for latin-1 encoding
        clean_line = line.encode('latin-1', 'replace').decode('latin-1')
        pdf.multi_cell(0, 5, clean_line)
    
    pdf.ln(5)

    # Trace Results (if available)
    if trace_data:
        pdf.add_page()
        pdf.set_font("Arial", 'B', 12)
        pdf.cell(0, 10, "Reference Trace Path:", 0, 1)
        pdf.set_font("Courier", size=9)
        
        pdf.multi_cell(0, 5, "Step  Server IP        Server Name           Status")
        pdf.multi_cell(0, 5, "-" * 65)

        for s in trace_data:
            step_num = f"{s['step']}.".ljust(4)
            ip = (s['server_ip'] or "???").ljust(16)
            name = (s['server_name'] or "").ljust(22)
            if len(name) > 21: name = name[:18] + "..."
            name = name.ljust(22)
            
            status = f"{s['status']} ({s['latency_ms']}ms)"
            line = f"{step_num}{ip} {name} {status}"
            
            clean_line = line.encode('latin-1', 'replace').decode('latin-1')
            pdf.multi_cell(0, 5, clean_line)
            
            if s.get('details'):
                 det = f"      -> {s.get('details')}"
                 clean_det = det.encode('latin-1', 'replace').decode('latin-1')
                 pdf.multi_cell(0, 5, clean_det)
            
            pdf.ln(2)

    try:
        pdf.output(filename)
    except Exception as e:
        raise RuntimeError(f"Could not write PDF: {e}")
