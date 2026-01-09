# 🌐 Advanced DNS Resolver & Performance Monitor

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A comprehensive, high-performance DNS diagnostic tool built with Python. This project simulates an advanced DNS resolver with a modern GUI, real-time traffic monitoring, global propagation checks, and DNSSEC security validation.

---

## ✨ Key Features

### 🔍 Advanced DNS Resolution
- **Multi-Record Support**: Resolve A, AAAA, MX, TXT, CNAME, NS, and more.
- **Iterative Tracing**: Visualize the recursive lookup process from Root servers down to Authoritative servers.
- **Smart Caching**: TTL-aware in-memory caching to optimize repeat queries.

### 🖥️ Modern GUI Front-end
- **Dark/Light Themes**: Highly responsive interface with aesthetic focus.
- **Interactive Legends**: Understand DNS packet fields and flags at a glance.
- **Packet Inspection**: View raw DNS query and response data for debugging.

### 📊 Real-time Performance Monitoring
- **Live Traffic Analysis**: Continuous monitoring of DNS response times and status.
- **Statistical Dashboards**: Track uptime, average latency, and success rates.
- **Visual Charts**: (Coming Soon) Historical data visualization for performance trends.

### 🛡️ Security & Global Insight
- **DNSSEC Validation**: Check the security status of domains with detailed cryptographic results.
- **Global Propagation**: Compare resolution results across major DNS providers (Google, Cloudflare, Quad9) and system defaults.
- **Response Comparison**: Highlight differences in answers between various DNS servers.

---

## 🚀 Getting Started

### Prerequisites
- Python 3.8 or higher
- `dnspython` library

### Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/Ashif-Kayes/Networking-project.git
   cd Networking-project
   ```

2. Install dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```

---

## 📖 Usage Guide

### Launching the GUI
Experience the full suite of features through the graphical interface:
```bash
python dns_gui.py
```

### Using the Command Line Resolver
For quick lookups via terminal:
```bash
python dns_resolver.py google.com -t A
```

**Options:**
- `-t, --type`: Record type (A, MX, etc.)
- `-s, --server`: Custom DNS server (default: 8.8.8.8)
- `--no-cache`: Bypass the local cache
- `--timeout`: Set query timeout in seconds

---

## 🛠️ Project Structure
- `dns_gui.py`: Main entry point for the graphical interface.
- `dns_resolver.py`: Core logic for DNS query construction and parsing.
- `dns_monitor.py`: Real-time monitoring engine and statistics collector.
- `report_generator.py`: Module for generating diagnostic reports.

---

## 🤝 Contributing
Contributions are welcome! Please feel free to submit a Pull Request.

---

## 📄 License
This project is licensed under the MIT License - see the LICENSE file for details.
