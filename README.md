# E-TOOL Recon Scanner
🚀 **Unified Network Reconnaissance Engine & Student Security Matrix**

ETOOL Recon Scanner is a comprehensive, multi-threaded python tool built specifically for security students and penetration testers to automate infrastructure discovery, protocol analysis, and vulnerability tracking. It cleanly bridges the gap between raw data outputs and actionable cybersecurity education.

---

## 🌟 Key Engineering Features

* **Multi-Threaded Target Routing Engine:** Import bulk target scopes from external lists effortlessly via the `load targets` module.
* **Live Latency Calibration:** Smart socket timeouts dynamically calibrate according to real-time network handshake responsiveness.
* **Passive OS Fingerprinting:** Safely profiles target operating systems (Linux vs. Windows Core architectures) using structural TTL response mapping.
* **Comprehensive Service Port Auditing:** Integrated dual-mode tracking scans top ports, extracts application headers, and matches software signatures against known CVE guidelines.
* **Interactive HTML Reporting:** Generates stand-alone, responsive web audit reports inside your local workspace.
* **Student Security Blueprint:** Built-in `show vulnerabilities` matrix provides clear, real-world educational breakdowns explaining *why* found open ports are vulnerable, along with copy-paste terminal exploit commands.
* **Subdomain Infrastructure Chaining:** Trace common web sub-assets and instantly pipe discoveries straight into the automated core scanning engine.

---

## 🛠️ Installation & Setup

Ensure you have your environment configured properly from your Kali terminal before deploying the shell framework:

```bash
# 1. Clone the repository down locally
git clone [https://github.com/1102sanku-code/ETOOL-Recon-Scanner.git](https://github.com/1102sanku-code/ETOOL-Recon-Scanner.git)

# 2. Access the project workspace directory
cd ETOOL-Recon-Scanner/

# 3. Install necessary terminal text UI dependencies
pip3 install rich


🚀 How to Run the Tool
Launch the interactive framework workspace engine securely:

Bash
python3 scanner.py                                          

Core Command Cheat Sheet
Command String	            Framework Functionality
help	                    Launches the framework control console table.

set target <host>	    Binds an active domain or IP address target to set target <host>	Binds an active domain or IP address target to the framework.

load targets <file>	    Automatically imports bulk lists (Creates a helper template if missing!).

master	                    Performs full service scanning, banner grabbing, and HTTP header audits.

show vulnerabilities	    Prints out your student cybersecurity advisor roadmap.

subdomains	            Discovers active subdomains linked to your primary target.

chain	                    Automatically pipes all discovered subdomains directly into the master scanner.

show open on	            Filters the screen output to only display active, open ports.




📚 Educational Roadmap Insights
This framework doesn't just display open ports; it acts as an active learning mentor. When vulnerabilities are uncovered, the tool lists:

1 The Real Threat: Why the exposure matters (e.g., plain-text credentials, ransomware exposure).

2 How to Audit It: Step-by-step methods to safely verify findings.

3 Next-Phase Payloads: Exact copy-paste CLI strings utilizing foundational network tools like ftp, ssh, gobuster, or nikto.



📝 License & Disclaimer

This project is deployed for educational and authorization-approved assessment training purposes only. Ensure you possess explicit legal scope permissions prior to scanning active target environments.



