import os
import re
import csv
import socket
import sys
import subprocess
import urllib.request
import json
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.markup import escape

console = Console()

# Unified Advanced Reference & Educational Knowledge Base
ADVICE_DB = {
    21: {
        "title": "FTP Services (Port 21) - Unencrypted File Transfer",
        "danger": "HIGH RISK: FTP transmits passwords completely in plain text across the network. Anyone sniffing network traffic can steal your login credentials.",
        "direction": "Check for an 'Anonymous Login' vulnerability. This occurs when a server lets anyone log in without a real account setup.",
        "tip": "An open File Transfer Protocol port is active. Security professionals check for 'Anonymous Login' vulnerabilities.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Open your Kali terminal and run an active verification connection using:\n[bold cyan]ftp {ip}[/bold cyan] (Try logging in with username 'anonymous' and a blank password).",
        "payload": "ftp {ip}"
    },
    22: {
        "title": "SSH Administrative Access (Port 22)",
        "danger": "LOW/MEDIUM RISK: SSH is securely encrypted, but interfaces are heavily targeted by automated credential brute-force networks.",
        "direction": "Verify if password authentication is restricted in favor of secure public-key cryptographic access blocks.",
        "tip": "Secure Shell is active. This interface is heavily targeted by automated credential brute-force networks.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Verify if password authentication is restricted in favor of public-key access.\nTest the manual connection banner from your Kali terminal using:\n[bold cyan]ssh -v root@{ip}[/bold cyan]",
        "payload": "ssh -v root@{ip}"
    },
    23: {
        "title": "Telnet Remote Terminal (Port 23) - CRITICAL RISK",
        "danger": "CRITICAL RISK: Telnet passes raw console input and passwords in cleartext. Malicious entities sniffing network packets can easily read data.",
        "direction": "Never use Telnet across public or unencrypted internal channels. Migrate this administrative shell interface to SSH immediately.",
        "tip": "Telnet passes cleartext data across the wire. Malicious entities sniffing network packets can easily read user credentials.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Migrate this administrative shell interface to SSH immediately to prevent cleartext exposure.",
        "payload": "nc -nv {ip} 23"
    },
    25: {
        "title": "SMTP Mail Gateway (Port 25)",
        "danger": "MEDIUM RISK: Misconfigured mail systems can be exploited by automated spambots to distribute malicious emails anonymously.",
        "direction": "Audit the mail gateway configuration parameters to verify that open relay rules are completely disabled.",
        "tip": "Simple Mail Transfer Protocol is listening. Incorrectly configured mail systems can become unauthenticated spambots.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Audit the gateway configuration to verify that 'Open Relay' rules are completely disabled.",
        "payload": "nc -nv {ip} 25"
    },
    53: {
        "title": "DNS Nameserver Interface (Port 53)",
        "danger": "MEDIUM RISK: Misconfigured domain name servers can leak complete internal infrastructure map zone logs to outsiders.",
        "direction": "Verify if DNS Zone Transfers (AXFR requests) are allowed. Attempt an active zone validation check from Kali.",
        "tip": "Domain Name System resolution engine discovered. Misconfigured nameservers leak internal infrastructure asset logs.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Verify if DNS Zone Transfers (AXFR requests) are allowed. Run an active zone test from Kali:\n[bold cyan]dig axfr @{ip} {target}[/bold cyan]",
        "payload": "dig axfr @{ip} {target}"
    },
    80: {
        "title": "HTTP Standard Web Server (Port 80)",
        "danger": "MEDIUM RISK: A standard cleartext web server interface is hosting contents. User data transit is exposed to Man-in-the-Middle changes.",
        "direction": "Open the target in your browser, check the technologies, and look for hidden administrative structures using directory dictionary tools.",
        "tip": "A standard cleartext web server interface is hosting contents.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Open the application in your browser: [bold cyan]http://{target_url_or_ip}[/bold cyan]\nTo brute-force hidden directories or admin paths in the next phase, run:\n[bold cyan]gobuster dir -u http://{target_url_or_ip} -w /usr/share/wordlists/dirb/common.txt[/bold cyan]",
        "payload": "gobuster dir -u http://{target_url_or_ip} -w /usr/share/wordlists/dirb/common.txt"
    },
    443: {
        "title": "HTTPS Secure Web Server (Port 443)",
        "danger": "LOW RISK: Traffic is encrypted, but underlying web apps or encryption configurations might use legacy, broken suites.",
        "direction": "Analyze the web server certificates and check for structural TLS flaws or outdated protocol suite deployments.",
        "tip": "An encrypted TLS web interface is live.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Open the web application directly: [bold cyan]https://{target_url_or_ip}[/bold cyan]\nTo test for outdated cipher suites or TLS structural flaws in the next phase, run:\n[bold cyan]sslyze --regular {target_url_or_ip}[/bold cyan]",
        "payload": "sslyze --regular {target_url_or_ip}"
    },
    445: {
        "title": "SMB Windows File Share (Port 445)",
        "danger": "HIGH RISK: Exposed Server Message Block directory shares are a primary target for internal ransomware distribution networks.",
        "direction": "Check for null-sessions and list public accessible directories safely from your Kali prompt without an active credential set.",
        "tip": "Server Message Block directory shares are exposed. This protocol is a primary distribution target for internal ransomware groups.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Enforce message signing. Safely list public shares from your Kali prompt using:\n[bold cyan]smbclient -L \\\\{ip}\\[/bold cyan]",
        "payload": "smbclient -L \\\\{ip}\\"
    },
    1433: {
        "title": "Microsoft SQL Database Backend (Port 1433)",
        "danger": "HIGH RISK: Direct exposure of internal enterprise data engines leaves them vulnerable to credential guessing and injection routing.",
        "direction": "Isolate backend ports completely from public internet tables. Audit the database for weak administrative passwords.",
        "tip": "Enterprise database engine discovered.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Isolate database ports from public routing maps. Test for default sa account credentials using specialized auxiliary blocks.",
        "payload": "nmap -p 1433 --script ms-sql-brute {ip}"
    },
    3306: {
        "title": "MySQL Relational Database Backend (Port 3306)",
        "danger": "HIGH RISK: Exposed database engines are targeted by automated bots looking to dump core tables or gain file access.",
        "direction": "Verify remote administrative access is blocked. Ensure the 'root' database account cannot log in from external networks.",
        "tip": "Open source SQL system data engine is exposed.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Verify that remote root connections are explicitly blocked. Check for unauthenticated or blank administrative access parameters.",
        "payload": "nmap -p 3306 --script mysql-empty-password {ip}"
    },
    3389: {
        "title": "RDP Graphical Remote Desktop (Port 3389)",
        "danger": "HIGH RISK: Windows Remote Desktop endpoints face constant automated password-guessing attacks from malicious scraping bots.",
        "direction": "Enforce strict Network Level Authentication (NLA) rules or migrate the access layout behind a secure internal corporate VPN gateway.",
        "tip": "Windows Remote Desktop interface is open to connection handshakes.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Put this server access gateway behind a secure internal VPN or enforce Network Level Authentication (NLA).",
        "payload": "xfreerdp /v:{ip} /u:administrator"
    },
    5000: {
        "title": "Flask / Development API Framework (Port 5000)",
        "danger": "HIGH RISK: Python development environments frequently expose debug frameworks that display raw source variables and code tokens.",
        "direction": "Open the endpoint inside your web browser environment to verify that standard interactive debugging blocks are completely turned off.",
        "tip": "An active Python, Flask, or backend API engine is listening.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Development environments often leak debug traces containing source code. Open directly: [bold cyan]http://{target_url_or_ip}:5000[/bold cyan]",
        "payload": "curl -I http://{target_url_or_ip}:5000"
    },
    8000: {
        "title": "HTTP Alternative Web Server / Python Dev Studio (Port 8000)",
        "danger": "HIGH RISK: Temporary python testing scripts or web app containers on Port 8000 frequently leak file system directories.",
        "direction": "Open this link inside your local browser to evaluate path setups, error messages, and raw folder indexes.",
        "tip": "An alternative web application runtime container or development script host server is active.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Commonly used to serve file directories. Open this link in your web browser: [bold cyan]http://{target_url_or_ip}:8000[/bold cyan]\nTo scan for underlying web application parameters or software configurations, deploy:\n[bold cyan]nikto -h http://{target_url_or_ip}:8000[/bold cyan]",
        "payload": "nikto -h http://{target_url_or_ip}:8000"
    },
    8080: {
        "title": "HTTP-Alt / Apache Tomcat Admin Console (Port 8080)",
        "danger": "HIGH RISK: Tomcat manager pages running on Port 8080 are targeted for administrative interface brute-forcing.",
        "direction": "Inspect the web layout layout structure carefully for factory-default administrative credentials or open deployment paths.",
        "tip": "An alternative web deployment port or administrative control panel is active.\n[bold yellow]Next Phase Action Payload:[/bold yellow] Inspect the page layout for unauthenticated administrative interfaces or default manager credentials: [bold cyan]http://{target_url_or_ip}:8080[/bold cyan]",
        "payload": "curl -I http://{target_url_or_ip}:8080"
    }
}

AUTO_MASTER_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1723, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 27017]
DEFAULT_PORT_MAP = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5000: "Flask-Dev", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt/Dev", 8080: "HTTP-Alt/Tomcat", 8081: "HTTP-Proxy", 8443: "HTTPS-Alt", 8888: "Jupyter", 9000: "SonarQube", 9200: "Elasticsearch", 27017: "MongoDB"}
COMMON_SUBDOMAINS = ["www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "smtp", "secure", "vpn", "api", "dev", "staging", "admin", "test"]

VULN_VERSION_SIGNATURES = [
    {"pattern": r"Apache/2\.[0-3]\.", "cve": "CVE-2021-41773 / CVE-2019-0211", "severity": "CRITICAL", "desc": "Outdated Apache Web Server layout susceptible to Remote Code Execution / Path Traversal attacks."},
    {"pattern": r"OpenSSH_[0-7]\.", "cve": "CVE-2018-15473 / CVE-2016-10009", "severity": "HIGH", "desc": "Legacy OpenSSH build version vulnerable to user enumeration or structural privilege escalation hazards."},
    {"pattern": r"nginx/1\.[0-9]\.", "cve": "CVE-2022-41741", "severity": "MEDIUM", "desc": "Older Nginx runtime iteration exposed to structural memory corruption vulnerabilities via customized module payloads."},
    {"pattern": r"vsFTPd [12]\.", "cve": "CVE-2011-2523", "severity": "CRITICAL", "desc": "Legacy vsFTPd instance containing structural backdoors or denial of service exposures."}
]

class EToolShell:
    def __init__(self):
        self.target = None
        self.target_ip = None
        self.active_ports = list(DEFAULT_PORT_MAP.keys())
        self.port_descriptions = DEFAULT_PORT_MAP.copy()
        self.network_timeout = 1.5  
        self.only_show_open = False  
        self.discovered_subdomains = []
        self.target_queue = []
        self.latest_scan_results = []
        
        for directory in ["logs", "reports"]:
            if not os.path.exists(directory):
                os.makedirs(directory)

    def print_banner(self):
        ascii_art = r"""
  ______   _______ ____   ____  _      
 |  ____| |__   __/ __ \ / __ \| |     
 | |__       | | | |  | | |  | | |     
 |  __|      | | | |  | | |  | | |     
 | |____     | | | |__| | |__| | |____ 
 |______|    |_|  \____/ \____/|______|
                                       
        """
        console.print(f"[bold sky_blue3]{escape(ascii_art)}[/bold sky_blue3]")
        console.print("[bold grey70]  E-TOOL [italic grey70]Recon[/italic grey70] | Complete Enterprise Cyber Operator Framework[/bold grey70]")
        console.print("[dim grey70]  Type 'help' to review advanced tactical operators and educational roadmaps.[/dim grey70]\n")

    def show_help(self):
        table = Table(title="E-TOOL Complete System Control Matrix", title_style="bold sky_blue3", header_style="bold sky_blue3")
        table.add_column("Command syntax", style="cyan")
        table.add_column("Operational Framework Function", style="white")
        
        table.add_row("set target <host>", "Validates and binds a remote domain or host IP to the session framework.")
        table.add_row("load targets <file>", "Bulk imports target lines from a text file into the multi-scanning queue (Creates template if missing).")
        table.add_row("set ports <p1,p2...>", "Configures target assessment boundary limits manually.")
        table.add_row("show open <on/off>", "Filters the terminal results display to ONLY show active open ports.")
        table.add_row("show vulnerabilities", "Launches Student Roadmap Explaining WHY your targets are weak and how to audit them.")
        table.add_row("status", "Inspects active repository targets, memory scopes, and discovered endpoints.")
        table.add_row("ping", "Issues diagnostic ICMP packets and runs passive OS fingerprint profiling.")
        table.add_row("scan", "Runs targeted multi-threaded TCP scans based on the configured session ports.")
        table.add_row("master", "Automated Auto-Discovery Profile. Scans top 35 ports, extracts headers, and runs CVE tracking.")
        table.add_row("subdomains", "Initiates subdomain discovery and caches results directly into framework memory.")
        table.add_row("chain", "Tactical Pipeline Chain. Automatically runs port scans against all subdomains cached in memory.")
        table.add_row("exit", "Terminates the interactive session workspace safely.")
        console.print(table)

    def validate_and_set_target(self, host):
        ip_pattern = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
        domain_pattern = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$")
        
        if not ip_pattern.match(host) and not domain_pattern.match(host) and host != "localhost":
            console.print("[bold red][-] Input Validation Abort: Target input string contains illegal characters.[/bold red]")
            return False

        try:
            ip = socket.gethostbyname(host)
            self.target = host
            self.target_ip = ip
            console.print(f"[bold green][+] Input verified. Target assigned -> {self.target} ({self.target_ip})[/bold green]")
            self.calculate_network_latency()
            return True
        except socket.gaierror:
            console.print(f"[bold yellow][-] Network Resolution Exception: Unable to trace network paths for '{host}'.[/bold yellow]")
            return False

    def calculate_network_latency(self):
        start_time = datetime.now()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect_ex((self.target_ip, 80))
            sock.close()
            rtt = (datetime.now() - start_time).total_seconds()
            self.network_timeout = max(1.2, min(4.0, rtt * 3))
        except:
            self.network_timeout = 1.8  

    def load_targets_from_file(self, filename):
        if not os.path.exists(filename):
            console.print(f"[bold yellow][!] File '{filename}' not found. Let's create it for you automatically![/bold yellow]")
            with open(filename, "w", encoding="utf-8") as f:
                f.write("# E-TOOL Bulk Target File Template\n")
                f.write("# Type one IP address or website domain per line below:\n")
                f.write("localhost\n")
                f.write("example.com\n")
            console.print(f"[bold green][+] Created '{filename}' with template targets! Open this file in Kali to modify it anytime.[/bold green]")
            console.print("[bold cyan][Direction] Now run 'load targets targets.txt' again to process it![/bold cyan]")
            return

        try:
            with open(filename, "r", encoding="utf-8") as f:
                lines = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
            self.target_queue = lines
            console.print(f"[bold green][+] File parsed. Loaded {len(self.target_queue)} targets into execution queue.[/bold green]")
            
            for index, item in enumerate(self.target_queue, 1):
                console.print(f"\n[bold sky_blue3][▶ Processing Queue Asset {index}/{len(self.target_queue)}: {item}][/bold sky_blue3]")
                if self.validate_and_set_target(item):
                    self.run_port_scan(force_master=True)
        except Exception as e:
            console.print(f"[bold red][!] Error parsing target queue file: {e}[/bold red]")

    def set_ports(self, ports_string):
        try:
            parsed_ports = []
            for element in ports_string.split(","):
                cleaned = element.strip()
                if "-" in cleaned:
                    start_p, end_p = map(int, cleaned.split("-"))
                    parsed_ports.extend(range(start_p, end_p + 1))
                else:
                    parsed_ports.append(int(cleaned))
            self.active_ports = sorted(list(set(parsed_ports)))
            console.print(f"[bold green][+] Evaluation parameters customized manually.[/bold green]")
        except Exception:
            console.print("[bold yellow][-] Argument Exception: Input layout error.[/bold yellow]")

    def check_cve_vulnerabilities(self, port, banner):
        if banner and banner != "N/A" and "Response banner omitted" not in banner:
            for rule in VULN_VERSION_SIGNATURES:
                if re.search(rule["pattern"], banner, re.IGNORECASE):
                    return {"cve": rule["cve"], "severity": rule["severity"], "desc": rule["desc"]}
        
        generic_weaknesses = {
            21: {"cve": "CWE-319 (Cleartext Transmission)", "severity": "HIGH", "desc": "FTP transmits credentials in cleartext. Vulnerable to sniffing and brute-force attacks."},
            23: {"cve": "CWE-319 / Mitre ATT&CK T1043", "severity": "CRITICAL", "desc": "Telnet passes unencrypted traffic. Complete administrative session data can be easily captured."},
            80: {"cve": "OWASP Top 10 A05:2021", "severity": "MEDIUM", "desc": "Plain HTTP web interface active. Vulnerable to man-in-the-middle (MitM) traffic manipulation."},
            445: {"cve": "Risk of EternalBlue / MS17-010", "severity": "HIGH", "desc": "Exposed SMB shares are susceptible to network-level pivoting, null-sessions, and credential dumping."},
            3389: {"cve": "Risk of BlueKeep / CVE-2019-0708", "severity": "MEDIUM", "desc": "Remote Desktop interfaces are high-value targets for automated brute-force attacks."},
            8000: {"cve": "OWASP A01:2021-Broken Access Control", "severity": "MEDIUM", "desc": "Alternative development web instances commonly leak debug modes, internal directory structures, or source files."}
        }
        return generic_weaknesses.get(port, None)

    def triage_http_headers(self, target_ip, port):
        protocol = "https" if port in [443, 8443] else "http"
        url_host = f"{target_ip}:{port}" if port not in [80, 443] else target_ip
        url = f"{protocol}://{url_host}"
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (E-TOOL NextPhase Engine)'})
            with urllib.request.urlopen(req, timeout=self.network_timeout) as response:
                headers = response.info()
            findings = []
            if 'X-Frame-Options' not in headers:
                findings.append("- Vulnerability: Missing 'X-Frame-Options' header footprint (Clickjacking mapping)")
            if 'Content-Security-Policy' not in headers:
                findings.append("- Vulnerability: Missing 'Content-Security-Policy' context (Elevated XSS exposure)")
            if 'Server' in headers:
                findings.append(f"- Information Leak: Vendor Software Signature Leaked: '{headers['Server']}'")
            return "\n".join(findings) if findings else "- Configuration criteria met. Standard headers parsed securely."
        except Exception as e:
            return f"- Web transit connection timed out or rejected: {str(e)[:40]}"

    def display_educational_vulnerabilities(self):
        if not self.latest_scan_results:
            console.print("[bold yellow][-] No open ports found in command history. Run a 'scan' or 'master' first to load data arrays![/bold yellow]")
            return

        open_ports = [r for r in self.latest_scan_results if r['status'] == "OPEN"]
        if not open_ports:
            console.print("[bold green][+] Awesome news! Zero open connection footprints were discovered on your last execution node.[/bold green]")
            return

        console.print(Panel(f"[bold white]📚 STUDENT VULNERABILITY EDUCATION BLUEPRINT FOR: {self.target} [/bold white]", border_style="cyan"))
        
        for r in open_ports:
            p = r['port']
            vuln = self.check_cve_vulnerabilities(p, r['banner'])
            
            table = Table(show_header=False, box=None, padding=(0, 2))
            table.add_column("Key", style="bold cyan")
            table.add_column("Value")
            
            table.add_row("Port Profile:", f"[bold white]{p}/TCP - Running Service: {r['service']}[/bold white]")
            if vuln:
                table.add_row("Vulnerability Type:", f"[bold red]{vuln['cve']} [{vuln['severity']}][/bold red]")
                table.add_row("The Real Threat:", f"[dim white]{vuln['desc']}[/dim white]")
            
            if p in ADVICE_DB:
                table.add_row("Why It's Dangerous:", f"[italic yellow]{ADVICE_DB[p]['danger']}[/italic yellow]")
                table.add_row("How to Audit It:", f"{ADVICE_DB[p]['direction']}")
                cmd_clean = ADVICE_DB[p]['payload'].replace("{ip}", self.target_ip).replace("{target_url_or_ip}", self.target).replace("{target}", self.target)
                table.add_row("Next Phase Payload:", f"[bold light_salmon3]{cmd_clean}[/bold light_salmon3]")
            else:
                table.add_row("Next Phase Instruction:", f"Custom service discovered. Run a manual banner grab check using:\n[bold light_salmon3]nc -nv {self.target_ip} {p}[/bold light_salmon3]")

            console.print(Panel(table, border_style="red" if (vuln and vuln['severity'] in ['HIGH', 'CRITICAL']) else "yellow", title=f"Port {p} Security Analysis"))

    def scan_port_worker(self, target_ip, port, force_master):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.network_timeout)
        status = "CLOSED"
        banner = "N/A"
        script_out = "N/A"
        web_ports_list = [80, 443, 5000, 8000, 8080, 8081, 8443, 8888]
        
        try:
            res = sock.connect_ex((target_ip, port))
            if res == 0:
                status = "OPEN"
                try:
                    banner = sock.recv(1024).decode(errors="ignore").strip()
                except:
                    banner = "Response banner omitted"
                if not banner or banner.strip() == "":
                    banner = "Response banner omitted"
                
                if force_master and (port in web_ports_list):
                    script_out = self.triage_http_headers(target_ip, port)
                elif force_master:
                    script_out = f"Verification scan completed for standard {self.port_descriptions.get(port, 'Unknown')} protocol handshake."
            elif res in [11, 35, 115, 10060]:  
                status = "FILTERED"
        except socket.timeout:
            status = "FILTERED"
        except:
            status = "CLOSED"
        finally:
            sock.close()
        return {"port": port, "service": self.port_descriptions.get(port, "Unknown"), "status": status, "banner": banner, "script": script_out}

    def export_html_dashboard(self, results, open_nodes, host_context, host_ip):
        sanitized_target = host_context.replace(".", "_")
        current_date = datetime.now().strftime("%Y-%m-%d")
        html_filename = f"reports/dashboard_{sanitized_target}_{current_date}.html"
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>E-TOOL Audit Dashboard - {host_context}</title>
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 30px; }}
                .container {{ max-width: 1200px; margin: 0 auto; }}
                .header {{ background: #1e293b; padding: 25px; border-radius: 8px; border-left: 5px solid #38bdf8; margin-bottom: 25px; }}
                h1 {{ margin: 0; color: #f8fafc; font-size: 28px; }}
                .meta {{ color: #94a3b8; font-size: 14px; margin-top: 8px; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 15px; background: #1e293b; border-radius: 8px; overflow: hidden; }}
                th, td {{ padding: 14px; text-align: left; border-bottom: 1px solid #334155; }}
                th {{ background: #0f172a; color: #38bdf8; font-weight: 600; }}
                .badge {{ padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }}
                .badge-open {{ background: #16a34a; color: white; }}
                .badge-filtered {{ background: #ca8a04; color: white; }}
                .badge-closed {{ background: #dc2626; color: white; }}
                .badge-crit {{ background: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }}
                .card {{ background: #1e293b; padding: 20px; border-radius: 8px; margin-top: 25px; border: 1px solid #334155; }}
                pre {{ background: #0f172a; padding: 15px; border-radius: 6px; color: #38bdf8; overflow-x: auto; font-family: 'Courier New', Courier, monospace; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>E-TOOL Infrastructure Audit Report</h1>
                    <div class="meta">Target Host: <strong>{host_context}</strong> ({host_ip}) | Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
                </div>
                <h2>Network Port Architecture Mapping</h2>
                <table>
                    <thead>
                        <tr><th>Port Identifier</th><th>Audit Status</th><th>Service Protocol</th><th>Software Banner</th></tr>
                    </thead>
                    <tbody>
        """
        for r in results:
            if self.only_show_open and r['status'] != "OPEN":
                continue
            badge_class = f"badge-{r['status'].lower()}"
            html_content += f"""
                        <tr>
                            <td><strong>{r['port']}/TCP</strong></td>
                            <td><span class="badge {badge_class}">{r['status']}</span></td>
                            <td>{r['service']}</td>
                            <td><code>{r['banner']}</code></td>
                        </tr>
            """
        html_content += """
                    </tbody>
                </table>
                <h2>Tactical Next-Phase Penetration Playbook</h2>
        """
        for r in open_nodes:
            p = r['port']
            vuln_check = self.check_cve_vulnerabilities(p, r['banner'])
            html_content += f"""
                <div class="card">
                    <h3>Port {p} - Dedicated Next Phase Pivot Blueprint</h3>
            """
            if vuln_check:
                html_content += f"""
                <p><span class="badge badge-crit">WEAKNESS ALIGNED: {vuln_check['cve']} [{vuln_check['severity']}]</span><br>
                <em style="color: #f87171;">{vuln_check['desc']}</em></p>
                """
            if p in ADVICE_DB:
                clean_tip = re.sub(r'\[\/?[a-zA-Z0-9 _#]+\]', '', ADVICE_DB[p]["tip"])
                clean_tip = clean_tip.replace("{ip}", host_ip).replace("{target_url_or_ip}", host_context).replace("{target}", host_context)
                html_content += f"<p>{clean_tip.replace('\n', '<br>')}</p>"
            else:
                html_content += f"""
                <p>Custom port identified open. Run terminal testing hooks to trace asset internals manually:</p>
                <pre>nc -nv {host_ip} {p}</pre>
                """
            html_content += "</div>"
            
        html_content += """
            </div>
        </body>
        </html>
        """
        try:
            with open(html_filename, "w", encoding="utf-8") as html_file:
                html_file.write(html_content)
            console.print(f"[bold cyan][+] Standalone Web Dashboard Report deployed to: {html_filename}[/bold cyan]")
        except Exception as e:
            console.print(f"[bold red][!] Failed to export HTML Dashboard: {e}[/bold red]")

    def run_port_scan(self, target_host=None, target_ip_addr=None, force_master=False):
        exec_host = target_host if target_host else self.target
        exec_ip = target_ip_addr if target_ip_addr else self.target_ip
        
        if not exec_host or not exec_ip:
            console.print("[bold red][-] Pipeline Target Error: No execution targets bound to processing environment. Run 'set target <host>'.[/bold red]")
            return

        scan_scope = AUTO_MASTER_PORTS if force_master else self.active_ports
        console.print(f"[*] Auditing Target: [bold cyan]{exec_host}[/bold cyan] ({exec_ip}) over {len(scan_scope)} service contexts...")
        
        with ThreadPoolExecutor(max_workers=30) as executor:
            jobs = [executor.submit(self.scan_port_worker, exec_ip, p, force_master) for p in scan_scope]
            self.latest_scan_results = [j.result() for j in jobs if j.result() is not None]

        self.latest_scan_results.sort(key=lambda x: x['port'])

        table = Table(title=f"Infrastructure Telemetry Matrix: {exec_host}", title_style="bold grey70", header_style="bold sky_blue3")
        table.add_column("PORT IDENTIFIER", style="cyan")
        table.add_column("AUDIT STATUS", style="bold")
        table.add_column("MANAGED SERVICE", style="white")
        table.add_column("VERSION BANNER DATA", style="white")

        open_nodes = []
        for r in self.latest_scan_results:
            if self.only_show_open and r['status'] != "OPEN":
                continue
            if r['status'] == "OPEN":
                style_wrapper = "[bold green]OPEN[/bold green]"
                open_nodes.append(r)
                table.add_row(f"{r['port']}/tcp", style_wrapper, r['service'], r['banner'])
            elif r['status'] == "FILTERED":
                style_wrapper = "[bold yellow]FILTERED[/bold yellow]"
                table.add_row(f"{r['port']}/tcp", style_wrapper, r['service'], r['banner'])
            else:
                style_wrapper = "[bold red]CLOSED[/bold red]"
                table.add_row(f"{r['port']}/tcp", style_wrapper, r['service'], r['banner'])
            
        console.print(table)

        for r in open_nodes:
            vuln_check = self.check_cve_vulnerabilities(r['port'], r['banner'])
            if vuln_check:
                console.print(Panel(f"[bold red]⚠️  SECURITY WEAKNESS IDENTIFIED![/bold red]\n[bold white]Target Port {r['port']} matches profiling rules for: {vuln_check['cve']} ({vuln_check['severity']})[/bold white]\n[dim white]Description: {vuln_check['desc']}[/dim white]", border_style="red"))

        if open_nodes:
            self.export_html_dashboard(self.latest_scan_results, open_nodes, exec_host, exec_ip)
            console.print("[bold green][+] Infrastructure audit mapped! Type [bold yellow]'show vulnerabilities'[/bold yellow] to pull down an interactive educational security explanation block instantly![/bold green]\n")
        else:
            console.print("[grey70]Assessment complete. No listening public connection models found active.[/grey70]\n")

    def execute_ping(self):
        if not self.target:
            console.print("[bold yellow][-] Target undefined. Execute 'set target <host>'.[/bold yellow]")
            return
        console.print(f"[*] Dispatching validation packets to target tracking destination {self.target_ip}...")
        try:
            if os.name == 'nt':
                res = subprocess.run(["ping", "-n", "1", "-w", "2000", self.target_ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            else:
                res = subprocess.run(["ping", "-c", "1", "-W", "2", self.target_ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            output = res.stdout.decode(errors="ignore")
            if res.returncode == 0:
                ttl_match = re.search(r"ttl=(\d+)", output, re.IGNORECASE)
                os_guess = "Unknown Architecture Base"
                if ttl_match:
                    ttl = int(ttl_match.group(1))
                    if ttl <= 64: os_guess = "Linux / Unix Environments (Kernel Profile Match)"
                    elif ttl <= 128: os_guess = "Microsoft Windows Core Platforms (NT Architecture Match)"
                console.print(f"[bold green][+] System Active! Passive Fingerprint Analysis: {os_guess}[/bold green]")
            else:
                console.print("[bold yellow][-] Target host dropped ICMP frames. Perimeter firewalls may be filtering traffic.[/bold yellow]")
        except Exception as e:
            console.print(f"[bold red][!] Analyzer Exception: {e}[/bold red]")

    def discover_subdomains(self):
        if not self.target:
            console.print("[bold yellow][-] Target undefined. Execute 'set target <host>'.[/bold yellow]")
            return
        if "." not in self.target or self.target_ip.startswith("127."):
            console.print("[bold yellow][-] Architecture Exception: Subdomain tracking loops require public parent structures (e.g., target.com).[/bold yellow]")
            return

        console.print(f"[*] Mapping infrastructure surface boundaries for domain layout: {self.target}...")
        self.discovered_subdomains = []
        discovered_pairs = []

        def run_sub_worker(sub):
            full_domain = f"{sub}.{self.target}"
            try:
                ip = socket.gethostbyname(full_domain)
                return {"subdomain": full_domain, "ip": ip}
            except:
                return None

        with ThreadPoolExecutor(max_workers=20) as executor:
            results = executor.map(run_sub_worker, COMMON_SUBDOMAINS)
            
        for r in results:
            if r:
                discovered_pairs.append(r)
                self.discovered_subdomains.append(r['subdomain'])

        if discovered_pairs:
            table = Table(title=f"Visible Architecture Mapping Surface: {self.target}", title_style="bold grey70", header_style="bold sky_blue3")
            table.add_column("RESOLVED ZONE STRING", style="cyan")
            table.add_column("ASSIGNED ALLOCATION IP", style="green")
            for pair in discovered_pairs:
                table.add_row(pair['subdomain'], pair['ip'])
            console.print(table)
            console.print(f"[bold green][+] Asset mapping complete! Cached {len(self.discovered_subdomains)} live targets inside memory repository.[/bold green]")
            console.print("[bold cyan][Direction] Great discovery phase! Run the command 'chain' to instantly pass all these new sites into the port vulnerability engine automatically.[/bold cyan]")
        else:
            console.print("[bold grey70][!] Tracking complete. Zero architectural sub-assets uncovered via dictionary records.[/bold grey70]")

    def run_chained_pipeline(self):
        if not self.discovered_subdomains:
            console.print("[bold yellow][-] Data Pipeline Empty: No subdomains cached in memory. Run 'subdomains' first.[/bold yellow]")
            return

        console.print(Panel(f"[bold white]Launching Chained Operations Sequence... Passing {len(self.discovered_subdomains)} cached assets straight to the Multi-Threaded Port Scanner Engine.[/bold white]", border_style="sky_blue3"))
        for index, sub in enumerate(self.discovered_subdomains, 1):
            console.print(f"[bold sky_blue3][● Session Node Pipeline Execution {index}/{len(self.discovered_subdomains)}][/bold sky_blue3]")
            try:
                sub_ip = socket.gethostbyname(sub)
                self.run_port_scan(target_host=sub, target_ip_addr=sub_ip, force_master=True)
            except Exception as e:
                console.print(f"[bold red][!] Pipeline tracking connection dropped for asset context {sub}: {e}[/bold red]")

    def run_shell_loop(self):
        self.print_banner()
        while True:
            try:
                prompt = f"E-TOOL Recon ({self.target}) > " if self.target else "E-TOOL Recon > "
                user_input = input(prompt).strip()
                if not user_input: continue
                
                parts = user_input.split()
                cmd = parts[0].lower()
                
                if cmd == "exit":
                    console.print("[bold green][+] Workspace shell pipelines disconnected cleanly. Happy coding![/bold green]")
                    break
                elif cmd == "help": self.show_help()
                elif cmd == "status":
                    console.print(f"[*] Active Session Target Context: {self.target} ({self.target_ip})")
                    console.print(f"[*] Queue Buffer Status: Remaining items: {len(self.target_queue)}")
                    console.print(f"[*] Pipeline Memory Cache Status: Cached Subdomains: {len(self.discovered_subdomains)}")
                elif cmd == "show" and len(parts) >= 2 and parts[1].lower() == "vulnerabilities":
                    self.display_educational_vulnerabilities()
                elif cmd == "load" and len(parts) >= 3 and parts[1].lower() == "targets":
                    self.load_targets_from_file(parts[2])
                elif cmd == "show" and len(parts) >= 3 and parts[1].lower() == "open":
                    toggle_val = parts[2].lower()
                    self.only_show_open = (toggle_val == "on")
                    console.print(f"[bold green][+] Display Clean Filter Toggled Only Show Open ports: {self.only_show_open}[/bold green]")
                elif cmd == "set" and len(parts) >= 3:
                    sub_op = parts[1].lower()
                    val = " ".join(parts[2:])
                    if sub_op == "target": self.validate_and_set_target(val)
                    elif sub_op == "ports": self.set_ports(val)
                elif cmd == "ping": self.execute_ping()
                elif cmd == "scan": self.run_port_scan(force_master=False)
                elif cmd == "master": self.run_port_scan(force_master=True)
                elif cmd == "subdomains": self.discover_subdomains()
                elif cmd == "chain": self.run_chained_pipeline()
                else:
                    console.print("[bold yellow][-] Unrecognized tactical operator string. Query 'help'.[/bold yellow]")
            except (KeyboardInterrupt, EOFError):
                print()
                break

if __name__ == "__main__":
    shell = EToolShell()
    shell.run_shell_loop()
