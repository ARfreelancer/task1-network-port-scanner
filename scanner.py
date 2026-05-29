import nmap
import datetime

# -------------------------------------------------
#   NETWORK PORT SCANNER
#   Cyber Security Internship - Task 1
# -------------------------------------------------

# Risky ports dictionary
RISKY_PORTS = {
    21:   "FTP - Sends data in plain text, easy to intercept!",
    22:   "SSH - Can be brute forced if weak password!",
    23:   "Telnet - Very insecure, sends everything unencrypted!",
    25:   "SMTP - Mail server, can be abused for spam!",
    80:   "HTTP - Unencrypted web traffic!",
    443:  "HTTPS - Encrypted but check SSL certificate!",
    3306: "MySQL - Database exposed, very dangerous!",
    3389: "RDP - Remote Desktop, common attack target!",
    8080: "HTTP Alternate - Often misconfigured!"
}

def print_banner():
    print("=" * 55)
    print("        NETWORK PORT SCANNER")
    print("        Cyber Security Internship - Task 1")
    print("        Scan Time: " + str(datetime.datetime.now()))
    print("=" * 55)

def get_risk(port):
    if port in RISKY_PORTS:
        return "WARNING: " + RISKY_PORTS[port]
    return "No known risk"

def run_scan(target):
    print("\n[*] Starting scan on: " + target)
    print("[*] Please wait...\n")

    scanner = nmap.PortScanner()
    scanner.scan(hosts=target, arguments='-sV --open')

    results = []
    total_ports = 0

    for host in scanner.all_hosts():
        print("-" * 55)
        print("[+] Device IP : " + host)
        print("    Status    : " + scanner[host].state())

        for protocol in scanner[host].all_protocols():
            ports = scanner[host][protocol].keys()
            for port in sorted(ports):
                service = scanner[host][protocol][port]['name']
                state   = scanner[host][protocol][port]['state']
                risk    = get_risk(port)

                print("\n    Port    : " + str(port) + "/" + protocol)
                print("    Service : " + service)
                print("    State   : " + state)
                print("    Risk    : " + risk)

                total_ports += 1
                results.append({
                    "host":    host,
                    "port":    port,
                    "service": service,
                    "state":   state,
                    "risk":    risk
                })

    return results, total_ports

def save_report(results, target, total_ports):
    filename = "scan_report.txt"
    # encoding="utf-8" fixes the Windows encoding error
    with open(filename, "w", encoding="utf-8") as f:
        f.write("=" * 55 + "\n")
        f.write("NETWORK SCAN REPORT\n")
        f.write("Target : " + target + "\n")
        f.write("Date   : " + str(datetime.datetime.now()) + "\n")
        f.write("=" * 55 + "\n\n")

        current_host = ""
        for r in results:
            if r['host'] != current_host:
                current_host = r['host']
                f.write("\n[Device] " + current_host + "\n")
                f.write("-" * 40 + "\n")
            f.write("  Port    : " + str(r['port']) + "\n")
            f.write("  Service : " + r['service'] + "\n")
            f.write("  State   : " + r['state'] + "\n")
            f.write("  Risk    : " + r['risk'] + "\n\n")

        f.write("=" * 55 + "\n")
        f.write("Total Open Ports Found: " + str(total_ports) + "\n")
        f.write("=" * 55 + "\n")

    print("\n[OK] Report saved to: " + filename)

# ---- MAIN ----------------------------------------
if __name__ == "__main__":
    print_banner()

    # Change this to YOUR IP range from ipconfig!
    target = "10.119.189.0/24"

    results, total_ports = run_scan(target)

    print("\n" + "=" * 55)
    print("  Scan Complete!")
    print("  Total Open Ports Found : " + str(total_ports))
    print("=" * 55)

    save_report(results, target, total_ports)
