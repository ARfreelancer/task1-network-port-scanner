# Task 1 - Network Port Scanner 🛡️

## 📌 Objective
Scan local network to find open ports and identify security risks.

## 🛠️ Tools Used
- Nmap (network scanner)
- Python 3 with python-nmap library
- Wireshark (optional)

## 📂 Files
| File | Description |
|------|-------------|
| scanner.py | Python script to scan and report |
| scan_results.txt | Raw Nmap output |
| scan_report.txt | Python generated report |
| screenshot.png | Screenshot of scan running |

## ▶️ How to Run
1. Install Nmap from nmap.org
2. Install library: pip install python-nmap
3. Edit target IP in scanner.py
4. Run: python scanner.py

## 🔍 Key Concepts Learned
- What open ports are and why they matter
- How TCP SYN scan works
- How to identify security risks from open ports
- Network reconnaissance basics

## ⚠️ Security Risks Found
- Port 22 (SSH) → Brute force risk
- Port 80 (HTTP) → Unencrypted traffic
- Port 3389 (RDP) → Remote attack target
