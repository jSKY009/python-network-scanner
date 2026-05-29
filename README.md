# Python Network Scanner

A command-line network reconnaissance tool built in Python by Joshua Obarisiagbon.

## What it does
- Discovers all live hosts on a network using ICMP ping sweeps
- Performs TCP port scanning on discovered hosts
- Identifies running services using a service fingerprint map
- Generates a professional scan report with findings and recommendations

## Skills demonstrated
- Python scripting (subprocess, socket, datetime modules)
- Network fundamentals (TCP/IP, ports, services, ICMP)
- Security concepts (network enumeration, service fingerprinting)
- File I/O (automated report generation)

## How to run
python3 scanner.py

## Sample output
- Discovers live hosts (ping sweep)
- Scans 12 common ports per host
- Saves timestamped report to scan_report_YYYY-MM-DD.txt

## Author
Joshua Obarisiagbon — MSc Cyber Security, Teesside University
GitHub: github.com/jSKY009