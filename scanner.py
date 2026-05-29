# ============================================
# Network Scanner - Stage 4: Report Generator
# By Joshua Obarisiagbon
# ============================================

import subprocess
import socket
import sys
from datetime import datetime

# Our service fingerprint map
COMMON_PORTS = {
    21:   "FTP — File Transfer (often misconfigured, risky)",
    22:   "SSH — Secure remote login",
    23:   "Telnet — Unencrypted remote login (DANGEROUS)",
    25:   "SMTP — Sending emails",
    53:   "DNS — Translates domain names to IPs",
    80:   "HTTP — Website (unencrypted)",
    443:  "HTTPS — Secure website",
    445:  "SMB — Windows file sharing (WannaCry used this!)",
    3306: "MySQL — Database server",
    3389: "RDP — Windows Remote Desktop",
    8080: "HTTP-ALT — Alternative web server",
    8443: "HTTPS-ALT — Alternative secure web",
}

def ping_host(ip):
    result = subprocess.run(
        ["ping", "-c", "1", "-W", "1", ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )
    return result.returncode == 0

def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except:
        return False

def scan_host_ports(ip):
    print(f"\n[*] Port scanning {ip}...")
    print("-" * 45)
    open_ports = []
    for port, service in COMMON_PORTS.items():
        sys.stdout.write(f"\r    Checking port {port}...    ")
        sys.stdout.flush()
        if scan_port(ip, port):
            open_ports.append((port, service))
            print(f"\n    [OPEN] Port {port}: {service}")
    if not open_ports:
        print(f"\n    No common ports open on {ip}")
    else:
        print(f"\n    Found {len(open_ports)} open port(s)")
    return open_ports

def save_report(results, base_ip, start, end, scan_start, scan_end):
    # We are going to WRITE a text file with our findings
    # This is what real SOC analysts do — document everything

    # Build the filename using timestamp
    # e.g. scan_report_2026-05-29_10-51-16.txt
    timestamp = scan_start.strftime('%Y-%m-%d_%H-%M-%S')
    filename = f"scan_report_{timestamp}.txt"

    # "with open" = opens a file safely
    # "w" = write mode (creates file if it doesn't exist)
    # "as f" = we call the file object "f" inside this block
    # when the block ends, Python automatically closes the file
    with open(filename, "w") as f:

        # f.write() writes text to the file
        # \n = new line character
        f.write("=" * 55 + "\n")
        f.write("   NETWORK SCAN REPORT\n")
        f.write("   By Joshua Obarisiagbon\n")
        f.write("=" * 55 + "\n\n")
        f.write(f"Target Range : {base_ip}.{start} to {base_ip}.{end}\n")
        f.write(f"Scan Started : {scan_start.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Scan Finished: {scan_end.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Live Hosts   : {len(results)}\n\n")
        f.write("=" * 55 + "\n")
        f.write("FINDINGS\n")
        f.write("=" * 55 + "\n\n")

        for ip, ports in results.items():
            f.write(f"Host: {ip}\n")
            if ports:
                f.write(f"  Status: ACTIVE — {len(ports)} open port(s)\n")
                for port, service in ports:
                    # Flag risky ports with a warning
                    # These are ports commonly exploited by attackers
                    risk = ""
                    if port in [21, 23, 445, 3389]:
                        risk = " ⚠️  RISKY — investigate"
                    f.write(f"  [OPEN] Port {port}: {service}{risk}\n")
            else:
                f.write("  Status: ACTIVE — no common ports open\n")
            f.write("\n")

        f.write("=" * 55 + "\n")
        f.write("RECOMMENDATIONS\n")
        f.write("=" * 55 + "\n")
        f.write("1. Investigate any unrecognised devices\n")
        f.write("2. Close any unnecessary open ports\n")
        f.write("3. Replace HTTP (port 80) with HTTPS (port 443)\n")
        f.write("4. Disable Telnet (port 23) if found — use SSH instead\n")
        f.write("5. Restrict RDP (port 3389) access if found\n")

    # Tell the user where the file was saved
    print(f"\n[+] Report saved to: {filename}")
    return filename

def full_scan(base_ip, start, end):
    print("=" * 55)
    print("   NETWORK SCANNER by Joshua Obarisiagbon")
    print("=" * 55)
    print(f"Target: {base_ip}.{start} to {base_ip}.{end}")

    # Record scan start time
    scan_start = datetime.now()
    print(f"Started: {scan_start.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 55)

    alive_hosts = []
    for i in range(start, end + 1):
        ip = f"{base_ip}.{i}"
        sys.stdout.write(f"\rChecking {ip}...    ")
        sys.stdout.flush()
        if ping_host(ip):
            alive_hosts.append(ip)
            print(f"\n[+] ALIVE: {ip}")

    print(f"\n[*] Found {len(alive_hosts)} live hosts")
    print("[*] Starting port scans...\n")

    results = {}
    for ip in alive_hosts:
        results[ip] = scan_host_ports(ip)

    # Record scan end time
    scan_end = datetime.now()

    # Print final report to screen
    print("\n" + "=" * 55)
    print("FINAL REPORT")
    print("=" * 55)
    for ip, ports in results.items():
        print(f"\nHost: {ip}")
        if ports:
            for port, service in ports:
                print(f"    [OPEN] {port} — {service}")
        else:
            print("    No common ports open")

    print("\n" + "=" * 55)
    print(f"Finished: {scan_end.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 55)

    # Save everything to a file
    save_report(results, base_ip, start, end, scan_start, scan_end)

# Run the scan on your home network
full_scan("192.168.0", 1, 20)