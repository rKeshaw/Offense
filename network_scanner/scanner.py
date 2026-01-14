import os
import sys
import ipaddress
import socket
import scapy.all as scapy
import argparse
import time

def get_hostname(ip):
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except (socket.herror, socket.gaierror, socket.timeout):
        return "unknown"

def scan_network(network_cidr, timeout):
    print(f"[+] Scanning network: {network_cidr}")
    print("[+] Sending ARP requests...")
    
    arp_request = scapy.ARP(pdst=str(network_cidr)) # sending all ARP requests at once appeared to be faster
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_rqst_bc = broadcast / arp_request
    
    answered = scapy.srp(arp_rqst_bc, timeout=timeout, verbose=False)[0]
    
    results = []
    for sent, received in answered:
        results.append({
            'ip': received.psrc,
            'mac': received.hwsrc,
            'hostname': get_hostname(received.psrc)
        })
    
    return results

def display_results(results):
    if not results:
        print("[!] No active devices found.")
        return
    print(f"[*] Found {len(results)} active device(s)\n")
    results.sort(key=lambda x: ipaddress.ip_address(x['ip']))
    print('-' * 80)
    print(f"{'IP Address':<20} {'MAC Address':<20} {'Hostname':<40}")
    print('-' * 80)
    for device in results:
        print(f"{device['ip']:<20} {device['mac']:<20} {device['hostname']:<40}")
    print('-' * 80)

def main():
    parser = argparse.ArgumentParser(description="Network Scanner - ARP-based device discovery")
    parser.add_argument('network', help="Network address in CIDR notation (e.g., 123.123.123.123/24)")
    args = parser.parse_args()
    
    if os.geteuid() != 0:
        print("[!] Error: This script requires root privileges.")
        print("[!] Please run with sudo or as administrator.")
        sys.exit(1)
    
    try:
        network = ipaddress.ip_network(args.network, strict=False)
    except ValueError as e:
        print(f"[!] Error: Invalid CIDR notation - {e}")
        sys.exit(1)
    
    begin = time.time()
    results = scan_network(str(network), timeout=1)
    end = time.time()
    display_results(results)
    print("\n[+] Scan completed.")
    print(f"Time taken: {(end - begin):.2f} secs.\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
        sys.exit(1)
