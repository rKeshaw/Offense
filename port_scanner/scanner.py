import sys
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import time
import datetime
import threading

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
RESET = "\033[0m"

service_lock = threading.Lock()

def get_service_name(port, protocol):
    with service_lock:
        try:
            return socket.getservbyport(port, protocol)
        except:
            return "unknown"

def get_banner(sock):
    try:
        sock.settimeout(2)
        banner = sock.recv(1024).decode().strip()
        return banner
    except:
        return ""

def scan_port_tcp(target, port, timeout):
    service = get_service_name(port, 'tcp')  

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        if result == 0:
            banner = get_banner(sock)
            sock.close()
            return (port, service, "open", banner, 'tcp')
    except socket.timeout:
        sock.close()
        return (port, service, "filtered", "", 'tcp')
    except:
        pass
    sock.close()
    return None

def scan_port_udp(target, port, timeout):
    service = get_service_name(port, 'udp')  

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(b'\x00', (target, port))
        try:
            data, addr = sock.recvfrom(1024)
            banner = data.decode('utf-8', errors='ignore').strip()
            sock.close()
            return (port, service, "open", banner, 'udp')
        except socket.timeout:
            sock.close()
            return (port, service, "open|filtered", "", 'udp')
    except socket.error as e:
        sock.close()
        return None
    
def port_scan(target, port_list, protocol, workers, timeout):
    results = []
    futures = []
    total_ports = len(port_list) * (2 if protocol == 'both' else 1)
    scanned = 0

    try:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            if protocol in ['tcp', 'both']:
                futures.extend([executor.submit(scan_port_tcp, target, port, timeout) for port in port_list])
            if protocol in ['udp', 'both']:
                futures.extend([executor.submit(scan_port_udp, target, port, timeout) for port in port_list])

            for future in as_completed(futures):
                scanned += 1
                sys.stdout.write(f"\r{CYAN}Progress: {scanned}/{total_ports}{RESET}")
                sys.stdout.flush()
                result = future.result()
                if result:
                    results.append(result)
    except KeyboardInterrupt:
        print(f"\n\n{YELLOW}Scan interrupted. Displaying partial results...{RESET}\n")
        executor.shutdown(wait=False, cancel_futures=True)

    print()
    print()
    return results

def format_results(results):
    if not results:
        print(f"{RED}No open ports found.{RESET}")
        return

    print(f"{BLUE}{'Port':<8} {'Service':<18} {'State':<15} {'Banner'}{RESET}")
    print(f"{BLUE}{'-' * 70}{RESET}")
    for port, service, state, banner, proto in sorted(results):
        color = GREEN if state == "open" else YELLOW
        color_ser = CYAN if service == "unknown" else BLUE
        banner_display = banner[:50] + "..." if len(banner) > 50 else banner
        port = f"{port}/{proto}"
        print(f"{color}{port:<8}{RESET} {color_ser}{service:<18}{RESET} {color}{state:<15}{RESET} {banner_display}")

def main():
    parser = argparse.ArgumentParser(description="Port Scanner")
    parser.add_argument('target', help="Target IP or hostname")
    parser.add_argument('-p', '--ports', help="Port range (e.g., 1-1024 or 80,443,8080)", required=True)
    parser.add_argument('-proto', '--protocol', choices=['tcp', 'udp', 'both'], default='tcp', help="Protocol to scan (default: tcp)")
    parser.add_argument('-t', '--threads', type=int, default=100, help='Number of threads (default: 100)')
    parser.add_argument('--timeout', type=float, default=1.5, help="Socket timeout in seconds (default: 1.5)")
    args = parser.parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror as e:
        print(f"{RED}Failed to resolve hostname '{args.target}': {e}{RESET}")
        sys.exit(1)

    port_list = []
    try:
        if '-' in args.ports:
            start, end = map(int, args.ports.split('-'))
            if start < 1 or end > 65535 or start > end:
                raise ValueError
            port_list = list(range(start, end + 1))
        elif ',' in args.ports:
            port_list = [int(p.strip()) for p in args.ports.split(',')]
            if any(p < 1 or p > 65535 for p in port_list):
                raise ValueError
        else:
            port = int(args.ports)
            if port < 1 or port > 65535:
                raise ValueError
            port_list = [port]
    except ValueError:
        print(f"{RED}Invalid port specification. Use format: 1-1024 or 80,443,8080{RESET}")
        sys.exit(1)

    try:
        print(f"\nStarting port scan on {args.target}")
        print(f"Ports on scan: {len(port_list)}")
        print(f"Scan started at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("Scanning...\n")

        begin = time.time()
        output = port_scan(ip, port_list, args.protocol, args.threads, args.timeout)
        end = time.time()
        total_time = end - begin

        format_results(output)

        print(f"\nScan completed. Total time taken: {total_time:.2f}s")
    except KeyboardInterrupt:
        print(f"\n\n{RED}Program terminated.{RESET}")
        sys.exit(0)

if __name__ == "__main__":
    main()
