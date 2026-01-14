import requests
import threading
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor

lock = threading.Lock()

def check_subdomain(subdomain, domain, output_file, timeout, debug_mode):
    url = f"http://{subdomain}.{domain}"  # Redirection if https (3xx)
    try:
        response = requests.get(url, timeout=int(timeout)) # allow_redirects = True (by default)
        with lock:
            print(f"[+] Discovered: {url} (Status: {response.status_code})")
            with open(output_file, "a") as f:
                f.write(f"{subdomain} - {url}\n")
    except requests.ConnectionError as e: # checking only connection error (in the case of 4xx, server is reachable)
        if debug_mode:
            with lock:
                print(f"[-] Connection failed for {subdomain}")
    except requests.Timeout:
        if debug_mode:
            with lock:
                print(f"[-] Timeout: {subdomain} took too long.")
    except KeyboardInterrupt:
        with lock:
            print("Interrupted! Halting")
            sys.exit(0)
    except Exception as e:
        if debug_mode:
            with lock:
                print(f"Unexpected error for {subdomain}: {e}")

def main():
    parser = argparse.ArgumentParser(description="Subdomain Enumeration")
    parser.add_argument("domain", help="The target domain name (or IP)")
    parser.add_argument("-i", "--input", default="subdomains.txt", help="File containing list of subdomains")
    parser.add_argument("-o", "--output", default="discovered_subdomains.txt", help="Reconnaissance output file")
    parser.add_argument("-t", "--timeout", type=float, default=3.0, help="Allowed time limit to try a connection")
    parser.add_argument("-w", "--workers", type=int, default=20, help="Maximum concurrent threads")
    parser.add_argument("-d", "--debug", action="store_true", help="Enable verbose error output")
    args = parser.parse_args()

    try:
        with open(args.input, "r") as file:
            subdomains = [line.strip() for line in file if line.strip()]
    except FileNotFoundError:
        print(f"Error: File '{args.input}' not found.")
        sys.exit(1)

    print(f"--- Starting enumeration on {args.domain} ---")
    if args.debug:
        print(f"--- Loaded {len(subdomains)} subdomains ---")
        print(f"--- Workers: {args.workers} ---")

    try:
        with open(args.output, "w") as file:
            file.write(f"Active subdomains for {args.domain}\n{'='*30}\n")
    except IOError as e:
        print(f"Error creating output file: {e}")
        sys.exit(1)
    
    try:
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            for subdomain in subdomains:
                executor.submit(check_subdomain, subdomain, args.domain, args.output, args.timeout, args.debug)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(0)

    print("\n--- Scan Complete ---")
    print(f"Results saved in {args.output}")

if __name__ == "__main__":
    main()

