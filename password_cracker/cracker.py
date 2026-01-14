import os
import sys
import argparse
import string
import itertools
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
from tqdm import tqdm

def check_hashes(target_hash, hash_type, passwords):
    for password in passwords:
        h = hashlib.new(hash_type, password.encode()).hexdigest()
        if h == target_hash:
            return password
    return None

def run_attack(target_hash, hash_type, passwords_iter, total, threads, batch_size, desc):
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {}
        found = False
        with tqdm(total=total, desc=desc, unit='pwd') as pbar:
            try:
                batch = []
                for password in passwords_iter:
                    if found:
                        break
                    batch.append(password)
                    if len(batch) >= batch_size:
                        future = executor.submit(check_hashes, target_hash, hash_type, batch)
                        futures[future] = len(batch)
                        batch = []
                        if len(futures) >= threads * 2:
                            for ft in as_completed(list(futures.keys())):
                                if found:
                                    break
                                result = ft.result()
                                chunk_len = futures.pop(ft, 1)
                                pbar.update(chunk_len)
                                if result:
                                    pbar.close()
                                    found = True
                                    for f in list(futures.keys()):
                                        f.cancel()
                                    print(f"\nPassword found: {result}")
                                    return result
                if batch:
                    future = executor.submit(check_hashes, target_hash, hash_type, batch)
                    futures[future] = len(batch)
                    batch = []
                for ft in as_completed(list(futures.keys())):
                    pbar.update(futures.pop(ft, 1))
                    result = ft.result()
                    if result:
                        pbar.close()
                        found = True
                        for f in list(futures.keys()):
                            f.cancel()
                        print(f"\nPassword found: {result}")
                        return result
            except KeyboardInterrupt:
                pbar.close()
                for f in list(futures.keys()):
                    f.cancel()
                print("\nInterrupted. Halting!")
                return None
    
    if "Dictionary" in desc:
        print("\nPassword not found in wordlist")
    else:
        print("\nPassword not found in the combination!")
    return None

def dictionary_attack(target_hash, hash_type, wordlist_path, threads):
    if not os.path.isfile(wordlist_path):
        print("Error: Wordlist not found: {wordlist_path}")
        sys.exit(1)
    with open(wordlist_path, 'r', encoding='latin-1') as f:
        total_lines = sum(1 for _ in f)
    print(f"Starting dictionary attack with {total_lines} passwords!")
    print(f"Using {threads} threads\n")
    batch_size = max(1, threads * 20)
    with open(wordlist_path, 'r', encoding='latin-1', errors='ignore') as f:
        passwords_iter = (line.strip() for line in f)
        return run_attack(target_hash, hash_type, passwords_iter, total_lines, threads, batch_size, "Dictionary Attack")

def bruteforce_attack(target_hash, algo, length, lowercase, uppercase, digits, symbols, threads):
    charset = ""
    if lowercase:
        charset += string.ascii_lowercase
    if uppercase:
        charset += string.ascii_uppercase
    if digits:
        charset += string.digits
    if symbols:
        charset += string.punctuation
    if not charset:
        charset = string.ascii_lowercase
        print("No charset specified, defaulting to lowercase")
    total_combinations = len(charset) ** length
    print("Starting brute-force attack")
    print(f"Charset: {charset[:20]}{'...' if len(charset) > 20 else ''}")
    print(f"Length: {length}")
    print(f"Total combinations: {total_combinations:,}")
    print(f"Using {threads} threads\n")
    batch_size = max(1, threads * 10)
    combinations = (''.join(combin) for combin in itertools.product(charset,repeat=length))
    return run_attack(target_hash, algo, combinations, total_combinations, threads, batch_size, "Brute Force Attack")

def main():
    parser = argparse.ArgumentParser(description="Hash Cracker Tool")
    parser.add_argument("target_hash", help="Target hash value (hex)")
    parser.add_argument("--hash-type", choices=['md5', 'sha1', 'sha256'], required=True, help="Hash algorithm")
    parser.add_argument("-w", "--wordlist", help="Wordlist file for dictionary attack")
    parser.add_argument("-b", "--bruteforce", action="store_true", help="Enable brute-force mode")
    parser.add_argument("-l", "--length", type=int, help="Password length for brute-force")
    parser.add_argument("--lowercase", action="store_true", help="Include lowercase letters (a-z)")
    parser.add_argument("--uppercase", action="store_true", help="Include uppercase letters (A-Z)")
    parser.add_argument("--digits", action="store_true", help="Include digits (0-9)")
    parser.add_argument("--symbols", action="store_true", help="Include symbols")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of threads to run")
    args = parser.parse_args()
    if not args.wordlist and not args.bruteforce:
        print("[!] Error: Must specify either --wordlist or --bruteforce")
        sys.exit(1)
    if args.wordlist and args.bruteforce:
        print("[!] Error: Cannot use both --wordlist and --bruteforce simultaneously")
        sys.exit(1)
    if args.bruteforce and not args.length:
        print("[!] Error: --length required for brute-force mode")
        sys.exit(1)
    try:
        if args.wordlist:
            dictionary_attack(args.target_hash, args.hash_type, args.wordlist, args.threads)
        elif args.bruteforce:
            bruteforce_attack(args.target_hash, args.hash_type, args.length, args.lowercase, args.uppercase, args.digits, args.symbols, args.threads)
    except KeyboardInterrupt:
        print("\n[!] Interrupted. Halting!")

if __name__ == "__main__":
    main()