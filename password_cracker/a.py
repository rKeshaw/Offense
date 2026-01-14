import os
import sys
import argparse
import string
import itertools
import hashlib
from concurrent.futures import ProcessPoolExecutor, as_completed
# observed contradictory behavior with ThreadPoolExecutor. With the decrease in number of threads, the speed increased! ProcessPoolExecutor was at rescue!
from tqdm import tqdm

def try_candidates(target_hash, algorithm, candidates):
    hash_func = getattr(hashlib, algorithm)()
    for candidate in candidates:
        try:
            hash_func.update(candidate.encode('utf-8'))
            if hash_func.hexdigest() == target_hash:
                return candidate
            hash_func = getattr(hashlib, algorithm)()
        except Exception:
            print("[!] Unexpected error happened in try_candidates")
            continue
    return None

def dictionary_attack(target_hash, algorithm, wordlist_path, workers):
    if not os.path.isfile(wordlist_path):
        print(f"[!] Error: Wordlist not found: {wordlist_path}")
        sys.exit(1)
    with open(wordlist_path, 'r', encoding='latin-1') as f:
        total_lines = sum(1 for _ in f)
    print(f"[*] Starting dictionary attack with {total_lines} passwords!")
    print(f"[*] Using {workers} processes\n")
    batch_size = max(1, workers * 20)
    with ProcessPoolExecutor(max_workers=workers) as executor:
        futures = {}
        found = False
        with tqdm(total=total_lines, desc="Dictionary Attack", unit="pwd") as pbar:
            try:
                with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                    batch = []
                    for line in f:
                        if found:
                            break
                        password = line.strip()
                        batch.append(password)
                        if len(batch) >= batch_size:
                            future = executor.submit(try_candidates, target_hash, algorithm, batch)
                            futures[future] = len(batch)
                            batch = []
                            if len(futures) >= workers * 2:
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
                                        print(f"\n[+] Plaintext found: {result}")
                                        return result
                    if batch:
                        future = executor.submit(try_candidates, target_hash, algorithm, batch)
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
                        print(f"\n[+] Plaintext found: {result}")
                        return result
            except KeyboardInterrupt:
                pbar.close()
                for f in list(futures.keys()):
                    f.cancel()
                print("\n[!] Interrupted. Halting!")
                return None
    print("\n[-] Plaintext not found in wordlist")
    return None

def bruteforce_attack(target_hash, algorithm, length, lowercase, uppercase, digits, symbols, workers):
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
        print("[*] No charset specified, defaulting to lowercase")
    total_combinations = len(charset) ** length
    print("[*] Starting brute-force attack")
    print(f"[*] Charset: {charset[:20]}{'...' if len(charset) > 20 else ''}")
    print(f"[*] Length: {length}")
    print(f"[*] Total combinations: {total_combinations:,}")
    print(f"[*] Using {workers} processes\n")
    batch_size = max(1, workers * 10)
    combinations = (''.join(combin) for combin in itertools.product(charset,repeat=length))
    with ProcessPoolExecutor(max_workers=workers) as executor:
        futures = {}
        found = False
        with tqdm(total=total_combinations, desc="Brute Froce Attack", unit="pwd") as pbar:
            try:
                batch = []
                for password in combinations:
                    if found:
                        break
                    batch.append(password)
                    if len(batch) >= batch_size:
                        future = executor.submit(try_candidates, target_hash, algorithm, batch)
                        futures[future] = len(batch)
                        batch = []
                        if len(futures) >= workers * 2:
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
                                    print(f"\n[+] Plaintext found: {result}")
                                    return result
                if batch:
                    future = executor.submit(try_candidates, target_hash, algorithm, batch)
                    futures[future] = len(batch)
                    batch = []
                for ft in as_completed(list(futures.keys())):
                    chunk_len = futures.pop(ft, 1)
                    pbar.update(chunk_len)
                    result = ft.result()
                    if result:
                        pbar.close()
                        found = True
                        for f in list(futures.keys()):
                            f.cancel()
                        print(f"\n[+] Plaintext found: {result}")
                        return result
            except KeyboardInterrupt:
                pbar.close()
                for f in list(futures.keys()):
                    f.cancel()
                print("\n[!] Interrupted. Halting!")
                return None
    print("\n[-] Plaintext not found in the combination!")
    return None

def main():
    parser = argparse.ArgumentParser(description="Hash Cracker Tool")
    parser.add_argument("hash", help="Target hash value")
    parser.add_argument("-a", "--algorithm", choices=['md5', 'sha1', 'sha256'], required=True, help="Hash algorithm (md5, sha1, or sha256)")
    parser.add_argument("-w", "--wordlist", help="Wordlist file for dictionary attack")
    parser.add_argument("-b", "--bruteforce", action="store_true", help="Enable brute-force mode")
    parser.add_argument("-l", "--length", type=int, help="Password length for brute-force")
    parser.add_argument("--lowercase", action="store_true", help="Include lowercase letters (a-z)")
    parser.add_argument("--uppercase", action="store_true", help="Include uppercase letters (A-Z)")
    parser.add_argument("--digits", action="store_true", help="Include digits (0-9)")
    parser.add_argument("--symbols", action="store_true", help="Include symbols")
    parser.add_argument("-p", "--processes", type=int, default=10, help="Number of processes to run")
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
            dictionary_attack(args.hash, args.algorithm, args.wordlist, args.processes)
        elif args.bruteforce:
            bruteforce_attack(args.hash, args.algorithm, args.length, args.lowercase, args.uppercase, args.digits, args.symbols, args.processes)
    except KeyboardInterrupt:
        print("\n[!] Interrupted. Halting!")
if __name__ == "__main__":
    main()
