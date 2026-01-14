import os
import sys
import argparse
import getpass
from PyPDF2 import PdfReader, PdfWriter

def check_password_strength(password):
    if len(password) < 8:
        return "WEAK", "Password should be at least 8 characters long"

    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    score = sum([has_upper, has_lower, has_digit, has_special])

    if len(password) >= 12 and score >= 3:
        return "STRONG", "Good password strength"
    elif len(password) >= 8 and score == 2:
        return "MODERATE", "Consider adding more characters variety"
    else:
        return "WEAK", "Use a mix of uppercase, lowercase, numbers, and symbols"

def confirm_overwrite(filepath):
    if os.path.exists(filepath):
        response = input(f"[!] File '{filepath}' already exists. Overwrite? (y/n): ")
        return response.lower() in ['y', 'yes']
    return True

def encrypt_pdf(input_file, output_file, password):
    try:
        reader = PdfReader(input_file)
        writer = PdfWriter()

        for page in reader.pages:
            writer.add_page(page) # created in memory

        writer.encrypt(password)

        with open(output_file, "wb") as output:
            writer.write(output) # written to file

        print(f"PDF successfully encrypted and saved to {output_file}")

    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description="PDF Encryption Tool")
    parser.add_argument("input", help="Input PDF file")
    parser.add_argument("output", help="Output protected PDF file")
    args = parser.parse_args()

    if not os.path.isfile(args.input):
        print(f"Error: Input file '{args.input}' does not exist")
        sys.exit(1)

    if not confirm_overwrite(args.output):
        print(f"Operation cancelled")
        sys.exit(0)

    password = getpass.getpass("Enter password: ") # invisible on terminal

    strength, message = check_password_strength(password)

    print(f"Password strength: {strength} - {message}")

    if strength == "WEAK":
        pass_ = input("Weak password detected. Continue anyway? (y/n): ")
        if pass_.lower() not in ['y', 'yes']:
            print("Operation cancelled")
            sys.exit(0)
    
    password2 = getpass.getpass("Re-enter password: ") # if agreeing with weak password, then only re-enter
    if not password == password2:
        print("Error: Password do not match. Exiting!")
        sys.exit(1)
    
    encrypt_pdf(args.input, args.output, password)

if __name__ == "__main__":
    main()
