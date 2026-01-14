import socket
import threading
import argparse
# import json

def listen(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((ip, port))
    s.listen(1)
    conn, addr = s.accept()
    print(f"Connected from {addr}")
    # cmd = json.dumps("Hello from server".encode())
    cmd = "ls".encode()
    conn.send(cmd)
    conn.close()

def main():
    parser = argparse.ArgumentParser(description="Server")
    parser.add_argument("--ip", default="127.0.01", help="ip server will listen on")
    parser.add_argument("--port", required=True, type=int, help="the port server will listen on")
    args = parser.parse_args()

    listen(args.ip, args.port)

if __name__ == "__main__":
    main()
