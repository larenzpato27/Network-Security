import socket
import threading
import struct
import zlib

HOST = "0.0.0.0"
PORT = 9101

CHALLENGE_HANDLE = 0x0040
COMMAND_HANDLE = 0x0043
STATUS_HANDLE = 0x0045
OPEN_OPCODE = 0x01
KEY = bytes.fromhex("077487662556ba33f99edc")

current_counter = 827
counter_lock = threading.Lock()

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def build_frame(opcode, counter, challenge_bytes):
    plain_prefix = bytes([opcode]) + struct.pack("<H", counter) + challenge_bytes
    crc_bytes = struct.pack("<I", zlib.crc32(plain_prefix))
    plaintext = plain_prefix + crc_bytes
    return xor_bytes(plaintext, KEY)

def handle_client(client_socket, client_address):
    print(f"Connection established with {client_address}.")
    global current_counter
    buffer = ""

    try:
        while True:
            try:
                data = client_socket.recv(1024)
            except ConnectionResetError:
                break

            if not data:
                break

            buffer += data.decode("utf-8", errors="ignore")
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                message = line.strip()
                if not message:
                    continue

                print(f"Received: {message}")
                parts = message.split()

                if len(parts) == 3 and parts[0] == "NOTIFY":
                    handle = int(parts[1], 16)
                    payload = bytes.fromhex(parts[2])

                    if handle == CHALLENGE_HANDLE:
                        with counter_lock:
                            current_counter += 1
                            cnt = current_counter

                        frame = build_frame(OPEN_OPCODE, cnt, payload)
                        response = f"WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}\n"
                        client_socket.sendall(response.encode("utf-8"))
                        print(f"Sending: {response.strip()}")

                    elif handle == STATUS_HANDLE:
                        dec_status = xor_bytes(payload, KEY)
                        print(f"Decrypted status: status={hex(dec_status[0])}, counter={struct.unpack('<H', dec_status[1:3])[0]}")

    except Exception as e:
        print(f"Error handling client {client_address}: {e}")
    finally:
        print(f"Client {client_address} disconnected.")
        client_socket.close()

def run_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server.bind((HOST, PORT))
    server.listen(5)

    print(f"Listening on port {PORT}...")

    while True:
        client_socket, client_address = server.accept()
        thread = threading.Thread(target=handle_client, args=(client_socket, client_address), daemon=True)
        thread.start()

if __name__ == "__main__":
    try:
        run_server()
    except KeyboardInterrupt:
        print("Shutting down server.")