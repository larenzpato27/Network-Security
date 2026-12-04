import struct
import re
from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Handle_Value_Notification

PCAP_FILE = "capture-6.pcap"
TARGET_ACCESS_ADDR = 0xe8d59fc2
TARGET_HANDLE = 0x002e

def extract_flag():
    packets = rdpcap(PCAP_FILE)
    chunks = {}
    
    for pkt in packets:
        if pkt.haslayer(BTLE) and pkt[BTLE].access_addr == TARGET_ACCESS_ADDR:
            if pkt.haslayer(ATT_Handle_Value_Notification) and pkt[ATT_Handle_Value_Notification].gatt_handle == TARGET_HANDLE:
                value = pkt[ATT_Handle_Value_Notification].value
                seq = struct.unpack("<H", value[:2])[0]
                text = value[2:].decode("utf-8", errors="ignore")
                chunks[seq] = text
    
    log = "".join(chunks[seq] for seq in sorted(chunks.keys()))
    print(f"Unique chunks collected: {len(chunks)}")
    print("\nReassembled log:")
    print(log)

    match = re.search(r"netsec\{[^}]+\}", log)
    if match:
        return match.group(0)
    return None

if __name__ == "__main__":
    flag = extract_flag()
    print(f"\nFlag: {flag}")    