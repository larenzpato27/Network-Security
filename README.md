# Network Security

**Author:** Lorenzo Petruso  
**Matriculation Number:** 71/10/00140  
**Course:** Network Security

---

## Overview

This repository contains the Python implementations, protocol servers, packet analysis scripts, and exploit tools developed for the **Network Security** laboratory assignments.

---

## Repository Structure

```text
Network-Security/
├── Lab/
│   ├── Lecture 01 - Network Architectures/
│   │   ├── Task 1 - TCP: line-based server/
│   │   ├── Task 2 - HTTP: mini API/
│   │   ├── Task 3 - HTTPS: TLS, session and mTLS/
│   │   ├── Task 4 - HTTP3: QUIC/
│   │   └── Task 5 - Onion: hidden service/
│   ├── Lecture 02 - Fingerprinting Techniques/
│   │   ├── Task 1 - Who is behind the NAT?/
│   │   └── Task 2 - Which app is calling home?/
│   ├── Lecture 03 - Wi-Fi Sec/
│   │   ├── Task 1 - Crack the office Wi-Fi/
│   │   └── Task 2 - Key reinstallation/
│   ├── Lecture 04 - IOT Security/
│   │   ├── Task 1 - GATT log/
│   │   └── Task 2 - Smart Lock/
│   └── report_petruso_lorenzo_00140.pdf
├── .gitignore
├── LICENSE
└── README.md
```
---

## Prerequisites & Setup

### System Tools
* **Python 3.10+**
* **Wireshark / `tshark`** (with IEEE 802.11 decryption and JA4 support)
* **Hashcat** & **`hcxtools`** (`hcxpcapngtool`)
* **Tor** (for Lab 1 Task 5 hidden service hosting)

### Python Dependencies
Install the required third-party libraries via `pip`:

```bash
pip install aioquic dpkt scapy
```