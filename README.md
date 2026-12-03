# PRODIGY_CS_05
# Task 05: Network Packet Analyzer

A Python network packet analyzer built with Scapy for educational traffic inspection on authorized local networks. Captures IP packets and displays source IP, destination IP, transport protocol details, and a safe preview of payload data.

## Overview
- Captures a configurable batch of IP packets (15 packets by default) without storing raw captures to disk.
- Extracts and displays source and destination IP addresses.
- Identifies transport layers (TCP, UDP, ICMP) along with source and destination ports.
- Formats printable ASCII characters from packet payloads while masking non-printable bytes.

## Responsible Use Notice
Run this packet analyzer only on networks and devices you own or have explicit permission to monitor.

## Prerequisites
1. Python 3 installed.
2. Install Scapy:
   pip install scapy
3. On Windows, install Npcap (with WinPcap API-compatible Mode enabled) and run your terminal with Administrator privileges.

## How to Run
Run the script from an elevated terminal:

python packet_sniffer.py

Generate normal traffic (such as loading a webpage) while the script captures 15 packets and prints each packet's summary.
