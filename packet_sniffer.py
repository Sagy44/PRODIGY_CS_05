from scapy.all import IP, TCP, UDP, ICMP, Raw, sniff


def get_protocol_name(packet) -> str:
    if packet.haslayer(TCP):
        return f"TCP (port {packet[TCP].sport} -> {packet[TCP].dport})"
    if packet.haslayer(UDP):
        return f"UDP (port {packet[UDP].sport} -> {packet[UDP].dport})"
    if packet.haslayer(ICMP):
        return "ICMP"
    return f"IP Protocol #{packet[IP].proto}"


def format_payload(packet, max_len: int = 60) -> str:
    if not packet.haslayer(Raw):
        return "<No payload>"
    raw_bytes = bytes(packet[Raw].load)
    preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw_bytes[:max_len])
    suffix = "..." if len(raw_bytes) > max_len else ""
    return f"{preview}{suffix} ({len(raw_bytes)} bytes)"


def inspect_packet(packet) -> None:
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    protocol = get_protocol_name(packet)
    payload = format_payload(packet)

    print(f"{src_ip}  -->  {dst_ip}  |  {protocol}")
    print(f"    Payload: {payload}\n")


def main() -> None:
    print("=== Network Packet Analyzer ===")
    print("Capturing 15 IP packets on your authorized local network...\n")
    sniff(filter="ip", prn=inspect_packet, count=15, store=False)
    print("Capture complete.")


if __name__ == "__main__":
    main()