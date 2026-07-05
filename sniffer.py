from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from datetime import datetime

def packet_callback(packet):
    if IP in packet:
        print("=" * 70)
        print(f"Time             : {datetime.now().strftime('%H:%M:%S')}")
        print(f"Source IP        : {packet[IP].src}")
        print(f"Destination IP   : {packet[IP].dst}")

        if TCP in packet:
            print("Protocol         : TCP")
            print(f"Source Port      : {packet[TCP].sport}")
            print(f"Destination Port : {packet[TCP].dport}")
        elif UDP in packet:
            print("Protocol         : UDP")
            print(f"Source Port      : {packet[UDP].sport}")
            print(f"Destination Port : {packet[UDP].dport}")
        elif ICMP in packet:
            print("Protocol         : ICMP")
        else:
            print(f"Protocol Number  : {packet[IP].proto}")

        print(f"Packet Size      : {len(packet)} bytes")
        print(f"Summary          : {packet.summary()}")

print("=" * 70)
print("         CodeAlpha - Basic Network Sniffer")
print("=" * 70)
print("Capturing packets... Press Ctrl+C to stop.\n")

sniff(prn=packet_callback, store=False)