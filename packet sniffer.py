from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
import argparse
import pyfiglet
from datetime import datetime
import sys

def list_interfaces():
    """List all available network interfaces"""
    print("\nAvailable network interfaces:")
    for interface in get_if_list():
        print(f" - {interface}")
    print()

def packet_handler(packet):
    """Process each captured packet and display relevant information"""
    print("\n" + "="*50)
    print(f"[*] New Packet Captured at {datetime.now()}")
    print("="*50)
    
    if Ether in packet:
        print("\n[ Ethernet Frame ]")
        print(f"Source MAC: {packet[Ether].src}")
        print(f"Destination MAC: {packet[Ether].dst}")
        print(f"Ethernet Type: 0x{packet[Ether].type:04x}")
    
    if IP in packet:
        print("\n[ IP Header ]")
        print(f"Source IP: {packet[IP].src}")
        print(f"Destination IP: {packet[IP].dst}")
        print(f"Protocol: {packet[IP].proto}")
        print(f"TTL: {packet[IP].ttl}")
        
        if TCP in packet:
            print("\n[ TCP Segment ]")
            print(f"Source Port: {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")
            print(f"Sequence Number: {packet[TCP].seq}")
            print(f"Acknowledgment Number: {packet[TCP].ack}")
            print(f"Flags: {packet[TCP].flags}")
            
            if packet[TCP].payload:
                payload = bytes(packet[TCP].payload)
                print("\n[ Payload ]")
                print(f"Length: {len(payload)} bytes")
                print("Hex Dump:")
                print(hexdump(payload, dump=True))
                
        elif UDP in packet:
            print("\n[ UDP Datagram ]")
            print(f"Source Port: {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")
            
            if packet[UDP].payload:
                payload = bytes(packet[UDP].payload)
                print("\n[ Payload ]")
                print(f"Length: {len(payload)} bytes")
                print("Hex Dump:")
                print(hexdump(payload, dump=True))
    
    print("\n" + "="*50 + "\n")

def start_sniffing(interface, count, filter_exp):
    """Start packet capture on specified interface"""
    print(f"[*] Starting packet capture on interface {interface}")
    print(f"[*] Filter: {filter_exp if filter_exp else 'None'}")
    print("[*] Press Ctrl+C to stop\n")
    
    try:
        sniff(iface=interface, prn=packet_handler, count=count, filter=filter_exp)
    except KeyboardInterrupt:
        print("\n[*] Stopping packet capture...")
    except Exception as e:
        print(f"[!] Error: {e}")
        print("[!] The interface may not exist or you may need admin privileges")
        list_interfaces()
        sys.exit(1)

def main():
    banner = pyfiglet.figlet_format("Packet Sniffer", font="slant")
    print(banner)
    print("Network Traffic Analyzer")
    print("=" * 80 + "\n")
    
    parser = argparse.ArgumentParser(description="Network Packet Sniffer")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on")
    parser.add_argument("-c", "--count", type=int, help="Number of packets to capture (0 for unlimited)", default=0)
    parser.add_argument("-f", "--filter", help="BPF filter to apply", default="")
    
    args = parser.parse_args()
    
    if not args.interface:
        print("[!] Error: No interface specified")
        list_interfaces()
        parser.print_help()
        sys.exit(1)
    
    try:
        start_sniffing(args.interface, args.count, args.filter)
    except PermissionError:
        print("\n[!] Error: Need root/admin privileges to capture packets")
        print("[!] Try running with sudo (Linux/macOS) or as Administrator (Windows)")

if __name__ == "__main__":
    main()