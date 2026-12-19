# Python Packet Sniffer

A simple packet sniffer written in **Python** with **Scapy**. It captures live network packets and shows useful details about each packet, so you can see what traffic is moving on a network.

This project was built during my Cyber Security internship at CodeAlpha.

## What it does

- Captures live packets on a network interface
- Shows source and destination IP addresses and MAC addresses
- Identifies the protocol (TCP, UDP, ICMP)
- Shows source and destination ports for TCP and UDP
- Prints payload data when a packet carries it
- Shows a summary of each packet in the terminal

## Tools used

- Python 3
- Scapy
- Wireshark (to compare and check captured traffic)

## How it works

1. Scapy's `sniff()` function listens on the chosen network interface.
2. For every packet, the `process_packet` function checks which layers the packet has (IP, TCP, UDP, ICMP).
3. The tool prints the packet details and payload in a clear format.
4. A BPF filter can be used to capture only the traffic you want, for example `tcp port 80`.

## How to run

Install Scapy:

```bash
pip install scapy
```

Run the sniffer (administrator / root rights are usually needed to capture packets):

```bash
python "packet sniffer.py"
```

## Note

This software is provided for educational and legitimate network monitoring purposes only. The developer is not responsible for any misuse of this tool. Users must ensure compliance with all applicable laws and network policies.

## Author

Zahra Bibi — Cyber Security & Digital Forensics student at The Islamia University of Bahawalpur.

Portfolio: https://zahra-bibi.netlify.app
