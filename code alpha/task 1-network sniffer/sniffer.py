from scapy.all import sniff, IP, TCP, UDP
import threading

running = False
packet_count = 0

def process_packet(packet, callback, filter_type):
    global packet_count
    
    if packet.haslayer(IP):
        proto = "OTHER"

        if packet.haslayer(TCP):
            proto = "TCP"
        elif packet.haslayer(UDP):
            proto = "UDP"

        if filter_type != "ALL" and proto != filter_type:
            return

        packet_count += 1

        data = {
            "src": packet[IP].src,
            "dst": packet[IP].dst,
            "proto": proto,
            "count": packet_count
        }

        callback(data)

def start_sniffing(callback, filter_type):
    global running
    running = True

    def sniff_thread():
        sniff(prn=lambda p: process_packet(p, callback, filter_type), stop_filter=lambda x: not running)

    threading.Thread(target=sniff_thread, daemon=True).start()

def stop_sniffing():
    global running
    running = False