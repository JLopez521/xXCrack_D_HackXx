from scapy.all import IP, ICMP, sniff, rdpcap, wrpcap, TCP
# numpy, python-nmap, sklearn
import threading, queue
from collections import defaultdict

# sniff(filter="tcp", count=5, prn=lambda pkt: pkt.summary())



# packets = rdpcap("capture.pcap")  # Read packets from a file
# wrpcap("output.pcap", packet)    # Save packets to a file
class PacketCapture:
    def __init__(self):
        self.packet_queue = queue.Queue()
        self.stop_capture = threading.Event()

    def packet_callback(self, packet):
        if IP in packet and TCP in packet:
            self.packet_queue.put(packet)

    def start_capture(self, interface=None):
        def capture_thread():
            sniff(iface=interface, prn=self.packet_callback, store=0, stop_filter=lambda _: self.stop_capture.is_set())
        self.capture_thread = threading.Thread(target=capture_thread)
        self.capture_thread.start()

    def stop(self):
        self.stop_capture.set()
        self.capture_thread.join()

class TrafficAnalyzer:
    def __init__(self):
        self.connections = defaultdict(list)
        self.flow_stats = defaultdict(lambda: {
            'packet_count': 0,
            'byte_count': 0,
            'start_time': None,
            'last_time': None
        })

    def analyze_packet(self, packet):
        if IP in packet and TCP in packet:
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            port_src = packet[TCP].sport
            port_dst = packet[TCP].dport

            flow_key = (ip_src, ip_dst, port_src, port_dst)

            # Update flow statistics
            stats = self.flow_stats[flow_key]
            stats['packet_count'] += 1
            stats['byte_count'] += len(packet)
            current_time = packet.time

            if not stats['start_time']:
                stats['start_time'] = current_time
            stats['last_time'] = current_time

            return self.extract_features(packet, stats)

    def extract_features(self, packet, stats):
        flow_duration = stats['last_time'] - stats['start_time']
        duration_seconds = float(flow_duration)

        return {
            'packet_size': len(packet),
            'flow_duration': flow_duration,
            'packet_rate': stats['packet_count'] / duration_seconds if duration_seconds > 0 else 0.0,
            'byte_rate': stats['byte_count'] / duration_seconds if duration_seconds > 0 else 0.0,
            'tcp_flags': packet[TCP].flags,
            'window_size': packet[TCP].window
        }


def main(interface=None):
    capture = PacketCapture()
    analyzer = TrafficAnalyzer()

    capture.start_capture(interface)
    interface_name = interface if interface is not None else "default"
    print(f"Capturing TCP packets on interface '{interface_name}'. Press Ctrl+C to stop.")

    try:
        while True:
            try:
                packet = capture.packet_queue.get(timeout=1)
                features = analyzer.analyze_packet(packet)
                if features is not None:
                    print(features)
            except queue.Empty:
                continue
    except KeyboardInterrupt:
        print("\nStopping packet capture...")
    finally:
        capture.stop()
        print("Packet capture stopped.")


if __name__ == "__main__":
    main()
