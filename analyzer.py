import json
import time
from collections import Counter
import matplotlib.pyplot as plt
import matplotlib.animation as animation

class SimpleAnalyzer:
    def __init__(self, file="packets.jsonl"):
        self.file = file
        self.pos = 0
        self.protocols = Counter()
        self.top_ips = Counter()
        self.top_ports = Counter()
        self.total = 0

    def read_new(self):
        try:
            with open(self.file, 'r') as f:
                f.seek(self.pos)
                for line in f:
                    if line.strip():
                        try:
                            pkt = json.loads(line)
                            self.total += 1
                            if 'l4' in pkt:
                                self.protocols[pkt['l4']] += 1
                            if 'dst' in pkt:
                                self.top_ips[pkt['dst']] += 1
                            # The service has the lower port, the client gets a high random one.
                            # So a question and its answer are counted as the same service.
                            port = min(pkt.get('sport', 0), pkt.get('dport', 0))
                            if port > 0:
                                if port == 80:
                                    self.top_ports['HTTP'] += 1
                                elif port == 443:
                                    self.top_ports['HTTPS'] += 1
                                elif port == 53:
                                    self.top_ports['DNS'] += 1
                                elif port == 22:
                                    self.top_ports['SSH'] += 1
                                else:
                                    self.top_ports[f'Port {port}'] += 1
                        except:
                            pass
                self.pos = f.tell()
        except FileNotFoundError:
            pass

analyzer = SimpleAnalyzer()

fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15, 5))
fig.suptitle('Network Traffic Analysis', fontsize=16, fontweight='bold')

def update(frame):
    analyzer.read_new()
    ax1.clear()
    ax2.clear()
    ax3.clear()

    if analyzer.protocols:
        labels = list(analyzer.protocols.keys())
        sizes = list(analyzer.protocols.values())
        colors = ['#ff6b6b', '#4ecdc4', '#95e1d3', '#f7dc6f']
        ax1.pie(sizes, labels=labels, autopct='%1.1f%%',
                colors=colors, startangle=90)
        ax1.set_title(f'Protocols\n(Total: {analyzer.total})')
    else:
        ax1.text(0.5, 0.5, 'Waiting for packets...',
                 ha='center', va='center', fontsize=12)
        ax1.set_title('Protocols')

    if analyzer.top_ips:
        top5 = analyzer.top_ips.most_common(5)
        ips = [ip[:15] for ip, _ in top5]
        counts = [count for _, count in top5]
        ax2.barh(ips, counts, color='steelblue')
        ax2.set_xlabel('Packets')
        ax2.set_title('Top 5 Destinations')
        ax2.invert_yaxis()
    else:
        ax2.text(0.5, 0.5, 'No data yet...',
                 ha='center', va='center', fontsize=12)
        ax2.set_title('Top Destinations')

    if analyzer.top_ports:
        top5 = analyzer.top_ports.most_common(5)
        services = [svc for svc, _ in top5]
        counts = [count for _, count in top5]
        colors_map = {'HTTP': '#e74c3c', 'HTTPS': '#27ae60',
                      'DNS': '#3498db', 'SSH': '#f39c12'}
        bar_colors = [colors_map.get(s, '#95a5a6') for s in services]
        ax3.barh(services, counts, color=bar_colors)
        ax3.set_xlabel('Connections')
        ax3.set_title('Top 5 Services')
        ax3.invert_yaxis()
    else:
        ax3.text(0.5, 0.5, 'No data yet...',
                 ha='center', va='center', fontsize=12)
        ax3.set_title('Top Services')

    plt.tight_layout()

print("=" * 60)
print("  Simple Network Traffic Analyzer")
print("=" * 60)
print("\nReading from: packets.jsonl")
print("Make sure C sniffer is running: sudo ./build/sniffer")
print("Updates every 1 second")
print("\nPress Ctrl+C to stop\n")

ani = animation.FuncAnimation(fig, update, interval=1000, cache_frame_data=False)
plt.show()

print(f"\nTotal packets analyzed: {analyzer.total}")
