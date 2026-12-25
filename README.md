# Network Packet Sniffer

A packet sniffer written in C, with a live dashboard in Python. The C program captures packets with a raw socket and reads the Ethernet, IPv4 and TCP/UDP headers by hand, without libpcap. Python shows the traffic in three charts.

## How it works

```
network -> sniffer.c -> packets.jsonl -> analyzer.py -> charts
```

- **Capture:** an `AF_PACKET` raw socket receives every packet that the machine sends or receives.
- **Ethernet:** the first 14 bytes hold the MAC addresses and the type of the packet.
- **IPv4:** the header is not always 20 bytes. Its real length is in the IHL field (IHL x 4 bytes), and the ports are read from that position.
- **Byte order:** the network sends the big byte first, so numbers are converted with `ntohs`.
- **JSON Lines:** every packet is one line of JSON. The sniffer adds lines at the end, and the analyzer can read them one by one.
- **Loopback:** a local packet is seen twice, when it leaves and when it arrives. The sniffer keeps only the one that arrives.
- **Services:** the service usually has the lower port (443 for HTTPS) and the client gets a high random one. So the analyzer uses the lower of the two ports, and a website's answer is also counted as HTTPS.
- **Dashboard:** once per second, `analyzer.py` reads only the new lines. It remembers its position in the file with `seek` and `tell`.

One captured packet:

```json
{"ts":1764602039654,"eth":"0x0800","proto":"IPv4","l3_proto":17,"src":"185.125.190.57","dst":"172.19.173.117","l4":"UDP","sport":123,"dport":52882,"len":76}
```

`ts` is the time in milliseconds and `len` is the size of the IP packet in bytes.

## Running

Linux or WSL. Raw sockets need root.

```bash
sudo apt install build-essential python3-matplotlib
make
sudo ./build/sniffer
```

In a second terminal, from the same folder:

```bash
python3 analyzer.py
```

The charts show the protocols, the top 5 destinations and the top 5 services. Stop the sniffer with Ctrl+C.

`packets.jsonl` already contains a few captured packets, so the dashboard also works without the sniffer.

Only capture traffic on networks where you have permission.

## Tests

```bash
make test             # parsing and analyzer, no root needed
sudo make test-live   # captures real packets
```

- **C:** a packet written by hand, byte by byte, checks the Ethernet and IPv4 parsing.
- **Python:** counting, port names, question and answer as one service, reading only new lines, broken lines, missing file.
- **Live:** sends real UDP packets and checks the JSON. One of them has a 24-byte IP header, to check that the ports are still correct. Another test checks that a local packet is written once.

## Limitations

- **IPv6 is only counted:** its addresses and ports are not read.
- **No check on `socket()`:** without root, the sniffer prints no error and captures nothing.
- **Half-written lines:** if the analyzer reads while a line is only partly written, that packet is lost.
- **The file only grows:** there is no size limit for `packets.jsonl`.
