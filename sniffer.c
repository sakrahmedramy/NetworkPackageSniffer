
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <unistd.h>
#include <time.h>
#include <stdint.h>

unsigned char buffer[65536];

struct ethernet_frame {
    unsigned char dest_mac[6];
    unsigned char src_mac[6];
    unsigned short ethertype;
    unsigned char *payload;
};

struct ipv4_header {
    unsigned char version_ihl;
    unsigned char tos;
    unsigned short total_length;
    unsigned short id;
    unsigned short flags_offset;
    unsigned char ttl;
    unsigned char protocol;
    unsigned short checksum;
    unsigned int src_addr;
    unsigned int dest_addr;
};

struct ipv4_packet {
    struct ipv4_header header;
    unsigned char *payload;
};

static inline void ts_ms(char *buf, size_t len) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    long long ms = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    snprintf(buf, len, "%lld", ms);
}

struct ethernet_frame ethernet_unpack(unsigned char *buffer, ssize_t bytes_received) {
    struct ethernet_frame frame;
    memcpy(frame.dest_mac, buffer, 6);
    memcpy(frame.src_mac, buffer + 6, 6);
    memcpy(&frame.ethertype, buffer + 12, 2);
    frame.ethertype = ntohs(frame.ethertype);
    frame.payload = buffer + 14;
    return frame;
}

void parse_ipv4_header(unsigned char *ip_start, struct ipv4_header *header) {
    unsigned char *ip = ip_start;
    header->version_ihl = ip[0];
    header->tos = ip[1];

    memcpy(&header->total_length, ip + 2, 2);
    header->total_length = ntohs(header->total_length);

    memcpy(&header->id, ip + 4, 2);
    header->id = ntohs(header->id);

    memcpy(&header->flags_offset, ip + 6, 2);
    header->flags_offset = ntohs(header->flags_offset);

    header->ttl = ip[8];
    header->protocol = ip[9];

    memcpy(&header->checksum, ip + 10, 2);
    header->checksum = ntohs(header->checksum);

    memcpy(&header->src_addr, ip + 12, 4); 
    memcpy(&header->dest_addr, ip + 16, 4);
    
}

int main(void) {
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    // Open JSONL file once (append mode so it survives restarts)
    FILE *f = fopen("packets.jsonl", "a");
    // Make writes unbuffered so the Python reader sees lines immediately
    setvbuf(f, NULL, _IONBF, 0);

    while (1) {
        ssize_t n = recvfrom(sock, buffer, sizeof(buffer), 0, NULL, NULL);
        if (n <= 0) continue;

        struct ethernet_frame frame = ethernet_unpack(buffer, n);

        if (frame.ethertype == 0x0800 && n >= 14 + 20) { // basic IPv4 and min header size
            struct ipv4_header ipv4;
            parse_ipv4_header(frame.payload, &ipv4);

            unsigned char version = ipv4.version_ihl >> 4;
            unsigned char ihl = ipv4.version_ihl & 0x0F;
            unsigned int ihl_bytes = ihl * 4;

            // get printable IP addresses using inet_ntop
            char srcip[INET_ADDRSTRLEN], destip[INET_ADDRSTRLEN];
            struct in_addr sa, da;
            memcpy(&sa.s_addr, &ipv4.src_addr, 4);
            memcpy(&da.s_addr, &ipv4.dest_addr, 4);
            inet_ntop(AF_INET, &sa, srcip, sizeof(srcip));
            inet_ntop(AF_INET, &da, destip, sizeof(destip));

            int sport = 0, dport = 0;
            // ensure L4 header exists
            if ((ipv4.protocol == 6 || ipv4.protocol == 17) &&
                n >= 14 + ihl_bytes + 4) {
                unsigned char *l4 = frame.payload + ihl_bytes;
                // safe memcpy to avoid unaligned access
                uint16_t sp, dp;
                memcpy(&sp, l4, 2);
                memcpy(&dp, l4 + 2, 2);
                sport = ntohs(sp);
                dport = ntohs(dp);
            }

            char tsbuf[32];
            ts_ms(tsbuf, sizeof(tsbuf));

            // write one JSON object per line (JSON Lines)
            fprintf(f,
                "{\"ts\":%s,\"eth\":\"0x0800\",\"proto\":\"IPv4\",\"l3_proto\":%u,"
                "\"src\":\"%s\",\"dst\":\"%s\",\"l4\":\"%s\",\"sport\":%d,\"dport\":%d,\"len\":%u}\n",
                tsbuf,
                (unsigned)ipv4.protocol,
                srcip,
                dstip,
                (ipv4.protocol == 6 ? "TCP" : (ipv4.protocol == 17 ? "UDP" : "OTHER")),
                sport,
                dport,
                (unsigned)ipv4.total_length
            );
        }
        else if (frame.ethertype == 0x86DD) {
            // Minimal IPv6 handling: write a short JSON line identifying IPv6 frame
            char tsbuf[32];
            ts_ms(tsbuf, sizeof(tsbuf));
            fprintf(f, "{\"ts\":%s,\"eth\":\"0x86DD\",\"proto\":\"IPv6\"}\n", tsbuf);
        }
        else {
            // non-ip frames: optionally log or ignore
        }
    }

    fclose(f);
    close(sock);
    return 0;
}
