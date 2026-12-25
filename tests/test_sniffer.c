// Tests for the two parsing functions. No root and no network needed:
// the packet is written by hand, byte by byte.
//
// sniffer.c has its own main(), so it is renamed here before it is included.
#define main sniffer_main
#include "../sniffer.c"
#undef main

#include <assert.h>

// Ethernet header (14 bytes) + IPv4 header (20 bytes)
static unsigned char packet[] = {
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,     // destination MAC
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66,     // source MAC
    0x08, 0x00,                             // ethertype: IPv4
    0x45, 0x00,                             // version 4, IHL 5; TOS
    0x01, 0x02,                             // total length = 258
    0x12, 0x34, 0x40, 0x00,                 // id; flags and offset
    0x40, 0x06,                             // TTL 64; protocol 6 (TCP)
    0xBE, 0xEF,                             // checksum
    192, 168, 1, 10,                        // source IP
    8, 8, 4, 4                              // destination IP
};

static void test_ethernet_fields(void) {
    struct ethernet_frame frame = ethernet_unpack(packet, sizeof(packet));

    assert(frame.dest_mac[0] == 0xAA && frame.dest_mac[5] == 0xFF);
    assert(frame.src_mac[0] == 0x11 && frame.src_mac[5] == 0x66);
    assert(frame.ethertype == 0x0800);
    printf("ok - ethernet: MAC addresses and ethertype\n");
}

static void test_payload_starts_after_ethernet_header(void) {
    struct ethernet_frame frame = ethernet_unpack(packet, sizeof(packet));

    assert(frame.payload == packet + 14);
    printf("ok - ethernet: payload starts at byte 14\n");
}

static void test_version_and_header_length(void) {
    struct ipv4_header ip;
    parse_ipv4_header(packet + 14, &ip);

    assert((ip.version_ihl >> 4) == 4);
    assert((ip.version_ihl & 0x0F) * 4 == 20);
    printf("ok - ipv4: version 4, header length 20 bytes\n");
}

// The network sends the big byte first. Without ntohs, 258 would become 513.
static void test_numbers_are_converted_from_network_order(void) {
    struct ipv4_header ip;
    parse_ipv4_header(packet + 14, &ip);

    assert(ip.total_length == 258);
    assert(ip.id == 0x1234);
    assert(ip.checksum == 0xBEEF);
    printf("ok - ipv4: byte order\n");
}

static void test_protocol_and_addresses(void) {
    struct ipv4_header ip;
    char text[INET_ADDRSTRLEN];
    parse_ipv4_header(packet + 14, &ip);

    assert(ip.ttl == 64);
    assert(ip.protocol == 6);
    inet_ntop(AF_INET, &ip.src_addr, text, sizeof(text));
    assert(strcmp(text, "192.168.1.10") == 0);
    inet_ntop(AF_INET, &ip.dest_addr, text, sizeof(text));
    assert(strcmp(text, "8.8.4.4") == 0);
    printf("ok - ipv4: TTL, protocol and addresses\n");
}

int main(void) {
    test_ethernet_fields();
    test_payload_starts_after_ethernet_header();
    test_version_and_header_length();
    test_numbers_are_converted_from_network_order();
    test_protocol_and_addresses();
    printf("All 5 tests passed\n");
    return 0;
}
