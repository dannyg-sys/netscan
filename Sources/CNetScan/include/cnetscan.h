#ifndef CNETSCAN_H
#define CNETSCAN_H

#include <stdint.h>
#include <stddef.h>

/* All IPv4 addresses in this API are in HOST byte order. */

typedef struct {
    uint32_t ip;
    uint8_t  mac[6];
    uint32_t ifindex;
    int32_t  permanent;
} ns_arp_entry;

/* ---- BPF (raw Ethernet) ---- */

/* Opens a free /dev/bpfN bound to ifname (immediate mode, we supply the link header).
   Returns fd >= 0, or -errno (-EACCES / -EPERM: no permission on /dev/bpf*). */
int ns_bpf_open(const char *ifname, uint32_t *buflen, uint32_t *dlt);
/* 1 if this process can open a BPF device read/write, else 0. */
int ns_bpf_accessible(void);
/* Kernel filter: ARP replies + IPv4 TCP segments addressed to tcp_dport (0 = ARP only). */
int ns_bpf_set_filter_arp_tcp(int fd, uint16_t tcp_dport);
int ns_bpf_set_read_timeout(int fd, int ms);
/* Walks the packets of one read() buffer. Returns 1 with *pkt/*caplen set, 0 when done. */
int ns_bpf_next(const uint8_t *buf, size_t len, size_t *offset, const uint8_t **pkt, uint32_t *caplen);

/* ---- routing / link layer ---- */

/* Kernel ARP cache (complete entries only). Returns count, or -1. */
int ns_arp_table(ns_arp_entry *out, int max);
/* Default IPv4 gateway. ifindex 0 = primary (unscoped) default route.
   Returns 0 and sets *gw / *out_ifindex, or -1 when there is none. */
int ns_default_gateway(uint32_t ifindex, uint32_t *gw, uint32_t *out_ifindex);
/* Link (cable / Wi-Fi association / bridge member) status: 1 active, 0 no link, -1 unknown. */
int ns_link_active(const char *ifname);
/* From an AF_LINK sockaddr: MAC (returns 1 if 6 bytes present) and IFT_* type. */
int ns_link_info(const void *sockaddr_dl, uint8_t mac[6], uint8_t *iftype);

/* ---- sockets ---- */

int  ns_udp_socket(uint32_t ifindex, uint32_t multicast_src_ip, int broadcast);
int  ns_icmp_socket(uint32_t ifindex);   /* unprivileged SOCK_DGRAM ICMP */
int  ns_sendto(int fd, uint32_t ip, uint16_t port, const void *buf, size_t len);
long ns_recvfrom(int fd, void *buf, size_t len, uint32_t *ip, uint16_t *port);
int  ns_wait_readable(int fd, int ms);
/* Connected non-blocking TCP socket, or -errno. */
int  ns_tcp_connect_timeout(uint32_t ip, uint16_t port, uint32_t ifindex, int ms);
long ns_read_timeout(int fd, void *buf, size_t len, int ms);
int  ns_write_all(int fd, const void *buf, size_t len, int ms);
int  ns_raise_fd_limit(int want);
double ns_now_ms(void);

/* ---- connect() scanner (no privileges needed) ---- */

enum { NS_PORT_OPEN = 1, NS_PORT_CLOSED = 0, NS_PORT_FILTERED = -1, NS_HOST_UNREACHABLE = -2 };
typedef void (*ns_connect_cb)(void *ctx, uint32_t ip, uint16_t port, int32_t state, double rtt_ms);
/* Non-blocking connect() to every ip×port (port-major order) with `concurrency` sockets in
   flight via kqueue. Hosts that report unreachable are skipped for the remaining ports. */
int ns_connect_scan(const uint32_t *ips, size_t nips, const uint16_t *ports, size_t nports,
                    uint32_t ifindex, int32_t concurrency, int32_t timeout_ms,
                    ns_connect_cb cb, void *ctx, volatile int32_t *cancel);

#endif
