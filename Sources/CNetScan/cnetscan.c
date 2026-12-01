#include "cnetscan.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/event.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/route.h>
#include <net/bpf.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NS_ROUNDUP(a) ((a) > 0 ? (1 + (((a) - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t))

#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
#endif

/* ------------------------------------------------------------------ BPF */

static int ns_bpf_open_any(void) {
    char path[32];
    int denied = 0;
    for (int i = 0; i < 256; i++) {
        snprintf(path, sizeof path, "/dev/bpf%d", i);
        int fd = open(path, O_RDWR);
        if (fd >= 0) return fd;
        if (errno == EBUSY) continue;
        if (errno == EACCES || errno == EPERM) { denied = 1; continue; }
        break;  /* ENOENT: no more devices */
    }
    return denied ? -EACCES : -ENOENT;
}

int ns_bpf_accessible(void) {
    int fd = ns_bpf_open_any();
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

int ns_bpf_open(const char *ifname, uint32_t *buflen, uint32_t *dlt) {
    int fd = ns_bpf_open_any();
    if (fd < 0) return fd;

    u_int bl = 1u << 19;                 /* ask for 512 KiB; must precede BIOCSETIF */
    ioctl(fd, BIOCSBLEN, &bl);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strlcpy(ifr.ifr_name, ifname, sizeof ifr.ifr_name);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) { int e = errno; close(fd); return -e; }

    u_int one = 1, zero = 0;
    ioctl(fd, BIOCIMMEDIATE, &one);      /* deliver packets as they arrive */
    ioctl(fd, BIOCSHDRCMPLT, &one);      /* we write complete Ethernet headers */
    ioctl(fd, BIOCSSEESENT, &zero);      /* don't read back our own frames */

    if (ioctl(fd, BIOCGBLEN, &bl) < 0) bl = 4096;
    u_int d = 0;
    ioctl(fd, BIOCGDLT, &d);
    *buflen = bl;
    *dlt = d;
    return fd;
}

int ns_bpf_set_read_timeout(int fd, int ms) {
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    return ioctl(fd, BIOCSRTIMEOUT, &tv);
}

int ns_bpf_set_filter_arp_tcp(int fd, uint16_t dport) {
    struct bpf_insn insns[] = {
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),             /* 0  ethertype            */
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x0806, 0, 3),  /* 1  ARP? else -> 5       */
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 20),             /* 2  ARP opcode           */
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 2, 0, 10),      /* 3  reply? else reject   */
        BPF_STMT(BPF_RET + BPF_K, 262144),                  /* 4  accept               */
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x0800, 0, 8),  /* 5  IPv4? else reject    */
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, 23),             /* 6  protocol             */
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 6, 0, 6),       /* 7  TCP? else reject     */
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 20),             /* 8  fragment offset      */
        BPF_JUMP(BPF_JMP + BPF_JSET + BPF_K, 0x1fff, 4, 0), /* 9  fragment -> reject   */
        BPF_STMT(BPF_LDX + BPF_B + BPF_MSH, 14),            /* 10 X = IP header length */
        BPF_STMT(BPF_LD + BPF_H + BPF_IND, 16),             /* 11 TCP dst port         */
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, dport, 0, 1),   /* 12 ours?                */
        BPF_STMT(BPF_RET + BPF_K, 262144),                  /* 13 accept               */
        BPF_STMT(BPF_RET + BPF_K, 0),                       /* 14 reject               */
    };
    struct bpf_program prog = { (u_int)(sizeof insns / sizeof insns[0]), insns };
    return ioctl(fd, BIOCSETF, &prog);
}

int ns_bpf_next(const uint8_t *buf, size_t len, size_t *offset, const uint8_t **pkt, uint32_t *caplen) {
    size_t off = *offset;
    if (off + sizeof(struct bpf_hdr) > len) return 0;
    const struct bpf_hdr *h = (const struct bpf_hdr *)(buf + off);
    if (h->bh_hdrlen == 0 || off + h->bh_hdrlen + h->bh_caplen > len) return 0;
    *pkt = buf + off + h->bh_hdrlen;
    *caplen = h->bh_caplen;
    *offset = off + BPF_WORDALIGN(h->bh_hdrlen + h->bh_caplen);
    return 1;
}

/* ------------------------------------------------------- routing / link */

static char *ns_sysctl_route(int flags, size_t *len) {
    int mib[6] = { CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, flags };
    size_t needed = 0;
    if (sysctl(mib, 6, NULL, &needed, NULL, 0) < 0 || needed == 0) return NULL;
    needed += needed / 4 + 512;
    char *buf = malloc(needed);
    if (!buf) return NULL;
    if (sysctl(mib, 6, buf, &needed, NULL, 0) < 0) { free(buf); return NULL; }
    *len = needed;
    return buf;
}

int ns_arp_table(ns_arp_entry *out, int max) {
    size_t len = 0;
    char *buf = ns_sysctl_route(RTF_LLINFO, &len);
    if (!buf) return 0;
    int n = 0;
    for (char *next = buf; next < buf + len && n < max;) {
        struct rt_msghdr *rtm = (struct rt_msghdr *)next;
        if (rtm->rtm_msglen == 0) break;
        struct sockaddr_in *sin = (struct sockaddr_in *)(rtm + 1);
        struct sockaddr_dl *sdl = (struct sockaddr_dl *)((char *)sin + NS_ROUNDUP(sin->sin_len));
        if (sin->sin_family == AF_INET && sdl->sdl_family == AF_LINK && sdl->sdl_alen == 6) {
            out[n].ip = ntohl(sin->sin_addr.s_addr);
            memcpy(out[n].mac, sdl->sdl_data + sdl->sdl_nlen, 6);
            out[n].ifindex = sdl->sdl_index;
            out[n].permanent = rtm->rtm_rmx.rmx_expire == 0;
            n++;
        }
        next += rtm->rtm_msglen;
    }
    free(buf);
    return n;
}

int ns_default_gateway(uint32_t ifindex, uint32_t *gw, uint32_t *out_ifindex) {
    size_t len = 0;
    char *buf = ns_sysctl_route(RTF_GATEWAY, &len);
    if (!buf) return -1;
    int found = -1;
    for (char *next = buf; next < buf + len;) {
        struct rt_msghdr *rtm = (struct rt_msghdr *)next;
        if (rtm->rtm_msglen == 0) break;
        next += rtm->rtm_msglen;
        if (ifindex && rtm->rtm_index != ifindex) continue;
        if (!ifindex && (rtm->rtm_flags & RTF_IFSCOPE)) continue;   /* primary route only */

        struct sockaddr *addrs[RTAX_MAX] = { 0 };
        struct sockaddr *sa = (struct sockaddr *)(rtm + 1);
        for (int i = 0; i < RTAX_MAX; i++) {
            if (rtm->rtm_addrs & (1 << i)) {
                addrs[i] = sa;
                sa = (struct sockaddr *)((char *)sa + NS_ROUNDUP(sa->sa_len));
            }
        }
        struct sockaddr *dst = addrs[RTAX_DST], *g = addrs[RTAX_GATEWAY], *mask = addrs[RTAX_NETMASK];
        if (!dst || !g || dst->sa_family != AF_INET || g->sa_family != AF_INET) continue;
        if (((struct sockaddr_in *)dst)->sin_addr.s_addr != 0) continue;
        if (mask) {  /* default route = all-zero mask (often truncated to no address bytes) */
            int nonzero = 0;
            for (int i = 4; i < mask->sa_len && i < 8; i++)
                if (((const uint8_t *)mask)[i]) nonzero = 1;
            if (nonzero) continue;
        }
        *gw = ntohl(((struct sockaddr_in *)g)->sin_addr.s_addr);
        if (out_ifindex) *out_ifindex = rtm->rtm_index;
        found = 0;
        break;
    }
    free(buf);
    return found;
}

int ns_link_active(const char *ifname) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct ifmediareq ifmr;
    memset(&ifmr, 0, sizeof ifmr);
    strlcpy(ifmr.ifm_name, ifname, sizeof ifmr.ifm_name);
    int r = ioctl(s, SIOCGIFMEDIA, &ifmr);
    close(s);
    if (r < 0 || !(ifmr.ifm_status & IFM_AVALID)) return -1;
    return (ifmr.ifm_status & IFM_ACTIVE) ? 1 : 0;
}

int ns_link_info(const void *p, uint8_t mac[6], uint8_t *iftype) {
    const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)p;
    if (!sdl || sdl->sdl_family != AF_LINK) return 0;
    if (iftype) *iftype = sdl->sdl_type;
    if (sdl->sdl_alen != 6) return 0;
    memcpy(mac, sdl->sdl_data + sdl->sdl_nlen, 6);
    return 1;
}

/* -------------------------------------------------------------- sockets */

static void ns_bind_if(int fd, uint32_t ifindex) {
    if (ifindex) {
        unsigned int idx = ifindex;
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof idx);
    }
}

static void ns_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void ns_fill_sin(struct sockaddr_in *sin, uint32_t ip, uint16_t port) {
    memset(sin, 0, sizeof *sin);
    sin->sin_len = sizeof *sin;
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    sin->sin_addr.s_addr = htonl(ip);
}

int ns_udp_socket(uint32_t ifindex, uint32_t multicast_src_ip, int broadcast) {
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return -errno;
    ns_bind_if(fd, ifindex);
    if (multicast_src_ip) {
        struct in_addr a = { htonl(multicast_src_ip) };
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &a, sizeof a);
        u_char ttl = 255;
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    }
    if (broadcast) {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
    }
    int rb = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb);
    ns_nonblock(fd);
    return fd;
}

int ns_icmp_socket(uint32_t ifindex) {
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (fd < 0) return -errno;
    ns_bind_if(fd, ifindex);
    int rb = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb);
    ns_nonblock(fd);
    return fd;
}

int ns_sendto(int fd, uint32_t ip, uint16_t port, const void *buf, size_t len) {
    struct sockaddr_in sin;
    ns_fill_sin(&sin, ip, port);
    ssize_t r = sendto(fd, buf, len, 0, (struct sockaddr *)&sin, sizeof sin);
    return r < 0 ? -errno : (int)r;
}

long ns_recvfrom(int fd, void *buf, size_t len, uint32_t *ip, uint16_t *port) {
    struct sockaddr_in sin;
    socklen_t sl = sizeof sin;
    memset(&sin, 0, sizeof sin);
    ssize_t r = recvfrom(fd, buf, len, 0, (struct sockaddr *)&sin, &sl);
    if (r < 0) return -errno;
    if (ip) *ip = ntohl(sin.sin_addr.s_addr);
    if (port) *port = ntohs(sin.sin_port);
    return (long)r;
}

int ns_wait_readable(int fd, int ms) {
    struct pollfd p = { fd, POLLIN, 0 };
    int r = poll(&p, 1, ms);
    return r > 0 ? 1 : (r == 0 ? 0 : -errno);
}

int ns_tcp_connect_timeout(uint32_t ip, uint16_t port, uint32_t ifindex, int ms) {
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -errno;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    ns_bind_if(fd, ifindex);
    ns_nonblock(fd);
    struct sockaddr_in sin;
    ns_fill_sin(&sin, ip, port);
    if (connect(fd, (struct sockaddr *)&sin, sizeof sin) == 0) return fd;
    if (errno != EINPROGRESS) { int e = errno; close(fd); return -e; }
    struct pollfd p = { fd, POLLOUT, 0 };
    int r = poll(&p, 1, ms);
    if (r <= 0) { close(fd); return -ETIMEDOUT; }
    int err = 0;
    socklen_t el = sizeof err;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
    if (err) { close(fd); return -err; }
    return fd;
}

long ns_read_timeout(int fd, void *buf, size_t len, int ms) {
    struct pollfd p = { fd, POLLIN, 0 };
    int r = poll(&p, 1, ms);
    if (r <= 0) return r == 0 ? 0 : -errno;
    ssize_t n = read(fd, buf, len);
    if (n == 0) return -ECONNRESET;      /* EOF */
    return n < 0 ? -errno : (long)n;
}

int ns_write_all(int fd, const void *buf, size_t len, int ms) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n > 0) { done += (size_t)n; continue; }
        if (n < 0 && errno != EAGAIN && errno != EINTR) return -errno;
        struct pollfd pf = { fd, POLLOUT, 0 };
        if (poll(&pf, 1, ms) <= 0) return -ETIMEDOUT;
    }
    return (int)done;
}

int ns_raise_fd_limit(int want) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) return -1;
    rlim_t target = (rlim_t)want;
    if (target > 10240) target = 10240;                      /* OPEN_MAX */
    if (rl.rlim_max != RLIM_INFINITY && target > rl.rlim_max) target = rl.rlim_max;
    if (rl.rlim_cur >= target) return (int)(rl.rlim_cur > 10240 ? 10240 : rl.rlim_cur);
    rl.rlim_cur = target;
    if (setrlimit(RLIMIT_NOFILE, &rl) < 0) return -1;
    return (int)target;
}

double ns_now_ms(void) {
    return (double)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e6;
}

/* ------------------------------------------------------ connect scanner */

typedef struct {
    int fd;
    uint32_t ip;
    uint16_t port;
    size_t host;
    double start;
} ns_slot;

static int ns_is_unreachable(int e) {
    return e == EHOSTDOWN || e == EHOSTUNREACH || e == ENETUNREACH || e == ENETDOWN;
}

int ns_connect_scan(const uint32_t *ips, size_t nips, const uint16_t *ports, size_t nports,
                    uint32_t ifindex, int32_t concurrency, int32_t timeout_ms,
                    ns_connect_cb cb, void *ctx, volatile int32_t *cancel) {
    if (nips == 0 || nports == 0) return 0;
    int lim = ns_raise_fd_limit(concurrency + 128);
    if (lim > 0 && concurrency > lim - 64) concurrency = lim - 64;
    if (concurrency < 1) concurrency = 1;

    int kq = kqueue();
    if (kq < 0) return -errno;
    ns_slot *slots = calloc((size_t)concurrency, sizeof *slots);
    int *freelist = malloc((size_t)concurrency * sizeof(int));
    uint8_t *down = calloc(nips, 1);
    if (!slots || !freelist || !down) { free(slots); free(freelist); free(down); close(kq); return -ENOMEM; }
    int nfree = concurrency;
    for (int i = 0; i < concurrency; i++) { freelist[i] = concurrency - 1 - i; slots[i].fd = -1; }

    size_t total = nips * nports, next = 0;
    int active = 0;
    struct kevent evs[256];

    while ((next < total || active > 0) && !(cancel && *cancel)) {
        /* launch new connects into free slots */
        while (nfree > 0 && next < total) {
            size_t h = next % nips;
            uint16_t port = ports[next / nips];
            if (down[h]) { next++; continue; }
            uint32_t ip = ips[h];
            int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (fd < 0) {                      /* out of descriptors: retry after reaping */
                if (active > 0) break;
                cb(ctx, ip, port, NS_PORT_FILTERED, 0);
                next++;
                continue;
            }
            next++;
            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
            struct linger lg = { 1, 0 };        /* close() sends RST: no TIME_WAIT pile-up */
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
            ns_bind_if(fd, ifindex);
            ns_nonblock(fd);
            struct sockaddr_in sin;
            ns_fill_sin(&sin, ip, port);
            double t0 = ns_now_ms();
            if (connect(fd, (struct sockaddr *)&sin, sizeof sin) == 0) {
                cb(ctx, ip, port, NS_PORT_OPEN, ns_now_ms() - t0);
                close(fd);
                continue;
            }
            int e = errno;
            if (e == EINPROGRESS) {
                int s = freelist[--nfree];
                slots[s].fd = fd; slots[s].ip = ip; slots[s].port = port;
                slots[s].host = h; slots[s].start = t0;
                struct kevent kev;
                EV_SET(&kev, fd, EVFILT_WRITE, EV_ADD | EV_ONESHOT, 0, 0, (void *)(intptr_t)s);
                if (kevent(kq, &kev, 1, NULL, 0, NULL) < 0) {
                    close(fd); slots[s].fd = -1; freelist[nfree++] = s;
                    cb(ctx, ip, port, NS_PORT_FILTERED, 0);
                    continue;
                }
                active++;
                continue;
            }
            close(fd);
            if (e == ECONNREFUSED) cb(ctx, ip, port, NS_PORT_CLOSED, ns_now_ms() - t0);
            else if (ns_is_unreachable(e)) {
                if (!down[h]) { down[h] = 1; cb(ctx, ip, port, NS_HOST_UNREACHABLE, 0); }
            } else cb(ctx, ip, port, NS_PORT_FILTERED, 0);
        }

        /* reap completed connects */
        struct timespec ts = { 0, 10 * 1000000 };
        int n = kevent(kq, NULL, 0, evs, 256, &ts);
        double now = ns_now_ms();
        for (int i = 0; i < n; i++) {
            int s = (int)(intptr_t)evs[i].udata;
            if (s < 0 || s >= concurrency || slots[s].fd < 0) continue;
            ns_slot *sl = &slots[s];
            int err = 0;
            socklen_t el = sizeof err;
            getsockopt(sl->fd, SOL_SOCKET, SO_ERROR, &err, &el);
            double rtt = now - sl->start;
            if (err == 0) cb(ctx, sl->ip, sl->port, NS_PORT_OPEN, rtt);
            else if (err == ECONNREFUSED) cb(ctx, sl->ip, sl->port, NS_PORT_CLOSED, rtt);
            else if (ns_is_unreachable(err)) {
                if (!down[sl->host]) { down[sl->host] = 1; cb(ctx, sl->ip, sl->port, NS_HOST_UNREACHABLE, rtt); }
            } else cb(ctx, sl->ip, sl->port, NS_PORT_FILTERED, rtt);
            close(sl->fd);
            sl->fd = -1;
            freelist[nfree++] = s;
            active--;
        }

        /* expire silent ones (filtered / host absent) */
        if (timeout_ms > 0) {
            for (int s = 0; s < concurrency; s++) {
                if (slots[s].fd >= 0 && now - slots[s].start > timeout_ms) {
                    cb(ctx, slots[s].ip, slots[s].port, NS_PORT_FILTERED, now - slots[s].start);
                    close(slots[s].fd);
                    slots[s].fd = -1;
                    freelist[nfree++] = s;
                    active--;
                }
            }
        }
    }

    for (int s = 0; s < concurrency; s++)
        if (slots[s].fd >= 0) close(slots[s].fd);
    free(slots);
    free(freelist);
    free(down);
    close(kq);
    return 0;
}
