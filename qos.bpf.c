// SPDX-License-Identifier: GPL-2.0
/*
 * Heartbeat Protector — eBPF TC Egress Program
 * ─────────────────────────────────────────────
 * Inspects every outgoing packet. If the destination or source port
 * is found in the `priority_ports` BPF map, the packet's skb->priority
 * field is set to the configured value (0–7).
 *
 * The Linux TC PRIO qdisc sees that mark and moves the packet to the
 * front of the transmission queue — ensuring BGP keepalives, Raft
 * heartbeats, and etcd traffic ALWAYS leave before bulk data.
 *
 * Hook:   TC egress (via clsact qdisc)
 * Build:  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
 *            -I/usr/include/x86_64-linux-gnu \
 *            -c heartbeat_protector.bpf.c -o heartbeat_protector.o
 */

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* ─── Priority levels (map to Linux SO_PRIORITY / TC PRIO bands) ─────────── */
#define PRIO_CRITICAL   7    /* BGP, Raft — always first */
#define PRIO_HIGH       6    /* Service discovery, etcd client */
#define PRIO_ELEVATED   5    /* Kubernetes API, control plane */
#define PRIO_NORMAL     0    /* Everything else */

/* ─── Maps ───────────────────────────────────────────────────────────────── */

/*
 * priority_ports: port (u16, host-byte-order) → priority (u32)
 * Populated by the userspace loader. Can be updated live without
 * reloading the BPF program.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key,   __u16);
    __type(value, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);   /* pinned at /sys/fs/bpf/... */
} priority_ports SEC(".maps");

/*
 * stats: per-CPU packet/byte counters, indexed by priority band.
 *   [0] = critical packets
 *   [1] = high packets
 *   [2] = normal packets
 */
struct pkt_stats {
    __u64 packets;
    __u64 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 3);
    __type(key,   __u32);
    __type(value, struct pkt_stats);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} stats SEC(".maps");

/* ─── Helpers ─────────────────────────────────────────────────────────────── */

static __always_inline void bump_stats(__u32 idx, __u32 nbytes) {
    struct pkt_stats *s = bpf_map_lookup_elem(&stats, &idx);
    if (s) {
        s->packets++;
        s->bytes += nbytes;
        bpf_printk("manipulated %u packets\n", s->packets);
    }
}

static __always_inline int get_ports(struct __sk_buff *skb,
                                     __u8 proto,
                                     void *transport_hdr,
                                     void *data_end,
                                     __u16 *src_port,
                                     __u16 *dst_port) {
    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = transport_hdr;
        if ((void *)(tcp + 1) > data_end)
            return -1;
        *src_port = bpf_ntohs(tcp->source);
        *dst_port = bpf_ntohs(tcp->dest);
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udp = transport_hdr;
        if ((void *)(udp + 1) > data_end)
            return -1;
        *src_port = bpf_ntohs(udp->source);
        *dst_port = bpf_ntohs(udp->dest);
    } else {
        return -1;
    }
    return 0;
}

/* ─── Main TC egress handler ─────────────────────────────────────────────── */
SEC("tc")
int heartbeat_protector(struct __sk_buff *skb) {
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    __u16 src_port = 0, dst_port = 0;
    __u8  proto    = 0;
    void *transport_hdr = NULL;

    /* ── Parse Ethernet ───────────────────────────────────────────── */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __u16 eth_proto = bpf_ntohs(eth->h_proto);

    /* ── Parse Network Layer ──────────────────────────────────────── */
    if (eth_proto == ETH_P_IP) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return TC_ACT_OK;

        proto         = ip->protocol;
        transport_hdr = (void *)ip + (ip->ihl * 4);

        /* Validate IHL bounds */
        if ((void *)((char *)transport_hdr + 4) > data_end)
            return TC_ACT_OK;

    } else if (eth_proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end)
            return TC_ACT_OK;

        proto         = ip6->nexthdr;
        transport_hdr = (void *)(ip6 + 1);

    } else {
        /* ARP, VLAN, etc — pass through */
        return TC_ACT_OK;
    }

    /* ── Parse Transport Layer ────────────────────────────────────── */
    if (get_ports(skb, proto, transport_hdr, data_end,
                  &src_port, &dst_port) < 0) {
        return TC_ACT_OK;
    }

    /* ── Priority Map Lookup ──────────────────────────────────────── */
    __u32 *prio_dst = bpf_map_lookup_elem(&priority_ports, &dst_port);
    __u32 *prio_src = bpf_map_lookup_elem(&priority_ports, &src_port);

    __u32 final_prio = PRIO_NORMAL;
    __u32 stat_idx   = 2;  /* normal */

    if (prio_dst || prio_src) {
        /* Use whichever match gives the HIGHER priority */
        __u32 p_dst = prio_dst ? *prio_dst : 0;
        __u32 p_src = prio_src ? *prio_src : 0;
        final_prio  = (p_dst >= p_src) ? p_dst : p_src;

        if (final_prio >= PRIO_CRITICAL)      stat_idx = 0;
        else if (final_prio >= PRIO_ELEVATED) stat_idx = 1;

        bpf_printk("heartbeat_protector: sport=%u dport=%u -> prio=%u\n",
                   src_port, dst_port, final_prio);
    }

    skb->priority = final_prio;
    bump_stats(stat_idx, skb->len);

    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";