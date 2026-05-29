#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <linux/random.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "../headers/common.h"

char LICENSE[] SEC("license") = "GPL";

const volatile __u32 sampling_rate = 1;
const volatile __u32 syn_flood_threshold = 1000;
const volatile __u32 syn_window_seconds = 10;

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 4096);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 1024);
} alerts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct flow_key);
    __type(value, struct flow_stats);
} flow_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_stats);
} flow_stats_aggregate SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct syn_stats);
} syn_counters SEC(".maps");

static __always_inline __u8 parse_tcp_flags(struct iphdr *ip, void *data_end) {
    if (ip->protocol != IPPROTO_TCP)
        return 0;

    __u32 tcp_offset = ip->ihl * 4;
    struct tcphdr *tcp = (void *)ip + tcp_offset;
    if ((void *)(tcp + 1) > data_end)
        return 0;

    return ((__u8 *)tcp)[13];
}

static __always_inline int parse_packet(void *data, void *data_end,
                                        struct packet_info *pkt) {
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return -1;

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;

    if (ip->ihl < 5)
        return -1;

    pkt->saddr = ip->saddr;
    pkt->daddr = ip->daddr;
    pkt->protocol = ip->protocol;
    pkt->payload_len = bpf_ntohs(ip->tot_len);
    pkt->timestamp = bpf_ktime_get_ns();
    pkt->tcp_flags = parse_tcp_flags(ip, data_end);

    return 0;
}

static __always_inline int should_sample(__u32 rate) {
    if (rate <= 1)
        return 1;

    __u32 rand;
    bpf_get_prandom_bytes(&rand, sizeof(rand));
    return (rand % rate) == 0;
}

static __always_inline int check_syn_flood(struct xdp_md *ctx, struct packet_info *pkt) {
    if (!(pkt->tcp_flags & TCP_FLAG_SYN))
        return 0;

    __u32 saddr = pkt->saddr;
    __u64 now = pkt->timestamp;
    __u64 window_ns = (__u64)syn_window_seconds * 1000000000ULL;

    struct syn_stats *stats = bpf_map_lookup_elem(&syn_counters, &saddr);
    if (!stats) {
        struct syn_stats new_stats = {
            .syn_count = 1,
            .syn_ack_count = 0,
            .last_reset = now,
            .window_start = now,
        };
        bpf_map_update_elem(&syn_counters, &saddr, &new_stats, BPF_ANY);
        return 0;
    }

    if (now - stats->window_start > window_ns) {
        stats->syn_count = 1;
        stats->window_start = now;
        return 0;
    }

    stats->syn_count += 1;

    if (stats->syn_count > syn_flood_threshold) {
        struct attack_alert alert = {
            .type = ALERT_SYN_FLOOD,
            .saddr = saddr,
            .syn_count = stats->syn_count,
            .timestamp = now,
        };
        __u32 cpu = BPF_F_CURRENT_CPU;
        bpf_perf_event_output(ctx, &alerts, cpu, &alert, sizeof(alert));
        stats->syn_count = 0;
        stats->window_start = now;
        return 1;
    }

    return 0;
}

SEC("xdp")
int xdp_packet_probe(struct xdp_md *ctx) {
    void *data_end = (void *)(__u64)ctx->data_end;
    void *data = (void *)(__u64)ctx->data;
    struct event ev = {};

    if (parse_packet(data, data_end, &ev.pkt) < 0)
        return XDP_PASS;

    check_syn_flood(ctx, &ev.pkt);

    struct flow_key key = {
        .saddr = ev.pkt.saddr,
        .daddr = ev.pkt.daddr,
        .protocol = ev.pkt.protocol,
    };

    struct flow_stats *stats = bpf_map_lookup_elem(&flow_stats, &key);
    if (stats) {
        stats->packets += 1;
        stats->bytes += ev.pkt.payload_len;
        stats->last_seen = ev.pkt.timestamp;
    } else {
        struct flow_stats new_stats = {
            .packets = 1,
            .bytes = ev.pkt.payload_len,
            .last_seen = ev.pkt.timestamp,
        };
        bpf_map_update_elem(&flow_stats, &key, &new_stats, BPF_ANY);
    }

    if (!should_sample(sampling_rate)) {
        return XDP_PASS;
    }

    __u32 cpu = BPF_F_CURRENT_CPU;
    bpf_perf_event_output(ctx, &events, cpu, &ev, sizeof(ev));

    return XDP_PASS;
}
