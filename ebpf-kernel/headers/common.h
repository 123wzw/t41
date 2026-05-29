#ifndef __COMMON_H__
#define __COMMON_H__

#include <stdint.h>
#include <linux/types.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_ARP 0x0806

#define IPPROTO_TCP 6
#define TCP_FLAG_SYN 0x02

struct packet_info {
    __u32 saddr;
    __u32 daddr;
    __u8 protocol;
    __u16 payload_len;
    __u64 timestamp;
    __u8 tcp_flags;
};

struct event {
    struct packet_info pkt;
};

struct flow_key {
    __u32 saddr;
    __u32 daddr;
    __u8 protocol;
};

struct flow_stats {
    __u64 packets;
    __u64 bytes;
    __u64 last_seen;
};

struct syn_stats {
    __u64 syn_count;
    __u64 syn_ack_count;
    __u64 last_reset;
    __u64 window_start;
};

enum alert_type {
    ALERT_SYN_FLOOD = 1,
};

struct attack_alert {
    __u32 type;
    __u32 saddr;
    __u64 syn_count;
    __u64 timestamp;
};

#endif
