/*
 * AJP1 配对状态机内部共享件（线级 v0.4 §7）：网关侧 ajp1_pair.c
 * 与设备侧 ajp1_pair_dev.c 共用，不对外暴露。
 */
#ifndef AJP1_PAIR_INTERNAL_H
#define AJP1_PAIR_INTERNAL_H

#include <string.h>

#include "ajp1_keys.h"
#include "ajp1_pair.h"

/* 各子类型载荷长度（含明文子类型字节，§7.2） */
#define PAIR_M1_L2_LEN   83u  /* 0x00 || pA 65B || rand 16B || level */
#define PAIR_M1_L13_LEN  50u  /* 0x00 || X25519 32B || rand 16B || level */
#define PAIR_M2_LEN      180u /* 0x02 || 字段 115B || 签名 64B（L2） */
#define PAIR_M2_FIELDS   115u /* pB 65B || rand || hub_pub || schema || accepted */
#define PAIR_M3_LEN      17u  /* 0x04 || Finished_dev 16B（L2） */
#define PAIR_M4_LEN      41u  /* 0x05 || home 16B || node 6B || epoch 2B || Finished 16B */
#define PAIR_ERROR_LEN   6u   /* 0x06 || 错误码 1B || 哈希 4B */
#define PAIR_PREFIX_LEN  19u
#define PAIR_UNAUTH_WINDOW_MS (10u * 60u * 1000u) /* §7.2 DoS 边界 */
#define PAIR_UNAUTH_MAX  5u
#define PAIR_DELAY_MS    60000u

/* P-256 群阶 n（§7.2；不是域素数 p）。 */
static inline const uint8_t *pair_group_order(void)
{
    static const uint8_t n[32] = {
        0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xBC,0xE6,0xFA,0xAD,0xA7,0x17,0x9E,0x84,
        0xF3,0xB9,0xCA,0xC2,0xFC,0x63,0x25,0x51,
    };
    return n;
}

static inline bool pair_code_valid(const char code[AJP1_PAIR_CODE_LEN])
{
    for (size_t i = 0; i < AJP1_PAIR_CODE_LEN; i++)
        if (code[i] < '0' || code[i] > '9')
            return false;
    return true;
}

/* 随机数：测试钩子 fixed 非 NULL 时用固定值，生产走 rand 回调。
 * 两者皆无返回 false，调用方中止握手（不得降级，§7.2）。 */
static inline bool pair_random(const uint8_t *fixed, ajp1_rand_fn rand_fn,
                               void *user, uint8_t *out, size_t len)
{
    if (fixed) {
        memcpy(out, fixed, len);
        return true;
    }
    if (!rand_fn)
        return false;
    return rand_fn(user, out, len);
}

/* 临时标量：须 1 <= s < n。随机抽取不合格重抽（概率可忽略，
 * 上限防 rand 回调故障死循环）；fixed 钩子原样使用（向量值）。 */
static inline bool pair_scalar(const uint8_t *fixed, ajp1_rand_fn rand_fn,
                               void *user, uint8_t out[32])
{
    if (fixed) {
        memcpy(out, fixed, 32);
        return true;
    }
    if (!rand_fn)
        return false;
    for (int attempt = 0; attempt < 16; attempt++) {
        if (!rand_fn(user, out, 32))
            return false;
        uint8_t acc = 0;
        for (size_t i = 0; i < 32; i++)
            acc |= out[i];
        if (acc != 0 && memcmp(out, pair_group_order(), 32) < 0)
            return true;
    }
    return false;
}

/* transcript 固定前缀（§7.4 第 2 步，19B）。suite 由级别决定：
 * L2 = 0x02（SPAKE2+），L1/L3 = 0x01（X25519+Ed25519）。 */
static inline void pair_prefix(uint8_t out[PAIR_PREFIX_LEN], uint8_t level,
                               const uint8_t dev_mac[6],
                               const uint8_t hub_node[6])
{
    memcpy(out, "AJP1", 4);
    out[4] = 0x01; /* protocol_version */
    out[5] = (level == AJP1_PAIR_LEVEL_L2) ? 0x02 : 0x01;
    out[6] = level;
    memcpy(out + 7, dev_mac, 6);
    memcpy(out + 13, hub_node, 6);
}

/* LP(x) 追加：2B 大端长度前缀 || x。 */
static inline bool pair_lp_append(uint8_t *buf, size_t *len, size_t cap,
                                  const uint8_t *seg, size_t seg_len)
{
    if (seg_len > 0xFFFFu || *len + 2 + seg_len > cap)
        return false;
    buf[*len] = (uint8_t)(seg_len >> 8);
    buf[*len + 1] = (uint8_t)(seg_len & 0xFFu);
    memcpy(buf + *len + 2, seg, seg_len);
    *len += 2 + seg_len;
    return true;
}

static inline void pair_hdr(struct ajp1_hdr *hdr, uint8_t flags,
                            const uint8_t peer_id[6], uint16_t boot,
                            uint32_t seq, uint16_t len)
{
    memset(hdr, 0, sizeof(*hdr));
    hdr->type = AJP1_FT_PAIR;
    hdr->flags = flags;
    hdr->ttl = 1;
    memcpy(hdr->peer_id, peer_id, 6);
    hdr->boot = boot;
    hdr->seq = seq;
    hdr->len = len;
}

/* 发 Pair_Error（§7.2）：载荷 = 0x06 || 错误码 || 哈希 4B。
 * 哈希口径：已建 transcript 用 SHA256(Transcript)[:4]（即 TH[:4]），
 * M1 阶段用 SHA256(M1 payload)[:4]，无 M1 用 0——由调用方算好传入。
 * 帧头 boot/seq 规范未写死：实现选择发送方 boot、seq=0。 */
static inline bool pair_send_error(ajp1_send_fn send_fn, void *user,
                                   const uint8_t dev_mac[6], uint8_t flags,
                                   uint16_t boot, uint8_t error_code,
                                   const uint8_t hash4[4])
{
    if (!send_fn)
        return false;
    uint8_t frame[AJP1_HDR_LEN + PAIR_ERROR_LEN];
    struct ajp1_hdr hdr;
    pair_hdr(&hdr, flags, dev_mac, boot, 0, PAIR_ERROR_LEN);
    ajp1_hdr_encode(&hdr, frame);
    frame[AJP1_HDR_LEN] = AJP1_PAIR_ERROR;
    frame[AJP1_HDR_LEN + 1] = error_code;
    memcpy(frame + AJP1_HDR_LEN + 2, hash4, 4);
    return send_fn(user, dev_mac, frame, sizeof(frame));
}

/* 退避表（ajp1_pair_backoff.c，§7.2） */
struct ajp1_pair_backoff_entry *
pair_backoff_find(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                  uint8_t level);
void pair_backoff_crypto_fail(struct ajp1_pair_hub *hub,
                              const uint8_t mac[6], uint8_t level,
                              uint64_t now_ms);
void pair_backoff_success(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                          uint8_t level);
void pair_unauth_abort(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                       uint8_t level, uint64_t now_ms);

/* 全局未认证限速（ajp1_pair_ratelimit.c） */
enum pair_admit {
    PAIR_ADMIT_DENY = 0,     /* 静默丢弃，不回帧 */
    PAIR_ADMIT_NORMAL,       /* 令牌桶准入 */
    PAIR_ADMIT_PRIORITY,     /* 持续重试优先道准入（可抢占） */
};
void pair_rl_window_open(struct ajp1_pair_hub *hub);
bool pair_rl_qualified(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                       uint64_t now_ms);
enum pair_admit pair_rl_admit(struct ajp1_pair_hub *hub,
                              const uint8_t mac[6], uint64_t now_ms,
                              bool slot_busy_other);
bool pair_rl_abort_admit(struct ajp1_pair_hub *hub, uint64_t now_ms);

#endif /* AJP1_PAIR_INTERNAL_H */
