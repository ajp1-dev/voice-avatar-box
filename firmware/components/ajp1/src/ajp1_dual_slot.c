/*
 * AJP1 双槽存储（线级 v0.4 §7.3 写入顺序）：写非活动槽 ->
 * 读回校验 -> 即成为活动槽；掉电写一半时新槽 CRC 不过，
 * 自动回落旧槽。槽格式见 ajp1_registry.h。注册表/配对记录
 * 序列化在 ajp1_registry_ser.c。
 */
#include "ajp1_registry.h"

#include <string.h>

#define SLOT_MAGIC0 'A'
#define SLOT_MAGIC1 '1'
#define SLOT_VERSION 1u
#define SLOT_BUF_MAX (AJP1_REGISTRY_BLOB_MAX + AJP1_SLOT_OVERHEAD)

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ---------------- 双槽存储 ---------------- */

/* 校验一槽原始字节；有效时写 generation/payload_len。 */
static bool slot_validate(const uint8_t *buf, size_t len,
                          uint32_t *gen_out, size_t *payload_len_out)
{
    if (len < AJP1_SLOT_OVERHEAD)
        return false;
    if (buf[0] != SLOT_MAGIC0 || buf[1] != SLOT_MAGIC1 ||
        buf[2] != SLOT_VERSION)
        return false;
    size_t payload_len = get_be16(buf + 7);
    if (len != AJP1_SLOT_HDR_LEN + payload_len + AJP1_SLOT_CRC_LEN)
        return false;
    uint32_t stored_crc = get_be32(buf + AJP1_SLOT_HDR_LEN + payload_len);
    if (ajp1_crc32(buf, AJP1_SLOT_HDR_LEN + payload_len) != stored_crc)
        return false;
    if (gen_out)
        *gen_out = get_be32(buf + 3);
    if (payload_len_out)
        *payload_len_out = payload_len;
    return true;
}

struct slot_probe {
    bool valid;
    uint32_t generation;
    size_t payload_len;
};

static struct slot_probe slot_probe_one(struct ajp1_dual_slot *ds, int slot,
                                        uint8_t *buf)
{
    struct slot_probe p = {false, 0, 0};
    size_t len = 0;
    size_t cap = ds->slot_cap < SLOT_BUF_MAX ? ds->slot_cap : SLOT_BUF_MAX;
    if (!ds->read(ds->user, slot, buf, cap, &len))
        return p;
    if (len > cap)
        return p; /* 回调违约，按坏槽处理 */
    p.valid = slot_validate(buf, len, &p.generation, &p.payload_len);
    return p;
}

/* 探测两槽并更新 active_slot/generation 为胜出槽（无有效槽时
 * active=-1、generation 保持原值）。返回胜出槽号或 -1。 */
static int slot_probe_both(struct ajp1_dual_slot *ds, uint8_t *buf,
                           struct slot_probe probes[2])
{
    probes[0] = slot_probe_one(ds, 0, buf);
    probes[1] = slot_probe_one(ds, 1, buf);
    int winner = -1;
    if (probes[0].valid && probes[1].valid)
        /* generation 大者胜（差值比较抗 32 位回绕） */
        winner = ((int32_t)(probes[1].generation - probes[0].generation) > 0)
                     ? 1
                     : 0;
    else if (probes[0].valid)
        winner = 0;
    else if (probes[1].valid)
        winner = 1;
    ds->active_slot = winner;
    if (winner >= 0)
        ds->generation = probes[winner].generation;
    return winner;
}

bool ajp1_dual_slot_load(struct ajp1_dual_slot *ds,
                         uint8_t *payload_out, size_t cap, size_t *len_out)
{
    if (!ds || !ds->read || !payload_out || !len_out)
        return false;
    uint8_t buf[SLOT_BUF_MAX];
    struct slot_probe probes[2];
    int winner = slot_probe_both(ds, buf, probes);
    if (winner < 0)
        return false; /* 首次启动/两槽皆坏 */
    if (probes[winner].payload_len > cap)
        return false; /* 缓冲不足；active/generation 已更新可重试 */
    /* 重读胜出槽取 payload（探测时只留了元数据，省一份大缓冲）。 */
    size_t len = 0;
    size_t read_cap = ds->slot_cap < SLOT_BUF_MAX ? ds->slot_cap : SLOT_BUF_MAX;
    if (!ds->read(ds->user, winner, buf, read_cap, &len))
        return false;
    uint32_t gen = 0;
    size_t payload_len = 0;
    if (!slot_validate(buf, len, &gen, &payload_len) ||
        gen != probes[winner].generation)
        return false;
    memcpy(payload_out, buf + AJP1_SLOT_HDR_LEN, payload_len);
    *len_out = payload_len;
    return true;
}

bool ajp1_dual_slot_save(struct ajp1_dual_slot *ds,
                         const uint8_t *payload, size_t len)
{
    if (!ds || !ds->read || !ds->write || (len > 0 && !payload))
        return false;
    if (len > AJP1_REGISTRY_BLOB_MAX ||
        AJP1_SLOT_OVERHEAD + len > ds->slot_cap)
        return false;
    uint8_t buf[SLOT_BUF_MAX];
    if (ds->active_slot < 0) {
        /* 未 load 过：先探测，避免把 generation 写得比存量槽还旧
         * 而在下次 load 时被旧数据盖掉。 */
        struct slot_probe probes[2];
        (void)slot_probe_both(ds, buf, probes);
    }
    int target = (ds->active_slot == 0) ? 1 : 0;
    uint32_t gen = ds->generation + 1u;
    buf[0] = SLOT_MAGIC0;
    buf[1] = SLOT_MAGIC1;
    buf[2] = SLOT_VERSION;
    put_be32(buf + 3, gen);
    put_be16(buf + 7, (uint16_t)len);
    if (len > 0)
        memcpy(buf + AJP1_SLOT_HDR_LEN, payload, len);
    put_be32(buf + AJP1_SLOT_HDR_LEN + len,
             ajp1_crc32(buf, AJP1_SLOT_HDR_LEN + len));
    size_t total = AJP1_SLOT_OVERHEAD + len;
    if (!ds->write(ds->user, target, buf, total))
        return false;
    /* 读回校验：逐字节比对。掉电写一半时读回不一致/CRC 不过，
     * active/generation 不动，下次 load 自动回落旧槽。 */
    uint8_t back[SLOT_BUF_MAX];
    size_t back_len = 0;
    size_t read_cap = ds->slot_cap < SLOT_BUF_MAX ? ds->slot_cap : SLOT_BUF_MAX;
    if (!ds->read(ds->user, target, back, read_cap, &back_len))
        return false;
    if (back_len != total || memcmp(back, buf, total) != 0 ||
        !slot_validate(back, back_len, NULL, NULL))
        return false;
    ds->active_slot = target;
    ds->generation = gen;
    return true;
}

