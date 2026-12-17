/*
 * AJP1 注册表序列化/双槽/设备侧配对记录（线级 v0.4 §7.3）。
 * 注册表本体在 ajp1_registry.c。格式（本文件定义）：
 *   blob = "AJR1" || ver || home_id_set || home_id(16) ||
 *     device_count || tombstone_count || 定长记录*n || 墓碑*6B。
 *   记录序：node_id mac device_key key_epoch(BE16) device_type
 *     caps_bits caps_schema neg_schema room pair_level
 *     replay(est,boot,highest,bitmap) baseline(est,guard,last,
 *     wrapped) down_seq down_boot epoch_start_hub_counter
 *     epoch_start_available route_valid route_relay_node(6)。
 *   ver=3 记录 208B（91B 基础 + Rekey 块 117B：待换钥事务/
 *   pend 窗口基线/旧 epoch 保留/下行锚点，§8.6）；ver=2 记录
 *   91B、ver=1 记录 84B（无路由）只读兼容，Rekey 块清零，
 *   旧固件注册表升级不丢配对。last_seen/online 与发起失败
 *   节流不持久化。双槽在 ajp1_dual_slot.c。
 *   设备侧配对记录 §7.3 字段序 + slot_magic/CRC32；
 *   双槽格式见 ajp1_registry.h。
 */
#include "ajp1_registry.h"

#include <string.h>

#include "ajp1_crypto.h" /* ajp1_memzero */

#define REG_BLOB_MAGIC0 'A'
#define REG_BLOB_MAGIC1 'J'
#define REG_BLOB_MAGIC2 'R'
#define REG_BLOB_MAGIC3 '1'
#define REG_BLOB_VERSION 3u
#define REG_BLOB_VERSION_V2 2u
#define REG_BLOB_VERSION_V1 1u
#define REG_BLOB_HDR_LEN 24u
#define REG_RECORD_LEN 208u
#define REG_RECORD_LEN_V2 91u
#define REG_RECORD_LEN_V1 84u
#define REG_REKEY_BLOCK_LEN 117u /* 208-91，字段序见 serialize */

#define SLOT_MAGIC0 'A'
#define SLOT_MAGIC1 '1'
#define SLOT_VERSION 1u

/* 与 ajp1_registry.c 同名小工具（static 各一份，避免内部头）。 */
static bool id_eq(const uint8_t a[6], const uint8_t b[6])
{
    return memcmp(a, b, 6) == 0;
}

static bool id_is_zero(const uint8_t a[6])
{
    static const uint8_t zero[6] = {0};
    return memcmp(a, zero, 6) == 0;
}

static bool id_is_broadcast(const uint8_t a[6])
{
    static const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    return memcmp(a, ff, 6) == 0;
}

/* ---------------- 大端读写小工具 ---------------- */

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

static void put_be64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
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

static uint64_t get_be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

/* ---------------- 注册表序列化 ---------------- */

static bool bool_byte_ok(uint8_t v);

/* Rekey 块内 replay/baseline 定长编码（与基础段同序）。 */
static void put_replay(uint8_t **pp, const struct ajp1_replay_window *w)
{
    uint8_t *p = *pp;
    *p++ = w->established ? 1 : 0;
    put_be16(p, w->boot);    p += 2;
    put_be32(p, w->highest); p += 4;
    put_be64(p, w->bitmap);  p += 8;
    *pp = p;
}

static void put_baseline(uint8_t **pp,
                         const struct ajp1_boot_baseline *b)
{
    uint8_t *p = *pp;
    *p++ = b->established ? 1 : 0;
    put_be16(p, b->guard_boot); p += 2;
    put_be16(p, b->last_boot);  p += 2;
    *p++ = b->wrapped ? 1 : 0;
    *pp = p;
}

static bool get_replay(const uint8_t **pp, struct ajp1_replay_window *w)
{
    const uint8_t *p = *pp;
    if (!bool_byte_ok(p[0]))
        return false;
    w->established = p[0] != 0; p += 1;
    w->boot = get_be16(p);      p += 2;
    w->highest = get_be32(p);   p += 4;
    w->bitmap = get_be64(p);    p += 8;
    *pp = p;
    return true;
}

static bool get_baseline(const uint8_t **pp,
                         struct ajp1_boot_baseline *b)
{
    const uint8_t *p = *pp;
    if (!bool_byte_ok(p[0]) || !bool_byte_ok(p[5]))
        return false;
    b->established = p[0] != 0;  p += 1;
    b->guard_boot = get_be16(p); p += 2;
    b->last_boot = get_be16(p);  p += 2;
    b->wrapped = p[0] != 0;      p += 1;
    *pp = p;
    return true;
}


size_t ajp1_registry_serialize(const struct ajp1_registry *reg,
                               uint8_t *out, size_t cap)
{
    if (!reg || !out)
        return 0;
    size_t dev_count = ajp1_registry_count(reg);
    size_t tomb_count = reg->tombstone_count;
    if (tomb_count > AJP1_REGISTRY_MAX_TOMBSTONES)
        tomb_count = AJP1_REGISTRY_MAX_TOMBSTONES;
    size_t total = REG_BLOB_HDR_LEN + dev_count * REG_RECORD_LEN +
                   tomb_count * 6;
    if (cap < total)
        return 0;
    uint8_t *p = out;
    *p++ = REG_BLOB_MAGIC0;
    *p++ = REG_BLOB_MAGIC1;
    *p++ = REG_BLOB_MAGIC2;
    *p++ = REG_BLOB_MAGIC3;
    *p++ = REG_BLOB_VERSION;
    *p++ = reg->home_id_set ? 1 : 0;
    memcpy(p, reg->home_id, AJP1_HOME_ID_LEN);
    p += AJP1_HOME_ID_LEN;
    *p++ = (uint8_t)dev_count;
    *p++ = (uint8_t)tomb_count;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        const struct ajp1_device_record *r = &reg->devices[i];
        if (!r->used)
            continue;
        memcpy(p, r->node_id, 6);            p += 6;
        memcpy(p, r->mac, 6);                p += 6;
        memcpy(p, r->device_key, 32);        p += 32;
        put_be16(p, r->key_epoch);           p += 2;
        *p++ = r->device_type;
        *p++ = (uint8_t)((r->caps.ble ? 1 : 0) |
                         (r->caps.battery ? 2 : 0) |
                         (r->caps.relay ? 4 : 0) |
                         (r->caps.local_alarm ? 8 : 0));
        *p++ = r->caps.schema_version;
        *p++ = r->neg_schema;
        *p++ = r->room;
        *p++ = r->pair_level;
        *p++ = r->replay_up.established ? 1 : 0;
        put_be16(p, r->replay_up.boot);      p += 2;
        put_be32(p, r->replay_up.highest);   p += 4;
        put_be64(p, r->replay_up.bitmap);    p += 8;
        *p++ = r->baseline_up.established ? 1 : 0;
        put_be16(p, r->baseline_up.guard_boot); p += 2;
        put_be16(p, r->baseline_up.last_boot);  p += 2;
        *p++ = r->baseline_up.wrapped ? 1 : 0;
        put_be32(p, r->down_seq);            p += 4;
        put_be16(p, r->down_boot);           p += 2;
        put_be32(p, r->epoch_start_hub_counter); p += 4;
        *p++ = r->epoch_start_available ? 1 : 0;
        *p++ = r->route_valid ? 1 : 0;
        memcpy(p, r->route_relay_node, 6);   p += 6;
        /* Rekey 块 117B（ver=3）：txn(51) pend(21) old(40) 锚点(5) */
        *p++ = r->rekey.pending ? 1 : 0;
        put_be16(p, r->rekey.epoch_new);     p += 2;
        memcpy(p, r->rekey.nonce, 16);       p += 16;
        *p++ = r->rekey.attempts;
        put_be64(p, r->rekey.started_ms);    p += 8;
        put_be64(p, r->rekey.last_send_ms);  p += 8;
        put_be64(p, r->rekey.next_retry_ms); p += 8;
        *p++ = r->rekey.correlation_valid ? 1 : 0;
        memcpy(p, r->rekey.correlation, 6);  p += 6;
        put_replay(&p, &r->rekey.pend_replay_up);
        put_baseline(&p, &r->rekey.pend_baseline_up);
        *p++ = r->old_epoch_retained ? 1 : 0;
        put_be16(p, r->old_epoch);           p += 2;
        put_replay(&p, &r->old_replay_up);
        put_baseline(&p, &r->old_baseline_up);
        memcpy(p, r->last_rekey_nonce, 16);  p += 16;
        put_be32(p, r->epoch_start_down_seq); p += 4;
        *p++ = r->down_seq_exhausted ? 1 : 0;
    }
    for (size_t i = 0; i < tomb_count; i++) {
        memcpy(p, reg->tombstones[i], 6);
        p += 6;
    }
    return (size_t)(p - out);
}

static bool bool_byte_ok(uint8_t v)
{
    return v == 0 || v == 1;
}

bool ajp1_registry_deserialize(struct ajp1_registry *reg,
                               const uint8_t *buf, size_t len)
{
    if (!reg || !buf || len < REG_BLOB_HDR_LEN)
        return false;
    if (buf[0] != REG_BLOB_MAGIC0 || buf[1] != REG_BLOB_MAGIC1 ||
        buf[2] != REG_BLOB_MAGIC2 || buf[3] != REG_BLOB_MAGIC3 ||
        (buf[4] != REG_BLOB_VERSION && buf[4] != REG_BLOB_VERSION_V2 &&
         buf[4] != REG_BLOB_VERSION_V1))
        return false;
    size_t record_len = buf[4] == REG_BLOB_VERSION    ? REG_RECORD_LEN
                        : buf[4] == REG_BLOB_VERSION_V2
                            ? REG_RECORD_LEN_V2
                            : REG_RECORD_LEN_V1;
    if (!bool_byte_ok(buf[5]))
        return false;
    size_t dev_count = buf[22];
    size_t tomb_count = buf[23];
    if (dev_count > AJP1_REGISTRY_MAX_DEVICES ||
        tomb_count > AJP1_REGISTRY_MAX_TOMBSTONES)
        return false;
    if (len != REG_BLOB_HDR_LEN + dev_count * record_len +
                   tomb_count * 6)
        return false;

    /* 先解到临时表，全部校验通过才提交，失败不破坏现有注册表。 */
    struct ajp1_registry tmp;
    ajp1_registry_init(&tmp);
    tmp.home_id_set = buf[5] != 0;
    memcpy(tmp.home_id, buf + 6, AJP1_HOME_ID_LEN);
    const uint8_t *p = buf + REG_BLOB_HDR_LEN;
    for (size_t i = 0; i < dev_count; i++, p += record_len) {
        struct ajp1_device_record *r = &tmp.devices[i];
        const uint8_t *q = p;
        memcpy(r->node_id, q, 6);       q += 6;
        memcpy(r->mac, q, 6);           q += 6;
        memcpy(r->device_key, q, 32);   q += 32;
        r->key_epoch = get_be16(q);     q += 2;
        r->device_type = *q++;
        uint8_t caps_bits = *q++;
        if (caps_bits & ~0x0Fu)
            return false;
        r->caps.ble = (caps_bits & 1) != 0;
        r->caps.battery = (caps_bits & 2) != 0;
        r->caps.relay = (caps_bits & 4) != 0;
        r->caps.local_alarm = (caps_bits & 8) != 0;
        r->caps.schema_version = *q++;
        r->neg_schema = *q++;
        r->room = *q++;
        r->pair_level = *q++;
        if (r->device_type > 6 || r->room > 4 || r->pair_level > 3)
            return false;
        if (id_is_zero(r->node_id) || id_is_broadcast(r->node_id))
            return false;
        for (size_t j = 0; j < i; j++)
            if (id_eq(tmp.devices[j].node_id, r->node_id))
                return false; /* node_id 重复 */
        /* q 起 32B：replay(15) baseline(6) down(6) epoch_start(5)，
         * 其中 bool 字节在偏移 0/15/20/31 */
        if (!bool_byte_ok(q[0]) || !bool_byte_ok(q[15]) ||
            !bool_byte_ok(q[20]) || !bool_byte_ok(q[31]))
            return false;
        r->replay_up.established = q[0] != 0;   q += 1;
        r->replay_up.boot = get_be16(q);        q += 2;
        r->replay_up.highest = get_be32(q);     q += 4;
        r->replay_up.bitmap = get_be64(q);      q += 8;
        r->baseline_up.established = q[0] != 0; q += 1;
        r->baseline_up.guard_boot = get_be16(q); q += 2;
        r->baseline_up.last_boot = get_be16(q);  q += 2;
        r->baseline_up.wrapped = q[0] != 0;     q += 1;
        r->down_seq = get_be32(q);              q += 4;
        r->down_boot = get_be16(q);             q += 2;
        r->epoch_start_hub_counter = get_be32(q); q += 4;
        r->epoch_start_available = q[0] != 0;   q += 1;
        if (record_len >= REG_RECORD_LEN_V2) {
            if (!bool_byte_ok(q[0]))
                return false;
            r->route_valid = q[0] != 0;         q += 1;
            memcpy(r->route_relay_node, q, 6);  q += 6;
            /* 路由不得指向自己/全零/广播（写坏或篡改的槽） */
            if (r->route_valid &&
                (id_is_zero(r->route_relay_node) ||
                 id_is_broadcast(r->route_relay_node) ||
                 id_eq(r->route_relay_node, r->node_id)))
                return false;
        }
        if (record_len == REG_RECORD_LEN) {
            /* Rekey 块：bool 字节偏移 0/44/72/116，窗口/基线
             * 内部 bool 由 get_* 校验；语义校验防写坏槽推进
             * 状态机（epoch_new 必须恰为 key_epoch+1）。 */
            if (!bool_byte_ok(q[0]) || !bool_byte_ok(q[44]) ||
                !bool_byte_ok(q[72]) || !bool_byte_ok(q[116]))
                return false;
            r->rekey.pending = q[0] != 0;        q += 1;
            r->rekey.epoch_new = get_be16(q);    q += 2;
            memcpy(r->rekey.nonce, q, 16);       q += 16;
            r->rekey.attempts = *q++;
            r->rekey.started_ms = get_be64(q);   q += 8;
            r->rekey.last_send_ms = get_be64(q); q += 8;
            r->rekey.next_retry_ms = get_be64(q); q += 8;
            r->rekey.correlation_valid = q[0] != 0; q += 1;
            memcpy(r->rekey.correlation, q, 6);  q += 6;
            if (!get_replay(&q, &r->rekey.pend_replay_up) ||
                !get_baseline(&q, &r->rekey.pend_baseline_up))
                return false;
            r->old_epoch_retained = q[0] != 0;   q += 1;
            r->old_epoch = get_be16(q);          q += 2;
            if (!get_replay(&q, &r->old_replay_up) ||
                !get_baseline(&q, &r->old_baseline_up))
                return false;
            memcpy(r->last_rekey_nonce, q, 16);  q += 16;
            r->epoch_start_down_seq = get_be32(q); q += 4;
            r->down_seq_exhausted = q[0] != 0;   q += 1;
            if (r->rekey.pending &&
                (r->key_epoch == 0xFFFFu ||
                 r->rekey.epoch_new !=
                     (uint16_t)(r->key_epoch + 1u)))
                return false;
            if (r->old_epoch_retained &&
                r->old_epoch >= r->key_epoch)
                return false;
        }
        if ((size_t)(q - p) != record_len)
            return false; /* 内部长度自检，防字段序改动漂移 */
        r->used = true;
        /* last_seen_ms/online 运行时状态保持清零 */
    }
    tmp.tombstone_count = (uint8_t)tomb_count;
    for (size_t i = 0; i < tomb_count; i++, p += 6) {
        if (id_is_zero(p) || id_is_broadcast(p))
            return false;
        for (size_t j = 0; j < i; j++)
            if (id_eq(tmp.tombstones[j], p))
                return false; /* 墓碑重复 */
        for (size_t j = 0; j < dev_count; j++)
            if (id_eq(tmp.devices[j].node_id, p))
                return false; /* 墓碑与现役记录重叠 */
        memcpy(tmp.tombstones[i], p, 6);
    }
    *reg = tmp;
    return true;
}

/* ---------------- 设备侧配对记录（§7.3） ---------------- */

size_t ajp1_pairing_record_serialize(const struct ajp1_pairing_record *rec,
                                     uint8_t out[AJP1_PAIRING_RECORD_LEN])
{
    if (!rec || !out)
        return 0;
    uint8_t *p = out;
    memcpy(p, rec->hub_node_id, 6);     p += 6;
    memcpy(p, rec->hub_mac, 6);         p += 6;
    memcpy(p, rec->hub_pubkey, 32);     p += 32;
    memcpy(p, rec->dev_node_id, 6);     p += 6;
    memcpy(p, rec->device_key, 32);     p += 32;
    put_be16(p, rec->key_epoch);        p += 2;
    memcpy(p, rec->home_id, AJP1_HOME_ID_LEN); p += AJP1_HOME_ID_LEN;
    *p++ = rec->last_channel;
    *p++ = rec->neg_schema;
    *p++ = SLOT_MAGIC0;
    *p++ = SLOT_MAGIC1;
    put_be32(p, ajp1_crc32(out, (size_t)(p - out)));
    p += 4;
    return (size_t)(p - out);
}

bool ajp1_pairing_record_deserialize(struct ajp1_pairing_record *rec,
                                     const uint8_t *buf, size_t len)
{
    if (!rec || !buf || len != AJP1_PAIRING_RECORD_LEN)
        return false;
    /* slot_magic 在 CRC 之前 2 字节；CRC 覆盖此前全部字段。 */
    if (buf[AJP1_PAIRING_RECORD_LEN - 6] != SLOT_MAGIC0 ||
        buf[AJP1_PAIRING_RECORD_LEN - 5] != SLOT_MAGIC1)
        return false;
    uint32_t stored = get_be32(buf + AJP1_PAIRING_RECORD_LEN - 4);
    if (ajp1_crc32(buf, AJP1_PAIRING_RECORD_LEN - 4) != stored)
        return false;
    struct ajp1_pairing_record tmp;
    const uint8_t *p = buf;
    memcpy(tmp.hub_node_id, p, 6);      p += 6;
    memcpy(tmp.hub_mac, p, 6);          p += 6;
    memcpy(tmp.hub_pubkey, p, 32);      p += 32;
    memcpy(tmp.dev_node_id, p, 6);      p += 6;
    memcpy(tmp.device_key, p, 32);      p += 32;
    tmp.key_epoch = get_be16(p);        p += 2;
    memcpy(tmp.home_id, p, AJP1_HOME_ID_LEN); p += AJP1_HOME_ID_LEN;
    tmp.last_channel = *p++;
    tmp.neg_schema = *p++;
    if (tmp.last_channel > 13)
        return false; /* Wi-Fi 信道 1-13，0=未知 */
    *rec = tmp;
    return true;
}
