/*
 * AJP1 注册表序列化/双槽/设备侧配对记录（线级 v0.4 §7.3）。
 * 注册表本体（分配/查找/吊销）在 ajp1_registry.c。
 *
 * 序列化格式（本文件定义，平台层只存字节）：
 *   注册表 blob：magic "AJR1" || ver(1) || home_id_set(1) ||
 *     home_id(16) || device_count(1) || tombstone_count(1) ||
 *     device_count 条定长记录(84B) || tombstone_count * node_id(6B)。
 *     记录字段序：node_id mac device_key key_epoch(BE16) device_type
 *     caps_bits(ble|battery<<1|relay<<2|local_alarm<<3) caps_schema
 *     neg_schema room pair_level replay(established,boot BE16,
 *     highest BE32,bitmap BE64) baseline(established,guard BE16,
 *     last BE16,wrapped) down_seq(BE32) down_boot(BE16)
 *     epoch_start_hub_counter(BE32) epoch_start_available。
 *     last_seen_ms/online 为运行时状态，不持久化（反序列化清零）。
 *   设备侧配对记录：§7.3 字段序，key_epoch BE16，slot_magic="A1"，
 *     slot_crc BE32（CRC32 覆盖此前全部字段）。
 *   双槽槽格式见 ajp1_registry.h 注释（magic "A1" || ver ||
 *     generation BE32 || payload_len BE16 || payload || crc32 BE32）。
 */
#include "ajp1_registry.h"

#include <string.h>

#include "ajp1_crypto.h" /* ajp1_memzero */

#define REG_BLOB_MAGIC0 'A'
#define REG_BLOB_MAGIC1 'J'
#define REG_BLOB_MAGIC2 'R'
#define REG_BLOB_MAGIC3 '1'
#define REG_BLOB_VERSION 1u
#define REG_BLOB_HDR_LEN 24u
#define REG_RECORD_LEN 84u

#define SLOT_MAGIC0 'A'
#define SLOT_MAGIC1 '1'
#define SLOT_VERSION 1u

/* 双槽单次读写的工作缓冲上限：注册表 blob 上限 + 槽开销。
 * 超过此上限的 payload 拒绝保存（本层用途即注册表/配对记录，
 * 均远小于此）；零动态分配纪律下不按 slot_cap 任意分配。 */
#define SLOT_BUF_MAX (AJP1_REGISTRY_BLOB_MAX + AJP1_SLOT_OVERHEAD)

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

/* ---------------- 注册表序列化 ---------------- */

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
        buf[4] != REG_BLOB_VERSION)
        return false;
    if (!bool_byte_ok(buf[5]))
        return false;
    size_t dev_count = buf[22];
    size_t tomb_count = buf[23];
    if (dev_count > AJP1_REGISTRY_MAX_DEVICES ||
        tomb_count > AJP1_REGISTRY_MAX_TOMBSTONES)
        return false;
    if (len != REG_BLOB_HDR_LEN + dev_count * REG_RECORD_LEN +
                   tomb_count * 6)
        return false;

    /* 先解到临时表，全部校验通过才提交，失败不破坏现有注册表。 */
    struct ajp1_registry tmp;
    ajp1_registry_init(&tmp);
    tmp.home_id_set = buf[5] != 0;
    memcpy(tmp.home_id, buf + 6, AJP1_HOME_ID_LEN);
    const uint8_t *p = buf + REG_BLOB_HDR_LEN;
    for (size_t i = 0; i < dev_count; i++, p += REG_RECORD_LEN) {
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
        if ((size_t)(q - p) != REG_RECORD_LEN)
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
