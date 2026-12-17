/*
 * AJP1 设备侧 Rekey 状态序列化（线级 v0.4 §7.3/§8.6）：
 * 双槽 payload 定长二进制（大端逐字段 + CRC32）。含配对
 * 记录、key_epoch、四元组、旧 epoch 保留窗口、冻结时钟与
 * 命令去重环——Rekey 提交/确认的原子落盘单位即本 blob。
 */
#include "ajp1_rekey.h"

#include <string.h>

#include "ajp1_crypto.h"

#define DEV_BLOB_MAGIC0 'A'
#define DEV_BLOB_MAGIC1 'J'
#define DEV_BLOB_MAGIC2 'D'
#define DEV_BLOB_MAGIC3 '1'
#define DEV_BLOB_VERSION 1u
/* 4 magic +1 ver +102 pairing + 状态段 +136 去重 +1 head +4 crc */
#define DEV_BLOB_LEN 353u

static void put_be16(uint8_t **pp, uint16_t v)
{
    (*pp)[0] = (uint8_t)(v >> 8);
    (*pp)[1] = (uint8_t)v;
    *pp += 2;
}

static void put_be32(uint8_t **pp, uint32_t v)
{
    (*pp)[0] = (uint8_t)(v >> 24);
    (*pp)[1] = (uint8_t)(v >> 16);
    (*pp)[2] = (uint8_t)(v >> 8);
    (*pp)[3] = (uint8_t)v;
    *pp += 4;
}

static void put_be64(uint8_t **pp, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        (*pp)[i] = (uint8_t)v;
        v >>= 8;
    }
    *pp += 8;
}

static uint16_t get_be16(const uint8_t **pp)
{
    uint16_t v = (uint16_t)(((uint16_t)(*pp)[0] << 8) | (*pp)[1]);
    *pp += 2;
    return v;
}

static uint32_t get_be32(const uint8_t **pp)
{
    const uint8_t *p = *pp;
    uint32_t v = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                 ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    *pp += 4;
    return v;
}

static uint64_t get_be64(const uint8_t **pp)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | (*pp)[i];
    *pp += 8;
    return v;
}

static void put_replay(uint8_t **pp, const struct ajp1_replay_window *w)
{
    *(*pp)++ = w->established ? 1 : 0;
    put_be16(pp, w->boot);
    put_be32(pp, w->highest);
    put_be64(pp, w->bitmap);
}

static void put_baseline(uint8_t **pp,
                         const struct ajp1_boot_baseline *b)
{
    *(*pp)++ = b->established ? 1 : 0;
    put_be16(pp, b->guard_boot);
    put_be16(pp, b->last_boot);
    *(*pp)++ = b->wrapped ? 1 : 0;
}

static bool bool_ok(uint8_t v) { return v == 0 || v == 1; }

static bool get_replay(const uint8_t **pp, struct ajp1_replay_window *w)
{
    if (!bool_ok((*pp)[0]))
        return false;
    w->established = (*pp)[0] != 0;
    *pp += 1;
    w->boot = get_be16(pp);
    w->highest = get_be32(pp);
    w->bitmap = get_be64(pp);
    return true;
}

static bool get_baseline(const uint8_t **pp,
                         struct ajp1_boot_baseline *b)
{
    if (!bool_ok((*pp)[0]) || !bool_ok((*pp)[5]))
        return false;
    b->established = (*pp)[0] != 0;
    *pp += 1;
    b->guard_boot = get_be16(pp);
    b->last_boot = get_be16(pp);
    b->wrapped = (*pp)[0] != 0;
    *pp += 1;
    return true;
}

size_t ajp1_rekey_dev_serialize(const struct ajp1_rekey_dev *dev,
                                uint8_t *out, size_t cap)
{
    if (!dev || !out || cap < DEV_BLOB_LEN)
        return 0;
    uint8_t *p = out;
    *p++ = DEV_BLOB_MAGIC0;
    *p++ = DEV_BLOB_MAGIC1;
    *p++ = DEV_BLOB_MAGIC2;
    *p++ = DEV_BLOB_MAGIC3;
    *p++ = DEV_BLOB_VERSION;
    const struct ajp1_pairing_record *r = &dev->pairing;
    memcpy(p, r->hub_node_id, 6);  p += 6;
    memcpy(p, r->hub_mac, 6);      p += 6;
    memcpy(p, r->hub_pubkey, 32);  p += 32;
    memcpy(p, r->dev_node_id, 6);  p += 6;
    memcpy(p, r->device_key, 32);  p += 32;
    put_be16(&p, r->key_epoch);
    memcpy(p, r->home_id, AJP1_HOME_ID_LEN); p += AJP1_HOME_ID_LEN;
    *p++ = r->last_channel;
    *p++ = r->neg_schema;
    *p++ = (uint8_t)dev->state;
    *p++ = dev->repairing ? 1 : 0;
    *p++ = dev->safety_fault ? 1 : 0;
    put_be32(&p, dev->boot_counter);
    put_be32(&p, dev->up_seq);
    put_be32(&p, dev->epoch_start_counter);
    *p++ = dev->epoch_start_available ? 1 : 0;
    put_replay(&p, &dev->replay_down);
    put_baseline(&p, &dev->baseline_down);
    *p++ = dev->old_retained ? 1 : 0;
    put_be16(&p, dev->old_epoch);
    put_replay(&p, &dev->old_replay_down);
    put_baseline(&p, &dev->old_baseline_down);
    put_be32(&p, dev->old_up_seq);
    put_be32(&p, dev->old_epoch_start_counter);
    *p++ = dev->old_epoch_start_available ? 1 : 0;
    *p++ = dev->tuple_valid ? 1 : 0;
    put_be16(&p, dev->tuple_epoch_new);
    memcpy(p, dev->tuple_nonce, AJP1_REKEY_NONCE_LEN);
    p += AJP1_REKEY_NONCE_LEN;
    put_be32(&p, dev->tuple_reply_seq);
    put_be16(&p, dev->tuple_boot_at_reply);
    *p++ = dev->tuple_ack_req ? 1 : 0;
    *p++ = dev->frozen_req_seen ? 1 : 0;
    put_be64(&p, dev->frozen_first_req_ms);
    for (size_t i = 0; i < AJP1_REKEY_DEV_CMD_DEDUP; i++) {
        const struct ajp1_rekey_dev_cmd_seen *e = &dev->cmd_seen[i];
        *p++ = e->used ? 1 : 0;
        put_be16(&p, e->epoch);
        put_be16(&p, e->hub_boot);
        put_be32(&p, e->hub_seq);
        put_be64(&p, e->seen_ms);
    }
    *p++ = dev->cmd_seen_head;
    put_be32(&p, ajp1_crc32(out, (size_t)(p - out)));
    return (size_t)(p - out) == DEV_BLOB_LEN ? DEV_BLOB_LEN : 0;
}

bool ajp1_rekey_dev_deserialize(struct ajp1_rekey_dev *dev,
                                const uint8_t *buf, size_t len)
{
    if (!dev || !buf || len != DEV_BLOB_LEN)
        return false;
    if (buf[0] != DEV_BLOB_MAGIC0 || buf[1] != DEV_BLOB_MAGIC1 ||
        buf[2] != DEV_BLOB_MAGIC2 || buf[3] != DEV_BLOB_MAGIC3 ||
        buf[4] != DEV_BLOB_VERSION)
        return false;
    const uint8_t *crcp = buf + DEV_BLOB_LEN - 4;
    uint32_t stored = ((uint32_t)crcp[0] << 24) |
                      ((uint32_t)crcp[1] << 16) |
                      ((uint32_t)crcp[2] << 8) | crcp[3];
    if (ajp1_crc32(buf, DEV_BLOB_LEN - 4) != stored)
        return false;
    struct ajp1_rekey_dev tmp = *dev; /* cfg/stat 保留 */
    const uint8_t *p = buf + 5;
    struct ajp1_pairing_record *r = &tmp.pairing;
    memcpy(r->hub_node_id, p, 6);  p += 6;
    memcpy(r->hub_mac, p, 6);      p += 6;
    memcpy(r->hub_pubkey, p, 32);  p += 32;
    memcpy(r->dev_node_id, p, 6);  p += 6;
    memcpy(r->device_key, p, 32);  p += 32;
    r->key_epoch = get_be16(&p);
    memcpy(r->home_id, p, AJP1_HOME_ID_LEN); p += AJP1_HOME_ID_LEN;
    r->last_channel = *p++;
    r->neg_schema = *p++;
    if (r->last_channel > 13)
        return false;
    if (p[0] > AJP1_RK_NEW_COMMITTED || !bool_ok(p[1]) ||
        !bool_ok(p[2]))
        return false;
    tmp.state = (enum ajp1_rekey_dev_state)p[0];
    tmp.repairing = p[1] != 0;
    tmp.safety_fault = p[2] != 0;
    p += 3;
    tmp.boot_counter = get_be32(&p);
    tmp.up_seq = get_be32(&p);
    tmp.epoch_start_counter = get_be32(&p);
    if (!bool_ok(p[0]))
        return false;
    tmp.epoch_start_available = p[0] != 0;
    p += 1;
    if (!get_replay(&p, &tmp.replay_down) ||
        !get_baseline(&p, &tmp.baseline_down))
        return false;
    if (!bool_ok(p[0]))
        return false;
    tmp.old_retained = p[0] != 0;
    p += 1;
    tmp.old_epoch = get_be16(&p);
    if (!get_replay(&p, &tmp.old_replay_down) ||
        !get_baseline(&p, &tmp.old_baseline_down))
        return false;
    tmp.old_up_seq = get_be32(&p);
    tmp.old_epoch_start_counter = get_be32(&p);
    if (!bool_ok(p[0]))
        return false;
    tmp.old_epoch_start_available = p[0] != 0;
    p += 1;
    if (!bool_ok(p[0]))
        return false;
    tmp.tuple_valid = p[0] != 0;
    p += 1;
    tmp.tuple_epoch_new = get_be16(&p);
    memcpy(tmp.tuple_nonce, p, AJP1_REKEY_NONCE_LEN);
    p += AJP1_REKEY_NONCE_LEN;
    tmp.tuple_reply_seq = get_be32(&p);
    tmp.tuple_boot_at_reply = get_be16(&p);
    if (!bool_ok(p[0]) || !bool_ok(p[1]))
        return false;
    tmp.tuple_ack_req = p[0] != 0;
    tmp.frozen_req_seen = p[1] != 0;
    p += 2;
    tmp.frozen_first_req_ms = get_be64(&p);
    for (size_t i = 0; i < AJP1_REKEY_DEV_CMD_DEDUP; i++) {
        struct ajp1_rekey_dev_cmd_seen *e = &tmp.cmd_seen[i];
        if (!bool_ok(p[0]))
            return false;
        e->used = p[0] != 0;
        p += 1;
        e->epoch = get_be16(&p);
        e->hub_boot = get_be16(&p);
        e->hub_seq = get_be32(&p);
        e->seen_ms = get_be64(&p);
    }
    tmp.cmd_seen_head = *p++;
    if (tmp.cmd_seen_head >= AJP1_REKEY_DEV_CMD_DEDUP)
        return false;
    /* 状态一致性：PENDING 必须有旧保留+四元组且 epoch 对齐 */
    if (tmp.state == AJP1_RK_PENDING &&
        (!tmp.old_retained || !tmp.tuple_valid ||
         tmp.tuple_epoch_new != r->key_epoch ||
         tmp.old_epoch >= r->key_epoch))
        return false;
    if (tmp.frozen_req_seen && tmp.state != AJP1_RK_PENDING)
        return false;
    if ((size_t)(p - buf) != DEV_BLOB_LEN - 4)
        return false;
    *dev = tmp;
    return true;
}
