/*
 * AJP1 MQTT 离线队列纯逻辑（第③c期）：定长表、满策略、补发
 * 顺序、条目序列化、恒速节流器。设计口径见 ajp1_mqtt.h
 * 「离线队列」一节。落盘（NVS 槽位键）由平台层按本层返回的
 * 槽位下标执行，本层不碰存储。
 */
#include "ajp1_mqtt.h"

#include <string.h>

void ajp1_mqtt_queue_init(struct ajp1_mqtt_queue *q)
{
    memset(q, 0, sizeof(*q));
    q->next_seq = 1; /* 0 保留作"无在途"哨兵的对偶，seq_no 从 1 起 */
}

unsigned ajp1_mqtt_queue_count(const struct ajp1_mqtt_queue *q)
{
    return q->count;
}

int ajp1_mqtt_queue_push(struct ajp1_mqtt_queue *q,
                         enum ajp1_mqtt_topic_kind kind,
                         const uint8_t node_id[6], uint8_t level,
                         const char *payload, size_t len,
                         bool *evicted_out)
{
    if (evicted_out != NULL)
        *evicted_out = false;
    if (q == NULL || payload == NULL || len == 0 ||
        len > AJP1_MQTT_EVENT_JSON_MAX || level > 3 ||
        (kind != AJP1_MQTT_TOPIC_DEVICE_EVENT &&
         kind != AJP1_MQTT_TOPIC_HUB_EVENT) ||
        (kind == AJP1_MQTT_TOPIC_DEVICE_EVENT && node_id == NULL)) {
        if (q != NULL)
            q->stat_rejected++;
        return -1;
    }

    /* 找空槽；满时找淘汰对象：最旧的、level<3 且不高于入队
     * level 的条目（L3 入队可淘汰任意非 L3；L0 心跳淘汰不了
     * L1/L2）。L3 条目永不被淘汰。 */
    int slot = -1;
    for (unsigned i = 0; i < AJP1_MQTT_QUEUE_CAP; i++) {
        if (!q->entries[i].used) {
            slot = (int)i;
            break;
        }
    }
    bool evicted = false;
    if (slot < 0) {
        uint32_t oldest = UINT32_MAX;
        for (unsigned i = 0; i < AJP1_MQTT_QUEUE_CAP; i++) {
            const struct ajp1_mqtt_queue_entry *e = &q->entries[i];
            if (e->level >= 3 || e->level > level)
                continue;
            if (e->seq_no < oldest) {
                oldest = e->seq_no;
                slot = (int)i;
            }
        }
        if (slot < 0) {
            q->stat_rejected++;
            return -1;
        }
        evicted = true;
        q->stat_evicted++;
        q->count--;
    }

    struct ajp1_mqtt_queue_entry *e = &q->entries[slot];
    memset(e, 0, sizeof(*e));
    e->used = true;
    e->kind = (uint8_t)kind;
    e->level = level;
    if (node_id != NULL)
        memcpy(e->node_id, node_id, 6);
    e->seq_no = q->next_seq++;
    if (q->next_seq == 0)
        q->next_seq = 1; /* 2^32 条后回绕，物理不可达，防哨兵相撞 */
    e->len = (uint16_t)len;
    memcpy(e->payload, payload, len);
    q->count++;
    if (evicted_out != NULL)
        *evicted_out = evicted;
    return slot;
}

const struct ajp1_mqtt_queue_entry *ajp1_mqtt_queue_next(
    const struct ajp1_mqtt_queue *q, uint32_t inflight_seq)
{
    /* L3 优先（最旧 L3 先），其余 FIFO。 */
    const struct ajp1_mqtt_queue_entry *best = NULL;
    for (unsigned i = 0; i < AJP1_MQTT_QUEUE_CAP; i++) {
        const struct ajp1_mqtt_queue_entry *e = &q->entries[i];
        if (!e->used || e->seq_no == inflight_seq)
            continue;
        if (best == NULL ||
            (e->level >= 3 && best->level < 3) ||
            ((e->level >= 3) == (best->level >= 3) &&
             e->seq_no < best->seq_no))
            best = e;
    }
    return best;
}

int ajp1_mqtt_queue_remove(struct ajp1_mqtt_queue *q, uint32_t seq_no)
{
    for (unsigned i = 0; i < AJP1_MQTT_QUEUE_CAP; i++) {
        if (q->entries[i].used && q->entries[i].seq_no == seq_no) {
            memset(&q->entries[i], 0, sizeof(q->entries[i]));
            q->count--;
            return (int)i;
        }
    }
    return -1;
}

/* ---------------- 条目序列化（NVS blob） ---------------- */

size_t ajp1_mqtt_entry_serialize(const struct ajp1_mqtt_queue_entry *e,
                                 uint8_t *out, size_t cap)
{
    if (e == NULL || !e->used || out == NULL)
        return 0;
    size_t total = 2 + 1 + 1 + 1 + 6 + 4 + 2 + e->len + 4;
    if (cap < total)
        return 0;
    size_t n = 0;
    out[n++] = 'M';
    out[n++] = 'Q';
    out[n++] = 1; /* blob 版本 */
    out[n++] = e->kind;
    out[n++] = e->level;
    memcpy(out + n, e->node_id, 6);
    n += 6;
    out[n++] = (uint8_t)(e->seq_no >> 24);
    out[n++] = (uint8_t)(e->seq_no >> 16);
    out[n++] = (uint8_t)(e->seq_no >> 8);
    out[n++] = (uint8_t)e->seq_no;
    out[n++] = (uint8_t)(e->len >> 8);
    out[n++] = (uint8_t)e->len;
    memcpy(out + n, e->payload, e->len);
    n += e->len;
    uint32_t crc = ajp1_crc32(out, n);
    out[n++] = (uint8_t)(crc >> 24);
    out[n++] = (uint8_t)(crc >> 16);
    out[n++] = (uint8_t)(crc >> 8);
    out[n++] = (uint8_t)crc;
    return n;
}

bool ajp1_mqtt_entry_deserialize(struct ajp1_mqtt_queue_entry *e,
                                 const uint8_t *buf, size_t len)
{
    if (e == NULL || buf == NULL || len < 2 + 1 + 1 + 1 + 6 + 4 + 2 + 4)
        return false;
    if (buf[0] != 'M' || buf[1] != 'Q' || buf[2] != 1)
        return false;
    uint8_t kind = buf[3];
    uint8_t level = buf[4];
    if ((kind != AJP1_MQTT_TOPIC_DEVICE_EVENT &&
         kind != AJP1_MQTT_TOPIC_HUB_EVENT) ||
        level > 3)
        return false;
    uint32_t seq_no = ((uint32_t)buf[11] << 24) |
                      ((uint32_t)buf[12] << 16) |
                      ((uint32_t)buf[13] << 8) | buf[14];
    unsigned plen = ((unsigned)buf[15] << 8) | buf[16];
    if (plen == 0 || plen > AJP1_MQTT_EVENT_JSON_MAX ||
        len != 17u + plen + 4u || seq_no == 0)
        return false;
    uint32_t crc_want = ((uint32_t)buf[len - 4] << 24) |
                        ((uint32_t)buf[len - 3] << 16) |
                        ((uint32_t)buf[len - 2] << 8) | buf[len - 1];
    if (ajp1_crc32(buf, len - 4) != crc_want)
        return false;
    memset(e, 0, sizeof(*e));
    e->used = true;
    e->kind = kind;
    e->level = level;
    memcpy(e->node_id, buf + 5, 6);
    e->seq_no = seq_no;
    e->len = (uint16_t)plen;
    memcpy(e->payload, buf + 17, plen);
    return true;
}

bool ajp1_mqtt_queue_restore(struct ajp1_mqtt_queue *q, unsigned slot,
                             const struct ajp1_mqtt_queue_entry *e)
{
    if (q == NULL || e == NULL || !e->used ||
        slot >= AJP1_MQTT_QUEUE_CAP || q->entries[slot].used)
        return false;
    q->entries[slot] = *e;
    q->count++;
    if (e->seq_no >= q->next_seq)
        q->next_seq = e->seq_no + 1;
    return true;
}

/* ---------------- 节流器 ---------------- */

void ajp1_mqtt_pacer_init(struct ajp1_mqtt_pacer *p)
{
    p->next_ok_ms = 0;
}

bool ajp1_mqtt_pacer_can_send(const struct ajp1_mqtt_pacer *p,
                              uint64_t now_ms)
{
    return now_ms >= p->next_ok_ms;
}

void ajp1_mqtt_pacer_mark_sent(struct ajp1_mqtt_pacer *p,
                               uint64_t now_ms)
{
    /* 以实际发出时刻为锚：空闲不攒额度，连续发送恒速。 */
    uint64_t base = now_ms > p->next_ok_ms ? now_ms : p->next_ok_ms;
    p->next_ok_ms = base + AJP1_MQTT_PACE_MS;
}

uint32_t ajp1_mqtt_pacer_wait_ms(const struct ajp1_mqtt_pacer *p,
                                 uint64_t now_ms)
{
    if (now_ms >= p->next_ok_ms)
        return 0;
    uint64_t wait = p->next_ok_ms - now_ms;
    return wait > UINT32_MAX ? UINT32_MAX : (uint32_t)wait;
}
