/*
 * MQTT command_id 去重表（评估表 #21）：容量 64、带过期、
 * 可序列化落 NVS。设计口径见 ajp1_cmd_guard.h 文件头。
 * 原 RAM 32 条实现位于 ajp1_mqtt_cmd.c，本文件取代之；
 * seen_or_add 旧接口保留供既有调用/测试。
 */
#include "ajp1_cmd_guard.h"

#include <string.h>

#include "ajp1_registry.h" /* ajp1_crc32 */

void ajp1_mqtt_cmd_dedup_init(struct ajp1_mqtt_cmd_dedup *d)
{
    memset(d, 0, sizeof(*d));
}

/* 清理已过期条目并压缩（保持相对顺序，head 指向末尾）。
 * now=0（时钟不可信）不清理：宁可占容量也不误删未过期
 * 条目放行重复执行。 */
static void dedup_purge_expired(struct ajp1_mqtt_cmd_dedup *d,
                                uint32_t now_unix)
{
    if (now_unix == 0)
        return;
    uint8_t w = 0;
    for (uint8_t i = 0; i < d->count; i++) {
        /* 按登记顺序读：满表时 head 是最旧条目 */
        uint8_t idx = d->count < AJP1_MQTT_CMD_DEDUP_CAP
                          ? i
                          : (uint8_t)((d->head + i) %
                                      AJP1_MQTT_CMD_DEDUP_CAP);
        struct ajp1_mqtt_cmd_dedup_entry e = d->entries[idx];
        if (e.used && e.expires_at != 0 && e.expires_at <= now_unix)
            continue;
        d->entries[w++] = e;
    }
    for (uint8_t i = w; i < d->count; i++)
        memset(&d->entries[i], 0, sizeof(d->entries[i]));
    d->count = w;
    d->head = (uint8_t)(w % AJP1_MQTT_CMD_DEDUP_CAP);
}

bool ajp1_mqtt_cmd_dedup_seen(struct ajp1_mqtt_cmd_dedup *d,
                              int64_t command_id, uint32_t now_unix)
{
    dedup_purge_expired(d, now_unix);
    for (uint8_t i = 0; i < AJP1_MQTT_CMD_DEDUP_CAP; i++) {
        if (d->entries[i].used &&
            d->entries[i].command_id == command_id)
            return true;
    }
    return false;
}

void ajp1_mqtt_cmd_dedup_add(struct ajp1_mqtt_cmd_dedup *d,
                             int64_t command_id, uint32_t expires_at)
{
    for (uint8_t i = 0; i < AJP1_MQTT_CMD_DEDUP_CAP; i++) {
        if (d->entries[i].used &&
            d->entries[i].command_id == command_id) {
            d->entries[i].expires_at = expires_at;
            return;
        }
    }
    struct ajp1_mqtt_cmd_dedup_entry *e = &d->entries[d->head];
    e->command_id = command_id;
    e->expires_at = expires_at;
    e->used = true;
    d->head = (uint8_t)((d->head + 1) % AJP1_MQTT_CMD_DEDUP_CAP);
    if (d->count < AJP1_MQTT_CMD_DEDUP_CAP)
        d->count++;
}

bool ajp1_mqtt_cmd_dedup_seen_or_add(struct ajp1_mqtt_cmd_dedup *d,
                                     int64_t command_id)
{
    if (ajp1_mqtt_cmd_dedup_seen(d, command_id, 0))
        return true;
    ajp1_mqtt_cmd_dedup_add(d, command_id, 0);
    return false;
}

/* ---------------- 序列化（NVS blob） ---------------- */

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

size_t ajp1_mqtt_cmd_dedup_serialize(
    const struct ajp1_mqtt_cmd_dedup *d, uint8_t *out, size_t cap)
{
    size_t need = 5u + (size_t)d->count * 12u + 4u;
    if (cap < need)
        return 0;
    out[0] = 'C';
    out[1] = 'D';
    out[2] = 1; /* ver */
    out[3] = d->count;
    out[4] = d->head;
    size_t n = 5;
    for (uint8_t i = 0; i < d->count; i++) {
        uint8_t idx = d->count < AJP1_MQTT_CMD_DEDUP_CAP
                          ? i
                          : (uint8_t)((d->head + i) %
                                      AJP1_MQTT_CMD_DEDUP_CAP);
        const struct ajp1_mqtt_cmd_dedup_entry *e = &d->entries[idx];
        uint64_t id = (uint64_t)e->command_id;
        put_be32(out + n, (uint32_t)(id >> 32));
        put_be32(out + n + 4, (uint32_t)id);
        put_be32(out + n + 8, e->expires_at);
        n += 12;
    }
    put_be32(out + n, ajp1_crc32(out, n));
    return n + 4;
}

bool ajp1_mqtt_cmd_dedup_deserialize(struct ajp1_mqtt_cmd_dedup *d,
                                     const uint8_t *buf, size_t len)
{
    ajp1_mqtt_cmd_dedup_init(d);
    if (buf == NULL || len < 9 || buf[0] != 'C' || buf[1] != 'D' ||
        buf[2] != 1)
        return false;
    uint8_t count = buf[3];
    uint8_t head = buf[4];
    if (count > AJP1_MQTT_CMD_DEDUP_CAP ||
        head >= AJP1_MQTT_CMD_DEDUP_CAP ||
        len != 5u + (size_t)count * 12u + 4u)
        return false;
    if (ajp1_crc32(buf, len - 4) != get_be32(buf + len - 4))
        return false;
    /* 条目按登记顺序存（最旧在前）：恢复后顺序排布，
     * head 指向下一个覆写槽，与序列化前语义一致。 */
    for (uint8_t i = 0; i < count; i++) {
        const uint8_t *p = buf + 5 + (size_t)i * 12;
        uint64_t id = ((uint64_t)get_be32(p) << 32) | get_be32(p + 4);
        d->entries[i].command_id = (int64_t)id;
        d->entries[i].expires_at = get_be32(p + 8);
        d->entries[i].used = true;
    }
    d->count = count;
    d->head = (uint8_t)(count % AJP1_MQTT_CMD_DEDUP_CAP);
    (void)head; /* 顺序排布后 head 由 count 决定，存档值仅校验范围 */
    return true;
}
