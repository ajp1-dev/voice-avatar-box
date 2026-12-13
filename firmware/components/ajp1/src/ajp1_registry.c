/*
 * AJP1 设备注册表纯逻辑（线级 v0.4 §2.2/§13）：node_id 分配、
 * 查找/upsert、吊销墓碑、CRC32。序列化/双槽/配对记录在
 * ajp1_registry_ser.c。
 */
#include "ajp1_registry.h"

#include <string.h>

#include "ajp1_crypto.h" /* ajp1_memzero */

static bool id_eq(const uint8_t a[6], const uint8_t b[6])
{
    return memcmp(a, b, 6) == 0;
}

static bool id_is_zero(const uint8_t a[6])
{
    static const uint8_t zero[6] = {0};
    return id_eq(a, zero);
}

static bool id_is_broadcast(const uint8_t a[6])
{
    static const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    return id_eq(a, ff);
}

void ajp1_registry_init(struct ajp1_registry *reg)
{
    if (reg)
        memset(reg, 0, sizeof(*reg));
}

bool ajp1_registry_is_tombstoned(const struct ajp1_registry *reg,
                                 const uint8_t node_id[6])
{
    if (!reg || !node_id)
        return false;
    size_t n = reg->tombstone_count;
    if (n > AJP1_REGISTRY_MAX_TOMBSTONES)
        n = AJP1_REGISTRY_MAX_TOMBSTONES;
    for (size_t i = 0; i < n; i++)
        if (id_eq(reg->tombstones[i], node_id))
            return true;
    return false;
}

struct ajp1_device_record *ajp1_registry_find(
    struct ajp1_registry *reg, const uint8_t node_id[6])
{
    if (!reg || !node_id)
        return NULL;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++)
        if (reg->devices[i].used && id_eq(reg->devices[i].node_id, node_id))
            return &reg->devices[i];
    return NULL;
}

struct ajp1_device_record *ajp1_registry_find_mac(
    struct ajp1_registry *reg, const uint8_t mac[6])
{
    if (!reg || !mac)
        return NULL;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++)
        if (reg->devices[i].used && id_eq(reg->devices[i].mac, mac))
            return &reg->devices[i];
    return NULL;
}

size_t ajp1_registry_count(const struct ajp1_registry *reg)
{
    if (!reg)
        return 0;
    size_t n = 0;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++)
        if (reg->devices[i].used)
            n++;
    return n;
}

bool ajp1_registry_allocate_node_id(const struct ajp1_registry *reg,
                                    const uint8_t hub_node[6],
                                    const uint8_t dev_mac[6],
                                    uint8_t out_node_id[6])
{
    if (!reg || !hub_node || !dev_mac || !out_node_id)
        return false;
    uint8_t cand[6];
    memcpy(cand, dev_mac, 6);
    /* 末字节递增（模 256）至多试满一圈；跳过全零/广播/hub/
     * 现有记录/墓碑（§2.2 墓碑不得重新分配）。 */
    for (int tries = 0; tries < 256; tries++) {
        bool clash = id_is_zero(cand) || id_is_broadcast(cand) ||
                     id_eq(cand, hub_node) ||
                     ajp1_registry_is_tombstoned(reg, cand);
        for (size_t i = 0; !clash && i < AJP1_REGISTRY_MAX_DEVICES; i++)
            if (reg->devices[i].used &&
                id_eq(reg->devices[i].node_id, cand))
                clash = true;
        if (!clash) {
            memcpy(out_node_id, cand, 6);
            return true;
        }
        cand[5] = (uint8_t)(cand[5] + 1u);
    }
    return false;
}

struct ajp1_device_record *ajp1_registry_upsert(
    struct ajp1_registry *reg, const struct ajp1_device_record *rec)
{
    if (!reg || !rec)
        return NULL;
    struct ajp1_device_record *slot =
        ajp1_registry_find(reg, rec->node_id);
    if (!slot) {
        for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++)
            if (!reg->devices[i].used) {
                slot = &reg->devices[i];
                break;
            }
    }
    if (!slot)
        return NULL; /* 表满 */
    *slot = *rec;
    slot->used = true;
    return slot;
}

bool ajp1_registry_revoke(struct ajp1_registry *reg,
                          const uint8_t node_id[6])
{
    if (!reg || !node_id)
        return false;
    struct ajp1_device_record *rec = ajp1_registry_find(reg, node_id);
    if (!rec)
        return false;
    uint8_t id[6];
    memcpy(id, node_id, 6);
    /* 先抹 device_key 再整条清零（§13 本地吊销）。 */
    ajp1_memzero(rec->device_key, sizeof(rec->device_key));
    ajp1_memzero(rec, sizeof(*rec));
    if (!ajp1_registry_is_tombstoned(reg, id)) {
        if (reg->tombstone_count >= AJP1_REGISTRY_MAX_TOMBSTONES) {
            /* 墓碑表满：淘汰最旧一条，保最近吊销者不复用。
             * 容量 16 与设备表同宽，正常家庭不会触及。 */
            memmove(&reg->tombstones[0], &reg->tombstones[1],
                    (AJP1_REGISTRY_MAX_TOMBSTONES - 1) * 6);
            reg->tombstone_count = AJP1_REGISTRY_MAX_TOMBSTONES - 1;
        }
        memcpy(reg->tombstones[reg->tombstone_count++], id, 6);
    }
    return true;
}

/* ---------------- CRC32（IEEE 802.3 反射式） ---------------- */

uint32_t ajp1_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ---------------- 大端读写小工具 ---------------- */

