/*
 * AJP1 设备注册表与双槽存储纯逻辑（线级 v0.4 §2.2/§7.3/§13）。
 *
 * 网关侧注册表：node_id 分配（默认取 MAC、冲突重分配、墓碑
 * 不复用）、配对记录、每设备重放窗口与 boot 基线持有、吊销。
 * 双槽存储：序列化/校验/选槽逻辑，槽读写经回调注入（NVS 在
 * port/esp32）。设备侧双槽配对记录（§7.3 字段表）同在此处
 * 序列化，参考设备复用。
 *
 * 纪律：纯 C11、零平台依赖、零动态分配，固定容量表。
 */
#ifndef AJP1_REGISTRY_H
#define AJP1_REGISTRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_frame.h"
#include "ajp1_keys.h"
#include "ajp1_replay.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_REGISTRY_MAX_DEVICES 16u  /* 一家 8-15 台（§4.3）+ 余量 */
#define AJP1_REGISTRY_MAX_TOMBSTONES 16u

/* 设备能力集（§6/§8.3 cap map） */
struct ajp1_caps {
    bool    ble;
    bool    battery;
    bool    relay;
    bool    local_alarm;
    uint8_t schema_version;
};

/* 网关侧待换钥事务（§8.6 第 1 条：发钥前先持久化，重启后
 * 按事务继续退避重发同一 nonce，不得静默丢弃）。pend_* 为
 * epoch_new 的上行重放窗口/boot 基线（确认前新 epoch 帧
 * 先试解，首帧在此建立 guard，§4.1 首帧锚点）。 */
struct ajp1_rekey_txn {
    bool     pending;
    uint16_t epoch_new;          /* 恒为 key_epoch+1 */
    uint8_t  nonce[16];
    uint8_t  attempts;           /* 已发送次数（退避档位） */
    uint64_t started_ms;
    uint64_t last_send_ms;
    uint64_t next_retry_ms;
    bool     correlation_valid;  /* 最近一次请求帧 correlation */
    uint8_t  correlation[6];     /* hub_boot(2B BE)||hub_seq(4B BE) */
    struct ajp1_replay_window pend_replay_up;
    struct ajp1_boot_baseline pend_baseline_up;
};

/* 网关侧一条配对记录。replay/baseline 为运行时状态，随注册表
 * 一同序列化持久化（§4.1 强制持久化、§4.3 同次提交）。 */
struct ajp1_device_record {
    bool     used;
    uint8_t  node_id[6];
    uint8_t  mac[6];              /* 配对时链路 MAC（退避/定向发送） */
    uint8_t  device_key[32];
    uint16_t key_epoch;
    uint8_t  device_type;         /* §8.2 枚举 0-6 */
    struct ajp1_caps caps;
    uint8_t  neg_schema;
    uint8_t  room;                /* 房间枚举 0-4，家属端设置 */
    uint8_t  pair_level;
    /* 上行防重放状态（作用域 node/epoch/boot/dir=up） */
    struct ajp1_replay_window replay_up;
    struct ajp1_boot_baseline baseline_up;
    /* 下行计数：hub_boot 世代内本设备 seq（ACK/Data 共用，§4.2） */
    uint32_t down_seq;
    uint16_t down_boot;           /* down_seq 所属 hub_boot */
    /* epoch 起始 hub_boot 完整计数（发送侧自检，§4.1） */
    uint32_t epoch_start_hub_counter;
    bool     epoch_start_available;
    uint64_t last_seen_ms;        /* 运行时，不持久化语义 */
    bool     online;
    /* 下行中继路由（§11.3）：最后一次经哪个中继听到本设备；
     * 直连听到后清除。持久化（重启后下行仍可经中继），
     * 中继被吊销时网关清掉指向它的路由。route_valid=false
     * 表示直连。 */
    bool     route_valid;
    uint8_t  route_relay_node[6];
    /* Rekey（§8.6）：待换钥事务 + 确认后旧 epoch 保留窗口。
     * 旧 epoch 保留到第一条新 epoch 业务帧到达为止（在途旧
     * 帧不丢、重放窗口防重放；last_rekey_nonce 供确认后
     * 重复回复的 HMAC 复验与再 ACK）。 */
    struct ajp1_rekey_txn rekey;
    bool     old_epoch_retained;
    uint16_t old_epoch;
    struct ajp1_replay_window old_replay_up;
    struct ajp1_boot_baseline old_baseline_up;
    uint8_t  last_rekey_nonce[16];
    /* 本 epoch 下行计数锚点（冻结线按 epoch 内帧数判，§4.2；
     * hub_boot 世代变化时随 down_seq 一同归零） */
    uint32_t epoch_start_down_seq;
    bool     down_seq_exhausted; /* 已分配 0xFFFFFFFF，待 hub 重启 */
    uint64_t last_rekey_attempt_ms; /* 运行时：发起失败节流 */
    bool     rekey_attempt_failed;
};

struct ajp1_registry {
    struct ajp1_device_record devices[AJP1_REGISTRY_MAX_DEVICES];
    uint8_t  tombstones[AJP1_REGISTRY_MAX_TOMBSTONES][6];
    uint8_t  tombstone_count;
    uint8_t  home_id[AJP1_HOME_ID_LEN];
    bool     home_id_set;
};

void ajp1_registry_init(struct ajp1_registry *reg);

/* node_id 分配（§2.2）：默认取设备 MAC；与现有记录/墓碑/hub
 * 冲突时在末字节上递增重分配（确定性，便于测试；跳过全零与
 * 广播 FF..FF）。无可用返回 false。 */
bool ajp1_registry_allocate_node_id(const struct ajp1_registry *reg,
                                    const uint8_t hub_node[6],
                                    const uint8_t dev_mac[6],
                                    uint8_t out_node_id[6]);

/* 加入/更新记录（同 node_id 覆盖，重新配对时 key_epoch 递增由
 * 调用方保证）。表满返回 false。返回记录指针（注册表内）。 */
struct ajp1_device_record *ajp1_registry_upsert(
    struct ajp1_registry *reg, const struct ajp1_device_record *rec);

struct ajp1_device_record *ajp1_registry_find(
    struct ajp1_registry *reg, const uint8_t node_id[6]);
struct ajp1_device_record *ajp1_registry_find_mac(
    struct ajp1_registry *reg, const uint8_t mac[6]);
bool ajp1_registry_is_tombstoned(const struct ajp1_registry *reg,
                                 const uint8_t node_id[6]);

/* 吊销（§13 本地吊销）：抹除 device_key、删记录、node_id 入
 * 墓碑（不得重新分配，§2.2）。不存在返回 false。 */
bool ajp1_registry_revoke(struct ajp1_registry *reg,
                          const uint8_t node_id[6]);

size_t ajp1_registry_count(const struct ajp1_registry *reg);

/* ---------------- 双槽存储（§7.3 写入顺序） ---------------- */
/*
 * 槽格式：magic(2B "A1") || version(1B) || generation(4B BE) ||
 * payload_len(2B BE) || payload || crc32(4B BE，覆盖此前全部)。
 * 写入：写非活动槽（generation+1）-> 读回校验 -> 即成为活动槽
 * （选槽规则：两槽都有效取 generation 大者；一槽损坏用另一槽）。
 * 掉电发生在写一半时新槽 CRC 不过，自动回落旧槽。
 */
#define AJP1_SLOT_HDR_LEN 9u
#define AJP1_SLOT_CRC_LEN 4u
#define AJP1_SLOT_OVERHEAD (AJP1_SLOT_HDR_LEN + AJP1_SLOT_CRC_LEN)

typedef bool (*ajp1_slot_read_fn)(void *user, int slot,
                                  uint8_t *buf, size_t cap, size_t *len_out);
typedef bool (*ajp1_slot_write_fn)(void *user, int slot,
                                   const uint8_t *buf, size_t len);

struct ajp1_dual_slot {
    ajp1_slot_read_fn  read;
    ajp1_slot_write_fn write;
    void *user;
    size_t slot_cap;       /* 单槽容量（含 overhead） */
    int    active_slot;    /* -1 未知/无有效槽 */
    uint32_t generation;
};

uint32_t ajp1_crc32(const uint8_t *data, size_t len);

/* 加载：选有效槽并拷出 payload。无有效槽返回 false（首次启动）。 */
bool ajp1_dual_slot_load(struct ajp1_dual_slot *ds,
                         uint8_t *payload_out, size_t cap, size_t *len_out);
/* 保存：写另一槽并读回校验。payload 超槽容量返回 false。 */
bool ajp1_dual_slot_save(struct ajp1_dual_slot *ds,
                         const uint8_t *payload, size_t len);

/* ---------------- 注册表序列化 ---------------- */
/* 定长二进制序列化（大端、逐字段，禁止结构体内存直写）。
 * 缓冲上限 AJP1_REGISTRY_BLOB_MAX。反序列化严格校验长度与枚举。 */
#define AJP1_REGISTRY_BLOB_MAX 4096u
size_t ajp1_registry_serialize(const struct ajp1_registry *reg,
                               uint8_t *out, size_t cap);
bool ajp1_registry_deserialize(struct ajp1_registry *reg,
                               const uint8_t *buf, size_t len);

/* ---------------- 设备侧双槽配对记录（§7.3 字段表） ---------------- */
struct ajp1_pairing_record {
    uint8_t  hub_node_id[6];
    uint8_t  hub_mac[6];
    uint8_t  hub_pubkey[32];
    uint8_t  dev_node_id[6];
    uint8_t  device_key[32];
    uint16_t key_epoch;
    uint8_t  home_id[AJP1_HOME_ID_LEN];
    uint8_t  last_channel;
    uint8_t  neg_schema;
};
/* 序列化含 slot_magic(2B) + slot_crc(4B，覆盖此前全部字段）。
 * 定长 AJP1_PAIRING_RECORD_LEN 字节。 */
#define AJP1_PAIRING_RECORD_LEN (6+6+32+6+32+2+16+1+1+2+4)
size_t ajp1_pairing_record_serialize(const struct ajp1_pairing_record *rec,
                                     uint8_t out[AJP1_PAIRING_RECORD_LEN]);
bool ajp1_pairing_record_deserialize(struct ajp1_pairing_record *rec,
                                     const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_REGISTRY_H */
