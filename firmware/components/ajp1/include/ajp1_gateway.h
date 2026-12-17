/*
 * AJP1 网关调度纯逻辑（线级 v0.4 §5/§6/§8/§9/§10 + 设计 §3）。
 *
 * 收帧分发顺序写死（设计 §3.1）：帧头校验（magic/ver/len/flags）
 * -> peer_id 查表（查不到不碰 AES）-> AEAD 解密 -> boot 基线
 * 判定（只认已认证帧）-> 重放窗口 -> CBOR 校验（level 与 flags
 * 一致、事件枚举、必填键）-> 事件出口 -> ACK 策略（离线队列
 * 落盘回调确认后才回 STORED）。
 *
 * 传输/时钟/存储全部回调注入；MQTT 桥在第③c期接事件出口与
 * 命令入口。Rekey 状态机（§8.6）在 ajp1_gateway_rekey.c：
 * 待换钥事务先同步落盘后发请求、退避重发、双 epoch 试解
 * 收敛、预防性触发（boot/seq/hub_boot 阈值）。
 *
 * 中继拆封（§11，ajp1_gateway_relay.c）已实现但默认不启用：
 * cfg.relay_enabled=false（cfg 清零即关）时 Relay 帧计数
 * 静默丢弃、下行恒直连，与未实现时行为一致。无实际多跳
 * 部署需求不提前增加攻击面；启用条件见 ajp1_gateway_relay.c
 * 文件头（设备侧中继转发就绪 + 真机多跳验证后再开）。
 */
#ifndef AJP1_GATEWAY_H
#define AJP1_GATEWAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_frame.h"
#include "ajp1_pair.h"
#include "ajp1_registry.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_GATEWAY_CMD_QUEUE 8u
#define AJP1_GATEWAY_CMD_DATA_MAX 64u /* 命令 data CBOR 上限（§8.6 各命令远小于此） */

/* 事件出口：已通过全部校验的上行 Data 事件。cbor 为完整顶层
 * CBOR 载荷（生命周期仅回调期间）。event_id 14B 按 §12 拼装。 */
struct ajp1_gateway_event {
    uint8_t  node_id[6];
    uint8_t  device_type;
    uint8_t  event;          /* §8.2 枚举 0-29 */
    uint8_t  level;          /* L0-L3 */
    uint16_t boot;
    uint32_t seq;
    uint8_t  event_id[14];   /* node||epoch||boot||seq（§12） */
    const uint8_t *cbor;
    size_t   cbor_len;
};

/* 网关生成事件（30/31/32，不上空口，§8.2）出口。 */
struct ajp1_gateway_gen_event {
    uint8_t  event;          /* 30/31/32 */
    uint8_t  node_id[6];     /* 31 时为尝试配对的链路 MAC */
    uint16_t observed_boot;  /* 32 时有效（§4.1） */
    uint8_t  level;
    bool     locked;         /* 31 时有效：true 锁定 false 解除（§7.2） */
    uint32_t lock_ms;        /* 31 锁定时退避时长 */
};

struct ajp1_gateway_cfg {
    uint8_t  hub_node_id[6];
    uint8_t  hub_mac[6];
    uint8_t  hub_ed_priv[32];
    uint32_t hub_boot_counter;   /* 完整 32 位，平台层持久化后传入 */
    uint8_t  channel;            /* 当前 Wi-Fi 信道（信标/ACK new_channel） */
    uint8_t  hub_caps;           /* 信标能力位图（§5） */
    bool     relay_enabled;      /* §11 中继拆封门控，默认 false（关） */
    ajp1_send_fn send;           /* peer_mac=FF..FF 为广播 */
    ajp1_rand_fn rand;
    void *user;
    /* 事件出口与落盘：store 返回 true 表示已持久化（可回 STORED）；
     * on_event 在 store 之后调用（L3 本地声光不等后端）。 */
    bool (*store_event)(void *user, const struct ajp1_gateway_event *ev);
    void (*on_event)(void *user, const struct ajp1_gateway_event *ev);
    void (*on_gen_event)(void *user,
                         const struct ajp1_gateway_gen_event *ev);
    /* Discover 候选设备通知（UI/配对引导用），可为 NULL。 */
    void (*on_discover)(void *user, const uint8_t mac[6],
                        uint8_t device_type, const char *model,
                        uint16_t fw, const struct ajp1_caps *caps);
    /* 注册表变更后持久化请求（配对/吊销/基线推进节流由平台层定）。 */
    void (*on_registry_dirty)(void *user);
    /* 同步立即落盘（Rekey 事务/确认/敏感帧，§8.6/§4.3）：
     * 平台层须把注册表序列化双槽保存成功后才返回 true。
     * NULL 或返回 false 时 Rekey 推进 fail-closed（不发请求/
     * 不确认），普通业务不受影响。 */
    bool (*persist_registry_now)(void *user);
    /* 命令对账完成（command_result 匹配或过期）。status: 0 成功
     * 1 设备报失败 2 过期未回。correlation 为下发帧 6B 关联。 */
    void (*on_command_done)(void *user, const uint8_t node_id[6],
                            const uint8_t correlation[6], uint8_t status,
                            uint8_t error_code);
};

struct ajp1_gateway_cmd {
    bool     used;
    bool     is_rekey;           /* 0x45：收敛时整组对账完成 */
    uint8_t  node_id[6];
    uint8_t  correlation[6];     /* hub_boot(2B BE)||hub_seq(4B BE) */
    uint64_t expires_ms;
};

struct ajp1_gateway {
    struct ajp1_gateway_cfg cfg;
    struct ajp1_registry *registry;   /* 调用方持有，平台层持久化 */
    struct ajp1_pair_hub pair;
    uint32_t beacon_seq;
    struct ajp1_gateway_cmd cmds[AJP1_GATEWAY_CMD_QUEUE];
    /* 0x08 定向通知限流（每设备 1 条/5 分钟、事件32 1 条/小时） */
    struct {
        uint8_t  node_id[6];
        uint64_t last_notify_ms;
        uint64_t last_gen32_ms;
        uint64_t last_trial_ms; /* §4.1 回滚帧试解限流（10 秒 1 次） */
        bool     used;
    } rollback_limit[AJP1_REGISTRY_MAX_DEVICES];
    /* 丢帧/处理计数（hub/status 上送，排障可见性） */
    struct {
        uint32_t rx_total, rx_bad_frame, rx_unknown_peer, rx_aead_fail;
        uint32_t rx_replay, rx_rollback, rx_bad_cbor, rx_event_ok;
        uint32_t rx_discover, rx_probe, rx_relay_dropped;
        uint32_t tx_ack, tx_beacon, tx_cmd, tx_notify08;
        uint32_t tx_blocked;   /* WRAP 自检禁发（§4.1） */
        /* 配对全局限速（镜像 pair hub 计数，见 ratelimit） */
        uint32_t pair_rate_limited, pair_busy_dropped;
        uint32_t pair_budget_dropped, pair_abort_limited;
        uint32_t pair_priority_admitted;
        /* 中继（§11）：ok=外层认证通过并分发内层；
         * dropped 含门控关/未知中继/无能力/内层非法 */
        uint32_t rx_relay_ok, rx_relay_aead_fail, rx_relay_replay;
        uint32_t rx_relay_rollback, tx_relay;
        /* Rekey（§8.6）：started 含手动/预防性，triggered 为
         * 预防性子集；rejected 含 HMAC/epoch 不符的回复 */
        uint32_t rekey_started, rekey_triggered, tx_rekey_req;
        uint32_t rx_rekey_reply, rekey_confirmed, rekey_rejected;
        uint32_t rekey_persist_fail;
    } stat;
};

void ajp1_gateway_init(struct ajp1_gateway *gw,
                       const struct ajp1_gateway_cfg *cfg,
                       struct ajp1_registry *registry);

/* 打开配对窗口（透传 pair_hub，短码由管理面/串口输入）。 */
bool ajp1_gateway_open_pair_window(struct ajp1_gateway *gw,
                                   const char code[AJP1_PAIR_CODE_LEN],
                                   uint64_t now_ms, uint32_t window_ms);
void ajp1_gateway_close_pair_window(struct ajp1_gateway *gw);

/* 发一帧信标（L2/L3 形态：凭证 = hub Ed25519 公钥 32B）。
 * 调用周期由平台层定（§5）。 */
bool ajp1_gateway_send_beacon(struct ajp1_gateway *gw);

/* 收帧入口：完整空中帧 + 链路源 MAC + 当前毫秒。 */
void ajp1_gateway_rx(struct ajp1_gateway *gw, const uint8_t *frame,
                     size_t len, const uint8_t src_mac[6], uint64_t now_ms);

/* 周期 tick：配对超时、命令过期。 */
void ajp1_gateway_tick(struct ajp1_gateway *gw, uint64_t now_ms);

/* 命令下行（§8.6）：cmd_event 0x40-0x46。0x45 Rekey 走
 * 状态机（data 必须为空、level 必须 0，epoch/nonce/HMAC 由
 * 网关生成；已有待换钥事务时加入同一事务立即重发，对账在
 * 收敛时以 status=0 完成，过期口径与其它命令一致）。
 * 其余命令 data_cbor 为 data map 的 CBOR 字节（可为 NULL/0
 * 表示无 data，如 sos_confirm）。立即组帧发送并登记对账；
 * correlation_out 可为 NULL。设备未知/队列满/落盘失败返回
 * false。 */
bool ajp1_gateway_send_command(struct ajp1_gateway *gw,
                               const uint8_t node_id[6], uint8_t cmd_event,
                               const uint8_t *data_cbor, size_t data_len,
                               uint8_t level, uint64_t now_ms,
                               uint32_t ttl_ms,
                               uint8_t correlation_out[6]);

/* 手动发起 Rekey（§8.6，MQTT 命令 69 与预防性触发共用）：
 * 事务同步落盘后发送请求；已有事务时立即重发同一 nonce。
 * correlation_out 写最近一次请求帧 correlation，可为 NULL。
 * 不登记命令对账（send_command 0x45 另行登记）。 */
bool ajp1_gateway_rekey_start(struct ajp1_gateway *gw,
                              const uint8_t node_id[6],
                              uint64_t now_ms,
                              uint8_t correlation_out[6]);

/* 本地吊销（§13）：删记录+墓碑+事件 30 出口+持久化请求。 */
bool ajp1_gateway_revoke(struct ajp1_gateway *gw,
                         const uint8_t node_id[6]);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_GATEWAY_H */
