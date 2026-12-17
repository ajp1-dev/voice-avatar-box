/*
 * AJP1 Rekey 换钥（线级 v0.4 §8.6 命令 0x45 + §4.2/§4.3）。
 *
 * 两端状态机：
 *   网关侧在 ajp1_gateway_rekey.c（待换钥事务持久化后发请求、
 *   退避重发、新/旧 epoch 双试解收敛、预防性触发）；
 *   设备侧在本头声明（ajp1_rekey_dev.c，参考设备复用：原子
 *   提交 key_epoch+四元组+旧 epoch 保留、回复重传/旧空间自愈、
 *   peer_epoch 处理、冻结线与 24 小时安全故障）。
 * 本文件另含两端共用的 CBOR/HMAC 纯函数与触发判定。
 *
 * 纪律：纯 C11、零平台依赖、零动态分配；传输/时钟/持久化全部
 * 回调注入。持久化回调必须同步落盘成功才返回 true——Rekey 的
 * 事务/提交/确认都先落盘后动作（§8.6 第 1/2/4 条、§4.3 敏感
 * 帧立即落盘），回调缺失或失败一律 fail-closed 不推进状态。
 */
#ifndef AJP1_REKEY_H
#define AJP1_REKEY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_frame.h"
#include "ajp1_keys.h"
#include "ajp1_pair.h"     /* ajp1_send_fn */
#include "ajp1_registry.h" /* ajp1_pairing_record / caps */
#include "ajp1_replay.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_CMD_REKEY        0x45u
#define AJP1_REKEY_NONCE_LEN  16u
/* CBOR 上限：epoch_new 整数编码随值变长（向量 7 epoch=1 时
 * 请求 51B/回复 32B，epoch>=24 时 +1B，>=256 时 +2B）。 */
#define AJP1_REKEY_REQ_CBOR_LEN 53u
#define AJP1_REKEY_REP_CBOR_LEN 34u
/* §4.2：seq 预防性触发与冻结线（每 epoch 计数空间） */
#define AJP1_SEQ_REKEY_TRIGGER 0xFF000000u
#define AJP1_SEQ_FREEZE        0xFFFFFF00u
/* §4.1/§8.6：boot 预防性触发阈值 */
#define AJP1_BOOT_REKEY_TRIGGER 0xFF00u
/* §4.2：冻结线后收到已认证请求满 24 小时未收敛进安全故障 */
#define AJP1_REKEY_FAULT_MS (24ull * 60ull * 60ull * 1000ull)
/* 退避表（§8.6：1/5/15/30/60 分钟封顶，与配对失败同表）。
 * 口径：相邻两次发送的间隔（首次发送后 1 分钟重发，其后
 * 5/15/30/60 分钟间隔封顶）——规范未写明累计或间隔，取间隔
 * 为保守实现（总重试更稀疏，不刷空口）。 */
uint32_t ajp1_rekey_backoff_ms(uint8_t sends_attempted);

/* ---------------- 共用纯函数（CBOR / HMAC） ---------------- */

/* 请求 CBOR {0:type,1:0x45,2:{26:epoch_new,27:nonce,28:hmac},
 * 3:0}；hmac=Trunc16(HMAC-SHA256(SessionKey_Down 旧,
 * "rk"||epoch_new BE16||nonce))。ctx.key_epoch 为旧 epoch，
 * hub_boot 为请求帧头 boot。成功返回实际长度，失败 0。 */
size_t ajp1_rekey_build_request(const struct ajp1_session_ctx *ctx,
                                uint16_t hub_boot, uint8_t device_type,
                                uint16_t epoch_new,
                                const uint8_t nonce[AJP1_REKEY_NONCE_LEN],
                                uint8_t out[AJP1_REKEY_REQ_CBOR_LEN]);

/* 回复 CBOR {0:type,1:0x45,2:{26:epoch_new,28:hmac},3:0}；
 * hmac=Trunc16(HMAC-SHA256(SessionKey_Up 新,
 * "rk-ok"||epoch_new BE16||nonce))。ctx.key_epoch 为新 epoch，
 * dev_boot 为回复帧头 boot（冷启动后按当前 boot 重算，§8.6
 * 第 3 条）。成功返回实际长度，失败 0。 */
size_t ajp1_rekey_build_reply(const struct ajp1_session_ctx *ctx,
                              uint16_t dev_boot, uint8_t device_type,
                              uint16_t epoch_new,
                              const uint8_t nonce[AJP1_REKEY_NONCE_LEN],
                              uint8_t out[AJP1_REKEY_REP_CBOR_LEN]);

struct ajp1_rekey_msg {
    uint8_t  device_type;
    uint16_t epoch_new;
    bool     has_nonce; /* 请求 true，回复 false */
    uint8_t  nonce[AJP1_REKEY_NONCE_LEN];
    uint8_t  hmac[16];
};

/* 严格解析 0x45 顶层 CBOR（level 必须 0、键集恰为规范集、
 * 无多余键）。want_request 区分请求/回复形态。 */
bool ajp1_rekey_parse(const uint8_t *cbor, size_t len, bool want_request,
                      struct ajp1_rekey_msg *out);

/* 验请求 HMAC（ctx 旧 epoch + 请求帧头 hub_boot）。 */
bool ajp1_rekey_verify_request(const struct ajp1_session_ctx *ctx,
                               uint16_t hub_boot,
                               const struct ajp1_rekey_msg *msg);
/* 验回复 HMAC（ctx 新 epoch + 回复帧头 dev_boot + 事务 nonce）。 */
bool ajp1_rekey_verify_reply(const struct ajp1_session_ctx *ctx,
                             uint16_t dev_boot,
                             const uint8_t nonce[AJP1_REKEY_NONCE_LEN],
                             const struct ajp1_rekey_msg *msg);

/* ---------------- 预防性触发判定（§8.6 触发/§4.1/§4.2） ---------------- */
/*
 * 网关自动发起条件（任一成立且无待换钥事务时发起）：
 *  - 设备 boot：观测 boot>=0xFF00 且本 epoch 尚无回绕资格
 *    （guard<0xFF00）或本 epoch 已回绕过（wrapped，下一圈
 *    boot 再次逼近起始 boot 前须换钥，§4.1 自检 (b)）；
 *  - 设备 seq：当前 boot 世代最高 seq>=0xFF000000；
 *  - hub_boot：hub_boot>=0xFF00 且本 epoch 起始 hub_boot
 *    <0xFF00（无回绕资格）或已回绕一圈（wraps>=1）；
 *  - 下行 seq：本 epoch 内已分配下行帧数>=0xFF000000
 *    （规范只写设备 seq 与 hub_boot；下行计数空间同理在
 *    冻结线前换钥换新会话密钥，保守扩展，见报告歧义清单）。
 * epoch 切换后各锚点（guard/epoch 起始计数/seq 空间）重置，
 * 同一阈值不会在新 epoch 内立即重复触发。
 */
struct ajp1_rekey_trigger_in {
    bool     baseline_established;
    uint16_t guard_boot;
    uint16_t last_boot;
    bool     wrapped;
    bool     seq_established;   /* replay 窗口已建立且属当前 boot */
    uint32_t seq_highest;
    uint32_t hub_boot_counter;  /* 完整 32 位 */
    bool     epoch_start_available;
    uint32_t epoch_start_hub_counter;
    uint32_t down_seq;          /* 下一待分配下行 seq */
    uint32_t epoch_start_down_seq;
};
bool ajp1_rekey_trigger_needed(const struct ajp1_rekey_trigger_in *in);

/* ---------------- 设备侧状态机（参考设备复用） ---------------- */

enum ajp1_rekey_dev_state {
    AJP1_RK_OLD_ACTIVE = 0,  /* 旧 epoch 正常运行 */
    AJP1_RK_PENDING,         /* 已提交新 epoch，旧 epoch 保留中 */
    AJP1_RK_NEW_COMMITTED,   /* 已确认，旧 epoch 已删除 */
};

struct ajp1_rekey_dev_cfg {
    uint8_t device_type;    /* §8.2 枚举，填 CBOR 顶层键 0 */
    bool    sleep_flag;     /* flags bit0：休眠设备填 true */
    ajp1_send_fn send;      /* peer_mac 恒为 hub_mac */
    /* 同步持久化整个设备状态（平台层序列化+双槽落盘）。
     * 返回 false = 未落盘，状态机回滚本次推进不动作。 */
    bool (*persist)(void *user);
    /* 下行命令执行（0x40-0x44/0x46；0x45 由状态机内部处理）。
     * data_cbor 为 data map 字节（可为 NULL/0）。返回 true =
     * 执行成功，状态机自动回 command_result(27) 对账。 */
    bool (*on_command)(void *user, uint8_t cmd_event,
                       const uint8_t *data_cbor, size_t data_len,
                       const uint8_t correlation[6], uint8_t level);
    /* ACK 到达通知（平台层停重传/信道切换用），可为 NULL。 */
    void (*on_ack)(void *user, uint32_t ack_seq, uint16_t ack_boot,
                   uint8_t delivery_status, uint8_t error_code,
                   uint16_t peer_epoch, uint8_t new_channel);
    /* 状态变化通知（PENDING/COMMITTED/REPAIRING/安全故障），
     * 可为 NULL。repairing/fault 为当前标志快照。 */
    void (*on_state)(void *user, enum ajp1_rekey_dev_state state,
                     uint16_t key_epoch, bool repairing, bool fault);
    void *user;
};

/* 已执行命令去重环（§4.3：持久化已执行命令 message_id，
 * 去重期至少 300 秒）。message_id 取 (epoch,hub_boot,hub_seq)。 */
#define AJP1_REKEY_DEV_CMD_DEDUP 8u
struct ajp1_rekey_dev_cmd_seen {
    bool     used;
    uint16_t epoch;
    uint16_t hub_boot;
    uint32_t hub_seq;
    uint64_t seen_ms;
};

struct ajp1_rekey_dev {
    struct ajp1_rekey_dev_cfg cfg;
    struct ajp1_pairing_record pairing; /* key_epoch 在此推进 */
    enum ajp1_rekey_dev_state state;
    bool     repairing;      /* peer_epoch>本地：等重新配对 */
    bool     safety_fault;   /* §4.2 24 小时规则/计数器自检 */
    uint32_t boot_counter;   /* 完整 32 位，平台层独立持久化 */
    uint32_t up_seq;         /* 当前 epoch 上行下一序号 */
    /* epoch 起始计数（发送侧 WRAP 自检 §4.1） */
    uint32_t epoch_start_counter;
    bool     epoch_start_available;
    /* 下行防重放（当前 epoch，作用域 epoch/hub_boot/down） */
    struct ajp1_replay_window replay_down;
    struct ajp1_boot_baseline baseline_down;
    /* 旧 epoch 保留（state==PENDING 时有效；用途仅限 §8.6
     * 第 2 条两件：解重发请求、旧空间重发回复） */
    bool     old_retained;
    uint16_t old_epoch;
    struct ajp1_replay_window old_replay_down;
    struct ajp1_boot_baseline old_baseline_down;
    uint32_t old_up_seq;     /* 旧 epoch 上行计数空间下一序号 */
    uint32_t old_epoch_start_counter;
    bool     old_epoch_start_available;
    /* 回复四元组（§8.6 第 3 条，与 key_epoch 同次原子持久化） */
    bool     tuple_valid;
    uint16_t tuple_epoch_new;
    uint8_t  tuple_nonce[AJP1_REKEY_NONCE_LEN];
    uint32_t tuple_reply_seq;
    uint16_t tuple_boot_at_reply;
    bool     tuple_ack_req;  /* 首回复 flags.bit3（Class B 捎带
                                路径置 1，§8.6 第 5 条；同 boot
                                重传逐字节复现含此位） */
    /* 冻结线 24 小时规则：冻结后首条已认证请求时刻（0=未计） */
    uint64_t frozen_first_req_ms;
    bool     frozen_req_seen;
    struct ajp1_rekey_dev_cmd_seen cmd_seen[AJP1_REKEY_DEV_CMD_DEDUP];
    uint8_t  cmd_seen_head;
    struct {
        uint32_t rx_ok, rx_bad_frame, rx_aead_fail, rx_replay;
        uint32_t rx_rollback, rx_bad_cbor, rx_cmd, rx_cmd_dup;
        uint32_t rekey_committed, rekey_reply_sent, rekey_rejected;
        uint32_t tx_event, tx_blocked, persist_fail;
    } stat;
};

/* 配对成功后初始化（epoch 起始计数 = 当前 boot_counter）。 */
void ajp1_rekey_dev_init(struct ajp1_rekey_dev *dev,
                         const struct ajp1_rekey_dev_cfg *cfg,
                         const struct ajp1_pairing_record *pairing,
                         uint32_t boot_counter);

/* 冷启动恢复：平台层先按 §4.1 递增并持久化 boot_counter，
 * 再把序列化状态载回并调用本函数做世代切换（up_seq/旧空间
 * seq 归零；四元组/保留窗口/故障标志保留）。boot 未变
 * （深睡唤醒）时不调用，状态原样续用。 */
void ajp1_rekey_dev_cold_boot(struct ajp1_rekey_dev *dev,
                              uint32_t boot_counter);

/* 设备状态序列化（双槽 payload；含配对记录与全部 Rekey/
 * 重放/去重状态）。反序列化严格校验，失败不破坏现有状态。 */
#define AJP1_REKEY_DEV_BLOB_MAX 512u
size_t ajp1_rekey_dev_serialize(const struct ajp1_rekey_dev *dev,
                                uint8_t *out, size_t cap);
bool ajp1_rekey_dev_deserialize(struct ajp1_rekey_dev *dev,
                                const uint8_t *buf, size_t len);

/* 上行业务事件发送（当前 epoch；冻结线/REPAIRING/安全故障/
 * WRAP 自检禁发时返回 false 不消耗 seq）。data_cbor 为 data
 * map 字节可为 NULL/0。seq_out 可为 NULL。 */
bool ajp1_rekey_dev_send_event(struct ajp1_rekey_dev *dev, uint8_t event,
                               const uint8_t *data_cbor, size_t data_len,
                               uint8_t level, bool ack_req,
                               uint64_t now_ms, uint32_t *seq_out);
/* Probe 发送（§10，载荷 target_hub_node_id）。 */
bool ajp1_rekey_dev_send_probe(struct ajp1_rekey_dev *dev,
                               uint64_t now_ms);

/* 下行帧入口（Data 命令 / ACK，含 pending_cmd 与 peer_epoch
 * 自愈）。now_ms 为注入时钟（24 小时规则与去重期用；须跨
 * 重启单调或为墙钟，见报告歧义清单）。 */
void ajp1_rekey_dev_rx(struct ajp1_rekey_dev *dev, const uint8_t *frame,
                       size_t len, uint64_t now_ms);
/* 周期 tick：24 小时安全故障判定。 */
void ajp1_rekey_dev_tick(struct ajp1_rekey_dev *dev, uint64_t now_ms);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_REKEY_H */
