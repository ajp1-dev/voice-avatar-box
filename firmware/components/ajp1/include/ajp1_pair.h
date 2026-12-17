/*
 * AJP1 配对状态机（线级 v0.4 §7）：L2 SPAKE2+ 四步握手两端。
 *
 * 范围（第③b期设计）：L2 完整实现（网关侧 + 设备侧，参考设备
 * 复用设备侧）；L1 只留帧构造/transcript 纯函数（向量 V4 逐字节
 * 验收）与拒绝路径，不实现证书验证；L3 不实现（实验级，默认拒）。
 *
 * 纪律：纯 C11、零平台依赖、零动态分配。随机数/时钟/发送全部
 * 回调注入；状态结构体由调用方持有。握手失败立即清零临时密钥
 * 材料（§7.4 第 6 步）。只有密码学验证过的失败才计入退避
 * （§7.2 Pair_Error 安全边界四条），未认证 Pair_Error 只终止
 * 当次握手、不计数、不落盘。
 *
 * 全局未认证限速（与 (MAC,级别) 退避叠加，防轮换 MAC 洪泛：
 * 退避按 MAC 记账，轮换 MAC 每台都是"首次失败"，且每轮 M1
 * 都逼网关做 PBKDF2+SPAKE2++签名。参数理由见
 * ajp1_pair_ratelimit.c 文件头）：M1 密码学准入令牌桶 +
 * 未认证中止令牌桶 + 单窗口握手预算 + 并发上限 1（单槽，
 * 本状态机结构即上限）+ 持续重试的优先准入道。超限一律
 * 静默丢弃 + 计数，不回帧（不给攻击者速率/状态预言机，
 * 也不产生反射流量）；不发事件 31（语义是 (MAC,级别)
 * 锁定，轮换 MAC 逐条上送会洪泛离线队列），可见性走
 * 网关 stat 计数经 hub/status 上报，后端按增量告警。
 */
#ifndef AJP1_PAIR_H
#define AJP1_PAIR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_crypto.h"
#include "ajp1_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 配对级别（§7.1） */
#define AJP1_PAIR_LEVEL_L1 1u
#define AJP1_PAIR_LEVEL_L2 2u
#define AJP1_PAIR_LEVEL_L3 3u
/* allowed_levels 位掩码：bit(level) 置位 = 接受该级别。
 * 默认 L1|L2（L3 须显式开启，§7.1）；本期 L1 命中后因证书
 * 验证未实现以 0x01 拒绝且不计退避（见实现注释）。 */
#define AJP1_PAIR_ALLOW(level) (1u << (level))
#define AJP1_PAIR_ALLOW_DEFAULT \
    (AJP1_PAIR_ALLOW(AJP1_PAIR_LEVEL_L1) | AJP1_PAIR_ALLOW(AJP1_PAIR_LEVEL_L2))

/* 线级错误码（§7.2/§9 全局表，配对子集） */
enum ajp1_pair_error {
    AJP1_PE_OK = 0x00,
    AJP1_PE_CERT_INVALID = 0x01,
    AJP1_PE_SPAKE_FAIL = 0x02,
    AJP1_PE_WINDOW_CLOSED = 0x03,
    AJP1_PE_VERSION = 0x04,
    AJP1_PE_RATE_LIMITED = 0x05,
    AJP1_PE_INTERNAL = 0x06,
    AJP1_PE_REVOKED = 0x07,
    AJP1_PE_FORMAT = 0x0C,
    AJP1_PE_LEVEL_REJECTED = 0x0F,
};

#define AJP1_PAIR_SCHEMA_VERSION 1u  /* 本实现支持的 schema（§8.1） */
#define AJP1_PAIR_CODE_LEN 4u        /* L2 短码 4 位 ASCII 数字 */
#define AJP1_PAIR_RAND_LEN 16u
#define AJP1_PAIR_TIMEOUT_MS 30000u  /* 单步握手超时（实现选择） */
#define AJP1_PAIR_WINDOW_MAX_MS (5u * 60u * 1000u) /* §7.1 设备侧窗口 ≤5 分钟 */

/* 发送回调：frame 为完整空中帧；peer_mac 为链路目的地址
 * （配对期 peer_id 即设备临时 MAC，§7.2）。返回 false = 发送失败。 */
typedef bool (*ajp1_send_fn)(void *user, const uint8_t peer_mac[6],
                             const uint8_t *frame, size_t len);
/* 随机数回调：失败返回 false，状态机中止握手（不得降级）。 */
typedef bool (*ajp1_rand_fn)(void *user, uint8_t *out, size_t len);

/* 配对成功结果（两端同构；网关侧 node_id/epoch 由分配回调给出，
 * 设备侧由 M4 下发）。device_key 用完由调用方清零。 */
struct ajp1_pair_result {
    uint8_t  level;
    uint8_t  dev_mac[6];
    uint8_t  dev_node_id[6];
    uint8_t  home_id[AJP1_HOME_ID_LEN];
    uint16_t key_epoch;
    uint8_t  device_key[32];
    uint8_t  hub_node_id[6];
    uint8_t  hub_pubkey[AJP1_ED25519_PUB_LEN];
    uint8_t  neg_schema;
};

/* ---------------- 纯函数：派生与 transcript（向量验收面） ---------------- */

/* PBKDF2-HMAC-SHA256（§7.2 L2 冻结参数由 ajp1_spake2p_w0w1 固定，
 * 本函数通用，供 w0/w1 派生与测试）。 */
bool ajp1_pbkdf2_sha256(const uint8_t *password, size_t password_len,
                        const uint8_t *salt, size_t salt_len,
                        uint32_t iterations, uint8_t *out, size_t out_len);

/* 口令 -> (w0, w1) 32B 大端标量（已对群阶 n 取模，§7.2）。
 * A = 设备链路 MAC，B = hub_node_id。 */
bool ajp1_spake2p_w0w1(const char code[AJP1_PAIR_CODE_LEN],
                       const uint8_t dev_mac[6], const uint8_t hub_node[6],
                       uint8_t w0[32], uint8_t w1[32]);

/* SPAKE2+ 单侧计算（RFC 9383 P256-SHA256-HKDF-HMAC）。
 * 设备侧（prover）：share_out = pA，scalar_x 为临时标量；
 * 网关侧（verifier）：share_out = pB，scalar_y 为临时标量。
 * finish 时双方各自算出同一 K_shared（32B）。点校验：对端 share
 * 必须过 ajp1_p256_point_valid，否则返回 false。 */
struct ajp1_spake2p_ctx {
    uint8_t w0[32];
    uint8_t w1[32];
    uint8_t scalar[32];      /* x（设备）或 y（网关），用后清零 */
    uint8_t share[AJP1_P256_POINT_LEN]; /* pA 或 pB */
    bool    is_prover;
};
bool ajp1_spake2p_start(struct ajp1_spake2p_ctx *ctx, bool is_prover,
                        const uint8_t w0[32], const uint8_t w1[32],
                        const uint8_t scalar[32]);
bool ajp1_spake2p_finish(struct ajp1_spake2p_ctx *ctx,
                         const uint8_t peer_share[AJP1_P256_POINT_LEN],
                         const uint8_t dev_mac[6],
                         const uint8_t hub_node[6],
                         uint8_t k_shared[32]);

/* Transcript 拼装（§7.4 第 2 步）：PREFIX(19B) || LP(M1) ||
 * [LP(M1b)] || LP(M2头||0x02||M2字段) || [LP(M2b)]。
 * m1b/m2b 为 NULL/0 表示无此段（L2）。out 不足返回 0。 */
size_t ajp1_pair_transcript(uint8_t level, const uint8_t dev_mac[6],
                            const uint8_t hub_node[6],
                            const uint8_t *m1, size_t m1_len,
                            const uint8_t *m1b, size_t m1b_len,
                            const uint8_t *m2_seg, size_t m2_seg_len,
                            const uint8_t *m2b, size_t m2b_len,
                            uint8_t *out, size_t out_cap);
#define AJP1_TRANSCRIPT_MAX 640u /* L1 全段上限（474B 向量 + 余量） */

/* 握手密钥派生（§7.4 第 3-5 步）。 */
bool ajp1_pair_derive_keys(const uint8_t shared[32],
                           const uint8_t transcript_hash[32],
                           uint8_t k_handshake[16], uint8_t fk_dev[16],
                           uint8_t fk_hub[16]);
bool ajp1_pair_finished(const uint8_t fk[16],
                        const uint8_t transcript_hash[32],
                        uint8_t out[16]);
bool ajp1_pair_device_key(const uint8_t shared[32],
                          const uint8_t transcript_hash[32],
                          const uint8_t dev_node_id[6],
                          const uint8_t home_id[AJP1_HOME_ID_LEN],
                          uint8_t device_key[32]);

/* ---------------- 网关侧状态机 ---------------- */

struct ajp1_pair_hub_cfg {
    uint8_t  hub_node_id[6];
    uint8_t  hub_mac[6];
    uint8_t  hub_ed_priv[32];   /* 音箱身份私钥种子（§3.5） */
    uint16_t hub_boot;          /* M2 帧头 boot */
    uint8_t  allowed_levels;    /* AJP1_PAIR_ALLOW_* 位掩码 */
    ajp1_send_fn send;
    ajp1_rand_fn rand;
    void *user;
    /* node_id/epoch/home 分配（注册表侧实现）：成功填三项返回 true。
     * 在 M3 验证通过后、发 M4 前调用。 */
    bool (*allocate)(void *user, const uint8_t dev_mac[6],
                     uint8_t dev_node_id[6], uint16_t *key_epoch,
                     uint8_t home_id[AJP1_HOME_ID_LEN]);
    /* 审计事件 31（锁定/解除，§7.2 第 4 条）。locked=true 锁定，
     * false 解除（退避到期后首次成功或人工清除时回调）。 */
    void (*audit)(void *user, const uint8_t dev_mac[6], uint8_t level,
                  bool locked, uint32_t lock_ms);
    /* 配对成功（M4 已发出）。 */
    void (*on_paired)(void *user, const struct ajp1_pair_result *result);
    /* 测试钩子：非 NULL 时用固定标量/随机数（向量复现），生产置 NULL。
     * fixed_scalar 32B；fixed_rand 16B（M2 随机数）。 */
    const uint8_t *fixed_scalar;
    const uint8_t *fixed_rand;
};

/* 退避表槽位（(MAC, level) 维度，§7.2 第 3 条） */
#define AJP1_PAIR_BACKOFF_SLOTS 8u
struct ajp1_pair_backoff_entry {
    bool     used;
    uint8_t  mac[6];
    uint8_t  level;
    uint8_t  fail_count;        /* 连续密码学验证失败次数（成功清零；
                                 * 满 3 次起锁定，见 ajp1_pair_backoff.c） */
    uint64_t locked_until_ms;   /* 0 = 未锁定 */
    /* 未认证 Pair_Error 中止计数（§7.2 DoS 边界，不持久化） */
    uint8_t  unauth_aborts;
    uint64_t unauth_window_start_ms;
    uint64_t delay_until_ms;    /* 延迟响应到期（最小重发起间隔） */
};

/* ---- 全局未认证限速参数（理由见 ajp1_pair_ratelimit.c） ---- */
#define AJP1_PAIR_ADMIT_BURST        12u    /* M1 准入桶容量 */
#define AJP1_PAIR_ADMIT_REFILL_MS    5000u  /* 1 令牌/5 秒 = 12/分钟 */
#define AJP1_PAIR_ABORT_BURST        8u     /* 未认证中止桶容量 */
#define AJP1_PAIR_ABORT_REFILL_MS    5000u
#define AJP1_PAIR_WINDOW_BUDGET      32u    /* 单窗口准入握手上限 */
#define AJP1_PAIR_PRIORITY_SLOTS     16u    /* 持续重试记录表 */
#define AJP1_PAIR_PRIORITY_MIN_TRIES 3u     /* 被拒尝试次数门槛 */
#define AJP1_PAIR_PRIORITY_MIN_SPAN_MS 10000u /* 且跨度 >=10 秒 */
#define AJP1_PAIR_PRIORITY_COOLDOWN_MS 30000u /* 优先道全局冷却 */
#define AJP1_PAIR_PREEMPT_MIN_AGE_MS 10000u /* 占槽握手可被抢占年龄 */

struct ajp1_pair_token_bucket {
    uint32_t tokens_milli;   /* 千分之一令牌，整数演算免浮点 */
    uint64_t last_refill_ms;
    bool     initialized;
};

/* 被限速/占槽拒绝的 M1 持续重试记录：合法设备会按固定节拍
 * 重试同一 MAC，轮换 MAC 洪泛每台只出现一两次——据此给
 * 持续重试者开一条严格限速的优先道（有界延迟，见实现）。 */
struct ajp1_pair_retry_entry {
    bool     used;
    uint8_t  mac[6];
    uint8_t  tries;          /* 被拒尝试计数（封顶 255） */
    uint64_t first_ms;
    uint64_t last_ms;
};

enum ajp1_pair_hub_state {
    AJP1_PH_IDLE = 0,
    AJP1_PH_WAIT_M3,   /* M2 已发，等 M3 */
};

struct ajp1_pair_hub {
    struct ajp1_pair_hub_cfg cfg;
    enum ajp1_pair_hub_state state;
    bool     window_open;
    uint64_t window_deadline_ms;
    bool     code_set;
    char     code[AJP1_PAIR_CODE_LEN];
    /* 当前握手（并发上限 = 1，单槽即结构上限） */
    uint8_t  dev_mac[6];
    uint8_t  level;
    uint64_t deadline_ms;
    uint64_t handshake_start_ms; /* 准入时刻（抢占年龄判定） */
    /* 全局限速状态（抗滥用状态：关窗不清，与退避表同口径；
     * 临时握手材料关窗立即清零，见 ajp1_pair.c） */
    struct ajp1_pair_token_bucket admit_bucket;
    struct ajp1_pair_token_bucket abort_bucket;
    struct ajp1_pair_retry_entry retry[AJP1_PAIR_PRIORITY_SLOTS];
    uint64_t priority_last_ms;   /* 上次优先准入（冷却判定） */
    bool     priority_used;      /* priority_last_ms 是否有效 */
    uint32_t window_handshakes;  /* 本窗口已准入握手数（预算） */
    struct ajp1_spake2p_ctx spake;
    uint8_t  transcript[AJP1_TRANSCRIPT_MAX];
    size_t   transcript_len;
    uint8_t  transcript_hash[32];
    uint8_t  shared[32];
    uint8_t  k_handshake[16];
    uint8_t  fk_dev[16];
    uint8_t  fk_hub[16];
    uint8_t  m1_hash4[4];       /* Pair_Error 载荷哈希（M1 阶段） */
    struct ajp1_pair_backoff_entry backoff[AJP1_PAIR_BACKOFF_SLOTS];
    /* 计数器（排障可见性；限速计数由网关镜像进 gateway stat
     * 并经 hub/status 上报） */
    uint32_t stat_started, stat_ok, stat_fail_crypto, stat_fail_other;
    uint32_t stat_rate_limited;   /* M1 准入桶空静默丢弃 */
    uint32_t stat_busy_dropped;   /* 并发槽被占且未获优先准入 */
    uint32_t stat_budget_dropped; /* 单窗口预算耗尽静默丢弃 */
    uint32_t stat_abort_limited;  /* 未认证中止超限被忽略 */
    uint32_t stat_priority_admitted; /* 优先道准入（含抢占） */
    uint32_t stat_preempted;      /* 占槽握手被优先道抢占 */
};

void ajp1_pair_hub_init(struct ajp1_pair_hub *hub,
                        const struct ajp1_pair_hub_cfg *cfg);
/* 打开配对窗口并设置操作者输入的短码（窗口时长上限 5 分钟，
 * 超过按上限截断）。code 必须 4 位 ASCII 数字。 */
bool ajp1_pair_hub_open_window(struct ajp1_pair_hub *hub,
                               const char code[AJP1_PAIR_CODE_LEN],
                               uint64_t now_ms, uint32_t window_ms);
void ajp1_pair_hub_close_window(struct ajp1_pair_hub *hub);
/* 人工清除退避（§7.2 第 3 条额外手段）。 */
void ajp1_pair_hub_clear_backoff(struct ajp1_pair_hub *hub,
                                 const uint8_t mac[6], uint8_t level);
/* 喂入一帧 Pair 帧（完整空中帧）。非 Pair 帧返回 AJP1_ERR_TYPE。
 * 处理结果经 send/audit/on_paired 回调输出。 */
enum ajp1_err ajp1_pair_hub_rx(struct ajp1_pair_hub *hub,
                               const uint8_t *frame, size_t len,
                               uint64_t now_ms);
/* 周期 tick：窗口/握手超时处理。 */
void ajp1_pair_hub_tick(struct ajp1_pair_hub *hub, uint64_t now_ms);

/* ---------------- 设备侧状态机（参考设备复用） ---------------- */

struct ajp1_pair_dev_cfg {
    uint8_t  dev_mac[6];
    uint16_t dev_boot;          /* M1 帧头 boot */
    uint8_t  sleep_flag;        /* flags bit0：0 常电 1 休眠 */
    ajp1_send_fn send;
    ajp1_rand_fn rand;
    void *user;
    void (*on_paired)(void *user, const struct ajp1_pair_result *result);
    void (*on_failed)(void *user, uint8_t error_code);
    const uint8_t *fixed_scalar; /* 测试钩子，同网关侧 */
    const uint8_t *fixed_rand;
};

enum ajp1_pair_dev_state {
    AJP1_PD_IDLE = 0,
    AJP1_PD_WAIT_M2,
    AJP1_PD_WAIT_M4,
    AJP1_PD_DONE,
};

struct ajp1_pair_dev {
    struct ajp1_pair_dev_cfg cfg;
    enum ajp1_pair_dev_state state;
    char     code[AJP1_PAIR_CODE_LEN];
    uint8_t  hub_node_id[6];    /* 信标/发现阶段获知，start 时传入 */
    uint64_t deadline_ms;
    struct ajp1_spake2p_ctx spake;
    uint8_t  transcript[AJP1_TRANSCRIPT_MAX];
    size_t   transcript_len;
    uint8_t  transcript_hash[32];
    uint8_t  shared[32];
    uint8_t  k_handshake[16];
    uint8_t  fk_dev[16];
    uint8_t  fk_hub[16];
    uint8_t  hub_pubkey[AJP1_ED25519_PUB_LEN];
    uint8_t  neg_schema;
    uint32_t stat_started, stat_ok, stat_fail;
};

void ajp1_pair_dev_init(struct ajp1_pair_dev *dev,
                        const struct ajp1_pair_dev_cfg *cfg);
/* 设备侧按键进入配对模式后调用：发 M1。hub_node_id 来自信标。
 * code 为设备标签上的 4 位码。 */
bool ajp1_pair_dev_start(struct ajp1_pair_dev *dev,
                         const uint8_t hub_node_id[6],
                         const char code[AJP1_PAIR_CODE_LEN],
                         uint64_t now_ms);
enum ajp1_err ajp1_pair_dev_rx(struct ajp1_pair_dev *dev,
                               const uint8_t *frame, size_t len,
                               uint64_t now_ms);
void ajp1_pair_dev_tick(struct ajp1_pair_dev *dev, uint64_t now_ms);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_PAIR_H */
