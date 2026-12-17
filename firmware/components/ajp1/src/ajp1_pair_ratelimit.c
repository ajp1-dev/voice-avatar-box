/*
 * AJP1 配对全局未认证限速与资源上限（与 (MAC,级别) 退避叠加）。
 *
 * 为什么需要全局层：退避按 (MAC,级别) 记账，攻击者轮换链路
 * MAC 时每台都是"首次失败"，退避永不触发；每轮 M1 又逼网关
 * 做 PBKDF2-4096 + SPAKE2+ 群运算 + Ed25519 签名，是未认证
 * 入口最贵的一步。全局层把"准入密码学握手"的速率与单窗口
 * 总量钉死，退避继续管单 MAC 的在线猜码，两层互补。
 *
 * 参数理由（合法配对 5 分钟窗内不受影响、洪泛压到低速率）：
 *  - 准入桶容量 12、补充 1/5 秒（12/分钟）：合法场景一窗内
 *    连配多台 + 偶发重试是突发个位数，12 的突发余量足够；
 *    持续速率 12/分钟远高于人工按键/输码节奏。洪泛下每分钟
 *    最多 12 次昂贵握手（外加优先道 2/分钟），且每窗猜码
 *    总量被预算再钉一层（见下），对 4 位码（10000 种）单窗
 *    成功率 <= 32/10000。
 *  - 单窗口预算 32 次准入：注册表上限 16 台，一窗连配满屋
 *    设备 + 每台一次重试仍在预算内；预算耗尽后静默丢弃，
 *    操作者重开窗口即重置（攻击者开不了窗）。预算同时是
 *    令牌桶参数将来放宽/时钟跳变时的第二道闸。
 *  - 并发上限 1：状态机单槽结构即上限（占槽握手 30 秒单步
 *    超时回收，关窗立即清零）。占槽期间异 MAC 的 M1 默认
 *    静默丢弃——但这也意味着攻击者先占槽 + 持续洪泛时，
 *    合法设备靠普通重试永远抢不到槽（槽一空，洪泛帧先到）。
 *  - 优先道（有界延迟）：被拒尝试按 MAC 记录，同一 MAC
 *    被拒 >=3 次且跨度 >=10 秒（合法设备固定节拍重试的
 *    形态；轮换 MAC 每台只出现一两次，攒不够）后获得优先
 *    准入资格：可绕过空桶，且占槽握手年龄 >=10 秒时可
 *    抢占（合法握手 M1->M3 是亚秒级，10 秒宽限足够；被
 *    抢占的只可能是卡死/攻击者握手）。优先道全局冷却
 *    30 秒：攻击者固定一个 MAC 模拟持续重试也只能拿到
 *    2/分钟，且该 MAC 随即受 (MAC,级别) 退避管辖（3 次
 *    密码学失败锁定）。合法设备在洪泛下的最坏延迟约为
 *    资格跨度 10 秒 + 冷却剩余 <=30 秒，有界。
 *  - 未认证中止桶容量 8、补充 1/5 秒：Pair_Error 未经认证
 *    却能终止当次握手（§7.2），洪泛时它就是杀合法握手的
 *    武器。超限后忽略中止帧、握手继续——与规范"只终止
 *    当次握手"的偏差仅发生在全局速率超限时，属 DoS 防护
 *    取舍（规范未定义全局口径，见报告疑问）。容量 8 保证
 *    正常干扰下行为与规范一致。
 *
 * 超限一律静默丢弃 + 计数：不回 Pair_Error（回帧等于给
 * 攻击者速率/状态预言机并产生反射流量；合法设备靠重试
 * 节拍自然等到令牌/优先道）。不发事件 31：其语义是
 * (MAC,级别) 锁定/解除，轮换 MAC 逐条上送会洪泛 64 条
 * 离线队列并误导家属；全局限速可见性走计数器经
 * hub/status 上报，后端按增量告警。
 *
 * 时钟假定单调毫秒（平台 esp_timer / 主机测试注入）；时钟
 * 回退时不补充令牌、不放行冷却（fail-closed）。
 */
#include "ajp1_pair_internal.h"

static bool bucket_take(struct ajp1_pair_token_bucket *b, uint32_t burst,
                        uint32_t refill_ms, uint64_t now_ms)
{
    uint32_t cap = burst * 1000u;
    if (!b->initialized) {
        b->initialized = true;
        b->tokens_milli = cap;
        b->last_refill_ms = now_ms;
    } else if (now_ms > b->last_refill_ms) {
        uint64_t elapsed = now_ms - b->last_refill_ms;
        /* 补充量封顶到容量，防 elapsed 极大时乘法溢出 */
        uint64_t add = elapsed >= (uint64_t)refill_ms * burst
                           ? cap
                           : elapsed * 1000u / refill_ms;
        uint32_t tokens = b->tokens_milli + (uint32_t)add;
        b->tokens_milli = tokens > cap ? cap : tokens;
        b->last_refill_ms = now_ms;
    }
    if (b->tokens_milli < 1000u)
        return false;
    b->tokens_milli -= 1000u;
    return true;
}

static struct ajp1_pair_retry_entry *
retry_find(struct ajp1_pair_hub *hub, const uint8_t mac[6])
{
    for (size_t i = 0; i < AJP1_PAIR_PRIORITY_SLOTS; i++) {
        struct ajp1_pair_retry_entry *e = &hub->retry[i];
        if (e->used && memcmp(e->mac, mac, 6) == 0)
            return e;
    }
    return NULL;
}

/* 记录一次被拒尝试。表满淘汰尝试次数最少者（轮换洪泛的
 * 一次性条目先走，持续重试者的记录留得住），并列淘汰
 * 最久未刷新者。 */
static void retry_record(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                         uint64_t now_ms)
{
    struct ajp1_pair_retry_entry *e = retry_find(hub, mac);
    if (!e) {
        for (size_t i = 0; i < AJP1_PAIR_PRIORITY_SLOTS && !e; i++)
            if (!hub->retry[i].used)
                e = &hub->retry[i];
        if (!e) {
            e = &hub->retry[0];
            for (size_t i = 1; i < AJP1_PAIR_PRIORITY_SLOTS; i++) {
                struct ajp1_pair_retry_entry *c = &hub->retry[i];
                if (c->tries < e->tries ||
                    (c->tries == e->tries && c->last_ms < e->last_ms))
                    e = c;
            }
        }
        memset(e, 0, sizeof(*e));
        e->used = true;
        memcpy(e->mac, mac, 6);
        e->first_ms = now_ms;
    }
    if (e->tries < 0xFFu)
        e->tries++;
    e->last_ms = now_ms;
}

/* 优先资格：持续重试形态且记录新鲜（30 秒内有被拒尝试；
 * 陈旧记录不给资格，防攒一次资格长期刷廉价拒绝回复）。 */
bool pair_rl_qualified(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                       uint64_t now_ms)
{
    struct ajp1_pair_retry_entry *e = retry_find(hub, mac);
    return e && e->tries >= AJP1_PAIR_PRIORITY_MIN_TRIES &&
           now_ms >= e->first_ms &&
           now_ms - e->first_ms >= AJP1_PAIR_PRIORITY_MIN_SPAN_MS &&
           now_ms >= e->last_ms && now_ms - e->last_ms <= 30000u;
}

static void retry_clear(struct ajp1_pair_hub *hub, const uint8_t mac[6])
{
    struct ajp1_pair_retry_entry *e = retry_find(hub, mac);
    if (e)
        memset(e, 0, sizeof(*e));
}

void pair_rl_window_open(struct ajp1_pair_hub *hub)
{
    hub->window_handshakes = 0; /* 预算按窗口重置；桶/记录不清 */
}

/*
 * M1 密码学准入判定（廉价检查——窗口/格式/退避/级别——已在
 * 调用方通过，本函数只管资源闸门）。slot_busy_other 表示
 * 并发槽被异 MAC 握手占用：普通令牌不抢占，只有优先道
 * 且占槽年龄足够才抢占。准入时计窗口预算并清重试记录；
 * 拒绝时记录尝试（预算耗尽除外：优先道也绕不过预算，
 * 记录无意义）并计数，调用方静默丢弃不回帧。
 */
enum pair_admit pair_rl_admit(struct ajp1_pair_hub *hub,
                              const uint8_t mac[6], uint64_t now_ms,
                              bool slot_busy_other)
{
    if (hub->window_handshakes >= AJP1_PAIR_WINDOW_BUDGET) {
        hub->stat_budget_dropped++;
        return PAIR_ADMIT_DENY;
    }
    if (!slot_busy_other &&
        bucket_take(&hub->admit_bucket, AJP1_PAIR_ADMIT_BURST,
                    AJP1_PAIR_ADMIT_REFILL_MS, now_ms)) {
        hub->window_handshakes++;
        retry_clear(hub, mac);
        return PAIR_ADMIT_NORMAL;
    }
    bool cooldown_ok = !hub->priority_used ||
                       (now_ms >= hub->priority_last_ms &&
                        now_ms - hub->priority_last_ms >=
                            AJP1_PAIR_PRIORITY_COOLDOWN_MS);
    bool preempt_ok = !slot_busy_other ||
                      (now_ms >= hub->handshake_start_ms &&
                       now_ms - hub->handshake_start_ms >=
                           AJP1_PAIR_PREEMPT_MIN_AGE_MS);
    if (cooldown_ok && preempt_ok &&
        pair_rl_qualified(hub, mac, now_ms)) {
        hub->priority_used = true;
        hub->priority_last_ms = now_ms;
        hub->window_handshakes++;
        hub->stat_priority_admitted++;
        if (slot_busy_other)
            hub->stat_preempted++;
        retry_clear(hub, mac);
        return PAIR_ADMIT_PRIORITY;
    }
    retry_record(hub, mac, now_ms);
    if (slot_busy_other)
        hub->stat_busy_dropped++;
    else
        hub->stat_rate_limited++;
    return PAIR_ADMIT_DENY;
}

/* 未认证 Pair_Error 中止准入：超限忽略中止（握手继续）。 */
bool pair_rl_abort_admit(struct ajp1_pair_hub *hub, uint64_t now_ms)
{
    if (bucket_take(&hub->abort_bucket, AJP1_PAIR_ABORT_BURST,
                    AJP1_PAIR_ABORT_REFILL_MS, now_ms))
        return true;
    hub->stat_abort_limited++;
    return false;
}
