/*
 * AJP1 配对退避表（线级 v0.4 §7.2）：(MAC, level) 维度指数
 * 退避与未认证 Pair_Error 的 DoS 延迟计数。规则见 ajp1_pair.c
 * 文件头；本文件只做表维护与审计回调触发。
 */
#include "ajp1_pair_internal.h"

static const uint32_t BACKOFF_MINUTES[] = {1, 5, 15, 30, 60};

/* ---------------- 退避表（(MAC, level) 维度） ---------------- */

struct ajp1_pair_backoff_entry *
pair_backoff_find(struct ajp1_pair_hub *hub, const uint8_t mac[6], uint8_t level)
{
    for (size_t i = 0; i < AJP1_PAIR_BACKOFF_SLOTS; i++) {
        struct ajp1_pair_backoff_entry *e = &hub->backoff[i];
        if (e->used && e->level == level && memcmp(e->mac, mac, 6) == 0)
            return e;
    }
    return NULL;
}

/* 取槽位：优先空槽；满时先淘汰无失败记录的条目（未认证计数
 * 专用条目），最后才淘汰最早到期的锁定条目——避免攻击者用
 * 大量伪造 MAC 把受害者的锁定记录挤掉（反之亦然，见报告）。 */
struct ajp1_pair_backoff_entry *
pair_backoff_get(struct ajp1_pair_hub *hub, const uint8_t mac[6], uint8_t level)
{
    struct ajp1_pair_backoff_entry *e = pair_backoff_find(hub, mac, level);
    if (e)
        return e;
    struct ajp1_pair_backoff_entry *victim = NULL;
    for (size_t i = 0; i < AJP1_PAIR_BACKOFF_SLOTS && !victim; i++)
        if (!hub->backoff[i].used)
            victim = &hub->backoff[i];
    for (size_t i = 0; i < AJP1_PAIR_BACKOFF_SLOTS && !victim; i++)
        if (hub->backoff[i].fail_count == 0)
            victim = &hub->backoff[i];
    if (!victim) {
        victim = &hub->backoff[0];
        for (size_t i = 1; i < AJP1_PAIR_BACKOFF_SLOTS; i++)
            if (hub->backoff[i].locked_until_ms < victim->locked_until_ms)
                victim = &hub->backoff[i];
    }
    memset(victim, 0, sizeof(*victim));
    victim->used = true;
    memcpy(victim->mac, mac, 6);
    victim->level = level;
    return victim;
}

void pair_hub_audit(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                      uint8_t level, bool locked, uint32_t lock_ms)
{
    if (hub->cfg.audit)
        hub->cfg.audit(hub->cfg.user, mac, level, locked, lock_ms);
}

/* 密码学验证过的失败：计数 + 指数退避锁定 + 审计事件 31。 */
void pair_backoff_crypto_fail(struct ajp1_pair_hub *hub,
                                       const uint8_t mac[6], uint8_t level,
                                       uint64_t now_ms)
{
    struct ajp1_pair_backoff_entry *e = pair_backoff_get(hub, mac, level);
    if (e->fail_count < 0xFFu)
        e->fail_count++;
    size_t idx = e->fail_count - 1;
    if (idx >= sizeof(BACKOFF_MINUTES) / sizeof(BACKOFF_MINUTES[0]))
        idx = sizeof(BACKOFF_MINUTES) / sizeof(BACKOFF_MINUTES[0]) - 1;
    uint32_t lock_ms = BACKOFF_MINUTES[idx] * 60u * 1000u;
    e->locked_until_ms = now_ms + lock_ms;
    hub->stat_fail_crypto++;
    pair_hub_audit(hub, mac, level, true, lock_ms);
}

/* 配对成功：清连续失败计数；此前有锁定记录则发解除审计。 */
void pair_backoff_success(struct ajp1_pair_hub *hub,
                                   const uint8_t mac[6], uint8_t level)
{
    struct ajp1_pair_backoff_entry *e = pair_backoff_find(hub, mac, level);
    if (!e)
        return;
    if (e->fail_count > 0)
        pair_hub_audit(hub, mac, level, false, 0);
    e->fail_count = 0;
    e->locked_until_ms = 0;
    e->unauth_aborts = 0;
    e->delay_until_ms = 0;
}

void ajp1_pair_hub_clear_backoff(struct ajp1_pair_hub *hub,
                                 const uint8_t mac[6], uint8_t level)
{
    if (!hub || !mac)
        return;
    struct ajp1_pair_backoff_entry *e = pair_backoff_find(hub, mac, level);
    if (!e)
        return;
    if (e->fail_count > 0 || e->locked_until_ms != 0)
        pair_hub_audit(hub, mac, level, false, 0);
    memset(e, 0, sizeof(*e));
}

/* 未认证 Pair_Error 中止计数（§7.2 DoS 边界）：不计退避、
 * 不产生审计；10 分钟内超 5 次则进入 60 秒延迟响应期。 */
void pair_unauth_abort(struct ajp1_pair_hub *hub,
                                const uint8_t mac[6], uint8_t level,
                                uint64_t now_ms)
{
    struct ajp1_pair_backoff_entry *e = pair_backoff_get(hub, mac, level);
    /* 窗口起点初值 0 与 now=0 不冲突：差值判据本身足够，
     * 不用 0 作哨兵（否则 t=0 的中止永远计不上数）。 */
    if (now_ms - e->unauth_window_start_ms > PAIR_UNAUTH_WINDOW_MS) {
        e->unauth_window_start_ms = now_ms;
        e->unauth_aborts = 0;
    }
    e->unauth_aborts++;
    if (e->unauth_aborts > PAIR_UNAUTH_MAX) {
        e->delay_until_ms = now_ms + PAIR_DELAY_MS;
        e->unauth_aborts = 0;
        e->unauth_window_start_ms = now_ms;
    }
}

