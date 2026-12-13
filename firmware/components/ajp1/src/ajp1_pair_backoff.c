/*
 * AJP1 配对退避表（线级 v0.4 §7.2/§7.4）：(MAC, level) 维度
 * 指数退避与未认证 Pair_Error 的 DoS 延迟计数。规则见
 * ajp1_pair.c 文件头；本文件只做表维护与审计回调触发。
 *
 * 锁定口径（§7.4「连续失败 3 次锁定」+ §7.2 第 3 条退避表）：
 * 连续密码学验证失败前 2 次只计数、不锁定；第 3 次首次锁定
 * 1 分钟，其后每次再失败依次 5/15/30/60 分钟封顶（上限
 * 1 小时，永不永久锁）。锁定期内新握手在 M1 阶段被拒 0x05、
 * 不计数（ajp1_pair.c），故到期后下一次失败立即进下一档；
 * 配对成功清零连续计数。锁定/解除发审计事件 31（§7.2 第 4
 * 条）：前 2 次未锁定不发，解除只在确有锁定记录时发。
 */
#include "ajp1_pair_internal.h"

/* 首次锁定所需的连续失败次数（§7.4）。 */
#define PAIR_LOCK_THRESHOLD 3u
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

/* 取槽位：优先空槽；满时依次淘汰无失败记录的条目（未认证
 * 计数专用条目）、未锁定的失败条目（连续失败 <3 次），最后
 * 才淘汰最早到期的锁定条目——避免攻击者用大量伪造 MAC 把
 * 受害者的锁定记录挤掉（反之亦然，见报告）。 */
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
    for (size_t i = 0; i < AJP1_PAIR_BACKOFF_SLOTS && !victim; i++)
        if (hub->backoff[i].locked_until_ms == 0)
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

/* 密码学验证过的失败：连续计数；满 3 次起按档位锁定
 * （第 3 次 1 分钟，其后 5/15/30/60 封顶）+ 审计事件 31。
 * 前 2 次只计数：不锁定、不发审计（§7.4「连续失败 3 次
 * 锁定」）。调用方保证锁定期内不走到这里（M1 已拒 0x05、
 * 不计数），故 fail_count 与档位一一对应、到期后下一次
 * 失败立即进下一档。 */
void pair_backoff_crypto_fail(struct ajp1_pair_hub *hub,
                                       const uint8_t mac[6], uint8_t level,
                                       uint64_t now_ms)
{
    struct ajp1_pair_backoff_entry *e = pair_backoff_get(hub, mac, level);
    if (e->fail_count < 0xFFu)
        e->fail_count++;
    hub->stat_fail_crypto++;
    if (e->fail_count < PAIR_LOCK_THRESHOLD)
        return;
    size_t idx = e->fail_count - PAIR_LOCK_THRESHOLD;
    if (idx >= sizeof(BACKOFF_MINUTES) / sizeof(BACKOFF_MINUTES[0]))
        idx = sizeof(BACKOFF_MINUTES) / sizeof(BACKOFF_MINUTES[0]) - 1;
    uint32_t lock_ms = BACKOFF_MINUTES[idx] * 60u * 1000u;
    e->locked_until_ms = now_ms + lock_ms;
    pair_hub_audit(hub, mac, level, true, lock_ms);
}

/* 配对成功：清连续失败计数；此前确有锁定记录（哪怕已到期）
 * 才发解除审计——前 2 次失败从未锁定，不发事件 31。 */
void pair_backoff_success(struct ajp1_pair_hub *hub,
                                   const uint8_t mac[6], uint8_t level)
{
    struct ajp1_pair_backoff_entry *e = pair_backoff_find(hub, mac, level);
    if (!e)
        return;
    if (e->locked_until_ms != 0)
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
    if (e->locked_until_ms != 0)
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

