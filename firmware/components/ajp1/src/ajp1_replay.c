/*
 * AJP1 防重放窗口与 boot 回绕判定实现（线级 v0.4 §4.1/§4.3）。
 */
#include "ajp1_replay.h"

#include <string.h>

enum ajp1_replay_verdict ajp1_replay_peek(
    const struct ajp1_replay_window *win, uint16_t boot, uint32_t seq)
{
    if (!win->established)
        return AJP1_REPLAY_ACCEPT; /* 首帧建立窗口 */
    if (boot != win->boot)
        return AJP1_REPLAY_WRONG_BOOT;
    if (seq > win->highest)
        return AJP1_REPLAY_ACCEPT;
    uint32_t diff = win->highest - seq;
    if (diff >= 64)
        return AJP1_REPLAY_TOO_OLD; /* seq <= highest-64 */
    if (win->bitmap & (1ull << diff))
        return AJP1_REPLAY_DUPLICATE;
    return AJP1_REPLAY_ACCEPT; /* 窗口内乱序补帧 */
}

enum ajp1_replay_verdict ajp1_replay_check_and_mark(
    struct ajp1_replay_window *win, uint16_t boot, uint32_t seq)
{
    enum ajp1_replay_verdict v = ajp1_replay_peek(win, boot, seq);
    if (v != AJP1_REPLAY_ACCEPT)
        return v;
    if (!win->established) {
        win->established = true;
        win->boot = boot;
        win->highest = seq;
        win->bitmap = 1ull;
        return v;
    }
    if (seq > win->highest) {
        uint32_t shift = seq - win->highest;
        win->bitmap = (shift >= 64) ? 0 : (win->bitmap << shift);
        win->bitmap |= 1ull;
        win->highest = seq;
    } else {
        win->bitmap |= 1ull << (win->highest - seq);
    }
    return v;
}

void ajp1_replay_reset(struct ajp1_replay_window *win, uint16_t boot)
{
    memset(win, 0, sizeof(*win));
    win->boot = boot;
    /* established=false：新世代首帧建立窗口，旧世代位图不得
     * 拒绝新世代帧（§4.1 回绕重建同理）。 */
}

enum ajp1_boot_verdict ajp1_boot_judge(
    const struct ajp1_boot_baseline *base, bool is_current_epoch,
    uint16_t observed_boot, bool wrap_flag)
{
    if (!is_current_epoch)
        return AJP1_BOOT_OLD_EPOCH; /* 保留旧 epoch 不得触发重建 */
    if (!base->established)
        return AJP1_BOOT_FIRST;

    if (observed_boot >= base->last_boot) {
        /* 已回绕后高 boot 帧：回绕前世代延迟帧数值大于新基线，
         * 不得当新世代接受（§4.1/§11.2）。 */
        if (base->wrapped && observed_boot >= 0xFF00)
            return AJP1_BOOT_POST_WRAP_HIGH;
        return AJP1_BOOT_OK;
    }

    /* observed < last_boot：倒退或回绕 */
    if (base->wrapped && wrap_flag)
        return AJP1_BOOT_SECOND_WRAP; /* 含回绕后晚到的低 boot 帧 */
    if (base->guard_boot >= 0xFF00 && wrap_flag &&
        base->last_boot >= 0xFF00 && observed_boot < 0xFF00 &&
        !base->wrapped)
        return AJP1_BOOT_WRAP_REBUILD;
    return AJP1_BOOT_ROLLBACK;
}

void ajp1_boot_baseline_apply(struct ajp1_boot_baseline *base,
                              enum ajp1_boot_verdict verdict,
                              uint16_t observed_boot)
{
    switch (verdict) {
    case AJP1_BOOT_FIRST:
        base->established = true;
        base->guard_boot = observed_boot;
        base->last_boot = observed_boot;
        base->wrapped = false;
        break;
    case AJP1_BOOT_OK:
        if (observed_boot > base->last_boot)
            base->last_boot = observed_boot;
        break;
    case AJP1_BOOT_WRAP_REBUILD:
        base->last_boot = observed_boot;
        base->wrapped = true; /* 与基线同次原子置位（调用方持久化） */
        break;
    default:
        break; /* 拒绝类判定不改变基线 */
    }
}

struct ajp1_send_check ajp1_wrap_sender_check(
    bool epoch_start_available, uint32_t epoch_start_counter,
    uint32_t current_counter)
{
    struct ajp1_send_check r = { false, false };
    if (!epoch_start_available)
        return r; /* 起始计数不可用 = 自检失败，禁止加密 */
    int64_t wraps = (int64_t)(current_counter >> 16) -
                    (int64_t)(epoch_start_counter >> 16);
    if (wraps < 0)
        return r; /* 计数器倒退，配对记录与计数器不一致 */
    uint16_t start_boot = (uint16_t)(epoch_start_counter & 0xFFFFu);
    uint16_t cur_boot = (uint16_t)(current_counter & 0xFFFFu);
    if (start_boot < 0xFF00 && wraps >= 1)
        return r; /* (a) 无回绕资格 */
    if (wraps >= 2)
        return r; /* (b) 已回绕两次 */
    if (wraps == 1 && cur_boot >= start_boot)
        return r; /* (b) 该 boot 世代已在首圈用过 */
    r.allowed = true;
    r.wrap_flag = (wraps >= 1);
    return r;
}
