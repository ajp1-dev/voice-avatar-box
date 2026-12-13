/*
 * AJP1 防重放窗口与 boot 回绕判定（线级 v0.4 §4.1/§4.3/§11.2）。
 *
 * 纯判定函数：状态结构体由调用方持有与持久化（作用域
 * (node_id, key_epoch, boot, direction)，§4.3），本层不做存储。
 * 回绕判定只认已通过 AEAD 认证的帧——调用方必须先解密验签、
 * 再调用判定，未认证帧头不得触发基线重建（§4.1）。
 */
#ifndef AJP1_REPLAY_H
#define AJP1_REPLAY_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------- §4.3 滑动窗口 ---------------- */
/* highest + 64 位位图：bit i 表示 seq = highest - i 已接受。 */
struct ajp1_replay_window {
    bool     established; /* 本 boot 世代已有首帧建立窗口 */
    uint16_t boot;        /* 窗口所属 boot 世代 */
    uint32_t highest;
    uint64_t bitmap;
};

enum ajp1_replay_verdict {
    AJP1_REPLAY_ACCEPT,    /* 新帧，窗口已更新（mark 版） */
    AJP1_REPLAY_DUPLICATE, /* 窗口内重复，丢弃（幂等） */
    AJP1_REPLAY_TOO_OLD,   /* seq <= highest-64，超出窗口丢弃 */
    AJP1_REPLAY_WRONG_BOOT,/* boot 与窗口世代不一致，调用方先走
                              boot 基线判定（新世代/回绕/回滚） */
};

/* 只判定不更新。窗口未建立时：同 boot 首帧 ACCEPT。 */
enum ajp1_replay_verdict ajp1_replay_peek(
    const struct ajp1_replay_window *win, uint16_t boot, uint32_t seq);

/* 判定并在 ACCEPT 时更新窗口（首帧建立窗口）。 */
enum ajp1_replay_verdict ajp1_replay_check_and_mark(
    struct ajp1_replay_window *win, uint16_t boot, uint32_t seq);

/* 新 boot 世代重置窗口（回绕重建/新世代首帧时调用方执行，
 * 与基线同次持久化）。 */
void ajp1_replay_reset(struct ajp1_replay_window *win, uint16_t boot);

/* ---------------- §4.1 boot 基线与回绕判定 ---------------- */
/* 每 (node_id, key_epoch) 一份；epoch 变化后清零重建。
 * guard_boot = 该 epoch 首条通过 AEAD 认证帧的 boot（回绕资格
 * 锚点）；wrapped = 本 epoch 已回绕重建过（至多一次）。 */
struct ajp1_boot_baseline {
    bool     established;
    uint16_t guard_boot;
    uint16_t last_boot;
    bool     wrapped;
};

enum ajp1_boot_verdict {
    AJP1_BOOT_FIRST,         /* epoch 首帧：建立 guard/last，wrapped=0 */
    AJP1_BOOT_OK,            /* 同世代或正常前进 */
    AJP1_BOOT_WRAP_REBUILD,  /* 合法 16 位回绕：重建基线、置 wrapped、
                                窗口按新世代重置 */
    AJP1_BOOT_ROLLBACK,      /* boot 倒退：0x08 触发性恢复路径 */
    AJP1_BOOT_SECOND_WRAP,   /* 同 epoch 第二次回绕重建：拒绝
                                （设备侧走 0x08；中继外层仅计数告警） */
    AJP1_BOOT_POST_WRAP_HIGH,/* 已回绕后 observed>=0xFF00：拒绝，
                                不更新基线、不建新窗口 */
    AJP1_BOOT_OLD_EPOCH,     /* 非当前活动 epoch：不进 WRAP 路径，
                                按旧 epoch 原窗口判 */
};

/*
 * 判定一帧已认证帧的 boot。is_current_epoch 为假直接 OLD_EPOCH。
 * 回绕条件（全部成立才 REBUILD）：当前活动 epoch + guard>=0xFF00
 * + WRAP=1 + last_boot>=0xFF00 + observed<0xFF00 + wrapped 未置位。
 */
enum ajp1_boot_verdict ajp1_boot_judge(
    const struct ajp1_boot_baseline *base, bool is_current_epoch,
    uint16_t observed_boot, bool wrap_flag);

/* 按判定结果更新基线（仅 FIRST/OK/WRAP_REBUILD 有动作）。
 * 调用方须把基线与重放窗口同次原子持久化（§4.1）。 */
void ajp1_boot_baseline_apply(struct ajp1_boot_baseline *base,
                              enum ajp1_boot_verdict verdict,
                              uint16_t observed_boot);

/* ---------------- §4.1 发送侧回绕自检 ---------------- */
struct ajp1_send_check {
    bool allowed;   /* false = 禁止加密任何帧，进恢复/安全故障 */
    bool wrap_flag; /* allowed 时本帧应置的 WRAP 位 */
};

/*
 * 加密任何帧之前自检（设备/音箱下行/中继外层同判据）。
 * epoch_start_counter 为本 epoch 开始时持久化的完整 32 位计数，
 * current_counter 为当前完整 32 位计数；wraps = 高16位之差。
 * (a) 起始 boot<0xFF00 且 wraps>=1 → 禁发（无回绕资格）；
 * (b) wraps>=2 → 禁发；wraps==1 且当前 boot>=起始 boot → 禁发。
 * 起始计数不可用（epoch_start_available=false）→ 禁发。
 */
struct ajp1_send_check ajp1_wrap_sender_check(
    bool epoch_start_available, uint32_t epoch_start_counter,
    uint32_t current_counter);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_REPLAY_H */
