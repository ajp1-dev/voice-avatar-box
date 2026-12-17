/*
 * AJP1 设备侧 Rekey 内部共享声明：ajp1_rekey_dev.c（初始化/
 * 上行发送/tick）与 ajp1_rekey_dev_rx.c（下行 Data/ACK 处理、
 * 请求提交、回复重发）之间共用。
 */
#ifndef AJP1_REKEY_DEV_INTERNAL_H
#define AJP1_REKEY_DEV_INTERNAL_H

#include "ajp1_rekey.h"

#define CMD_DEDUP_MS 300000ull /* 命令去重窗口 300 秒 */

void ajp1_rkdev_ctx(const struct ajp1_rekey_dev *dev, uint16_t epoch,
                    struct ajp1_session_ctx *ctx);
void ajp1_rkdev_notify_state(struct ajp1_rekey_dev *dev);
/* 同步落盘；失败计数并返回 false（调用方回滚快照）。 */
bool ajp1_rkdev_persist(struct ajp1_rekey_dev *dev);
/* 加密组帧并发送上行帧（epoch/boot/seq 由调用方定）。 */
bool ajp1_rkdev_seal_send(struct ajp1_rekey_dev *dev, uint8_t type,
                          uint8_t flags, uint16_t epoch, uint32_t seq,
                          const uint8_t *pt, size_t pt_len);
/* 发送侧 WRAP 自检（当前 epoch）；allowed 时写 wrap_flag。 */
bool ajp1_rkdev_sender_ok(const struct ajp1_rekey_dev *dev,
                          bool *wrap_flag_out);
/* 按四元组发送新空间回复（同 boot 逐字节复现；冷启动后
 * 分配新 seq 并先落盘更新四元组，§8.6 第 3 条）。 */
bool ajp1_rkdev_send_reply_tuple(struct ajp1_rekey_dev *dev,
                                 const struct ajp1_rekey_dev *snapshot);
/* Rekey 请求处理（独立 Data 与 pending_cmd 共用，§8.6）。 */
void ajp1_rkdev_handle_request(struct ajp1_rekey_dev *dev,
                               const struct ajp1_rekey_msg *msg,
                               uint16_t frame_epoch, uint16_t hub_boot,
                               bool via_pending, uint64_t now_ms,
                               const struct ajp1_rekey_dev *snapshot);
/* 下行普通命令执行 + 去重 + command_result(27)。 */
void ajp1_rkdev_execute_command(struct ajp1_rekey_dev *dev,
                                uint8_t cmd_event,
                                const uint8_t *pt, size_t pt_len,
                                uint16_t frame_epoch,
                                const struct ajp1_hdr *hdr,
                                uint8_t level, uint64_t now_ms,
                                const struct ajp1_rekey_dev *snapshot);

#endif /* AJP1_REKEY_DEV_INTERNAL_H */
