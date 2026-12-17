/*
 * AJP1 网关内部共享声明：ajp1_gateway.c（收帧分发/ACK/配对接线）、
 * ajp1_gateway_data.c（上行 Data/Probe/Discover）、
 * ajp1_gateway_cmd.c（信标/命令下行/tick/吊销）与
 * ajp1_gateway_relay.c（§11 中继拆封/封装）之间共用。
 * 不对外暴露，平台层只 include ajp1_gateway.h。
 */
#ifndef AJP1_GATEWAY_INTERNAL_H
#define AJP1_GATEWAY_INTERNAL_H

#include "ajp1_gateway.h"
#include "ajp1_keys.h"
#include "ajp1_cbor.h"
#include "ajp1_rekey.h"

/* 由注册表记录拼会话上下文（home_id 取注册表）。 */
void ajp1_gw_session_ctx(struct ajp1_gateway *gw,
                         const struct ajp1_device_record *rec,
                         struct ajp1_session_ctx *ctx);
/* 同上但指定 key_epoch（Rekey 双 epoch 试解/旧钥构造）。 */
void ajp1_gw_session_ctx_epoch(struct ajp1_gateway *gw,
                               const struct ajp1_device_record *rec,
                               uint16_t key_epoch,
                               struct ajp1_session_ctx *ctx);

/* 同步立即落盘（cfg.persist_registry_now）；未注入返回 false。 */
bool ajp1_gw_persist_now(struct ajp1_gateway *gw);

/* 分配下行 seq（ACK/Data 共用，§4.2）：先做发送侧 WRAP 自检
 * （§4.1），禁发返回 false 且不消耗 seq；允许时写 seq/wrap_flag
 * 并立即递增记录 down_seq——发送失败也消耗，防 Nonce 复用。
 * hub_boot 世代变化时 down_seq 归零（§4.2）。 */
bool ajp1_gw_next_down_seq(struct ajp1_gateway *gw,
                           struct ajp1_device_record *rec,
                           uint32_t *seq_out, bool *wrap_flag_out);
/* 同上但可越冻结线分配（仅 Rekey 请求帧：冻结线后旧 epoch
 * 唯一允许的下行，§4.2；WRAP 自检/seq 耗尽仍禁发）。 */
bool ajp1_gw_next_down_seq_ex(struct ajp1_gateway *gw,
                              struct ajp1_device_record *rec,
                              bool allow_freeze_bypass,
                              uint32_t *seq_out, bool *wrap_flag_out);

/* 发一条 ACK（§9 固定部 12B，pending_cmd_len=0）。
 * via_relay_node 为 NULL 时直连发往 dest_mac；非 NULL 时
 * 内层 ACK 置 bit6 后经该中继封装下行（§11.3，dest_mac
 * 忽略）。WRAP 自检禁发或发送失败返回 false；成功 tx_ack++。 */
bool ajp1_gw_send_ack(struct ajp1_gateway *gw,
                      struct ajp1_device_record *rec,
                      const uint8_t dest_mac[6],
                      const uint8_t *via_relay_node,
                      uint32_t ack_seq, uint16_t ack_boot,
                      uint8_t status, uint8_t error_code,
                      uint8_t new_channel, uint8_t level,
                      uint64_t now_ms, bool allow_rekey_piggyback);

void ajp1_gw_emit_gen(struct ajp1_gateway *gw, uint8_t event,
                      const uint8_t node_id[6], uint16_t observed_boot,
                      uint8_t level, bool locked, uint32_t lock_ms);

void ajp1_gw_dirty(struct ajp1_gateway *gw);

/* 链路 MAC 是否可作回复目的地址（非全零/广播）。 */
bool ajp1_gw_mac_usable(const uint8_t mac[6]);

/* §4.1 试解限流：boot 已倒退帧每设备 10 秒最多试解 1 次。
 * 返回 true 表示本帧可试解（并已记账），false 表示窗口内
 * 直接丢弃。Data/Probe 与 Relay 外层共用同一限流槽。 */
bool ajp1_gw_trial_allowed(struct ajp1_gateway *gw,
                           const uint8_t node_id[6], uint64_t now_ms);

/* 上行处理（ajp1_gateway_data.c），收帧分发调用。
 * via_relay_node 非 NULL 表示内层帧经该中继到达（§11）：
 * 认证成功后学习下行路由、ACK 经中继回程；NULL 为直连，
 * 认证成功后清除该设备的中继路由（§11.3）。 */
void ajp1_gw_rx_data(struct ajp1_gateway *gw, const uint8_t *frame,
                     size_t len, const struct ajp1_hdr *hdr,
                     const uint8_t src_mac[6],
                     const uint8_t *via_relay_node, uint64_t now_ms);
void ajp1_gw_rx_probe(struct ajp1_gateway *gw, const uint8_t *frame,
                      size_t len, const struct ajp1_hdr *hdr,
                      const uint8_t src_mac[6],
                      const uint8_t *via_relay_node, uint64_t now_ms);
void ajp1_gw_rx_discover(struct ajp1_gateway *gw, const uint8_t *frame,
                         const struct ajp1_hdr *hdr);

/* CBOR 校验辅助（ajp1_gateway_cbor.c） */
bool ajp1_gw_parse_cap_map(const struct ajp1_cbor_node *nodes,
                           long map_idx, struct ajp1_caps *caps);
bool ajp1_gw_node_uint(const struct ajp1_cbor_node *nodes, long idx,
                       int64_t max, int64_t *out);
uint32_t ajp1_gw_required_data_mask(uint8_t event);

/* 中继（ajp1_gateway_relay.c，§11）：上行外层拆封分发；
 * 下行内层帧封装投递（inner 为已 seal 的完整下行帧，
 * bit6 由调用方在组帧时按 via 路径置位）。门控关闭时
 * rx 计数丢弃、deliver 返回 false。 */
void ajp1_gw_rx_relay(struct ajp1_gateway *gw, const uint8_t *frame,
                      size_t len, const struct ajp1_hdr *hdr,
                      const uint8_t src_mac[6], uint64_t now_ms);
bool ajp1_gw_relay_deliver(struct ajp1_gateway *gw,
                           const uint8_t relay_node[6],
                           const uint8_t *inner, size_t inner_len,
                           uint8_t level);

/* 设备当前下行路由：门控开且路由有效且中继记录存在且
 * 声明中继能力时返回中继 node_id 指针（记录内），否则
 * NULL（直连）。命令下行用；ACK 回程按到达路径走，
 * 不查本函数。 */
const uint8_t *ajp1_gw_route_for(struct ajp1_gateway *gw,
                                 const struct ajp1_device_record *rec);

/* Rekey（ajp1_gateway_rekey.c）：tick 驱动退避重发与预防性
 * 触发扫描；maybe_trigger 在上行帧处理后按观测值检查；
 * rx_reply 处理已认证的 0x45 回复（pre_auth 为认证前记录
 * 快照，落盘失败回滚窗口标记；frame_epoch 为试解命中
 * 的 epoch，pt 为明文 CBOR），完成确认/再 ACK/对账；
 * piggyback 把待换钥请求 CBOR 填入 ACK pending_cmd（节流
 * 内或无事务返回 0），sent 通知捎带已发出以更新退避。 */
void ajp1_gw_rekey_tick(struct ajp1_gateway *gw, uint64_t now_ms);
void ajp1_gw_rekey_maybe_trigger(struct ajp1_gateway *gw,
                                 struct ajp1_device_record *rec,
                                 uint64_t now_ms);
void ajp1_gw_rekey_rx_reply(struct ajp1_gateway *gw,
                            struct ajp1_device_record *rec,
                            const struct ajp1_device_record *pre_auth,
                            uint16_t frame_epoch,
                            const struct ajp1_hdr *hdr,
                            const uint8_t *pt, size_t pt_len,
                            const uint8_t src_mac[6],
                            const uint8_t *via_relay_node,
                            uint64_t now_ms);
size_t ajp1_gw_rekey_piggyback(struct ajp1_gateway *gw,
                               struct ajp1_device_record *rec,
                               uint64_t now_ms,
                               uint8_t out[AJP1_REKEY_REQ_CBOR_LEN]);
void ajp1_gw_rekey_piggyback_sent(struct ajp1_gateway *gw,
                                  struct ajp1_device_record *rec,
                                  uint32_t ack_seq, uint64_t now_ms);

#endif /* AJP1_GATEWAY_INTERNAL_H */
