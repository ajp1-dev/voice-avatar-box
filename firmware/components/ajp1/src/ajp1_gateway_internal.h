/*
 * AJP1 网关内部共享声明：ajp1_gateway.c（收帧分发/ACK/配对接线）
 * 与 ajp1_gateway_cmd.c（信标/命令下行/tick/吊销）之间共用。
 * 不对外暴露，平台层只 include ajp1_gateway.h。
 */
#ifndef AJP1_GATEWAY_INTERNAL_H
#define AJP1_GATEWAY_INTERNAL_H

#include "ajp1_gateway.h"
#include "ajp1_keys.h"

/* 由注册表记录拼会话上下文（home_id 取注册表）。 */
void ajp1_gw_session_ctx(struct ajp1_gateway *gw,
                         const struct ajp1_device_record *rec,
                         struct ajp1_session_ctx *ctx);

/* 分配下行 seq（ACK/Data 共用，§4.2）：先做发送侧 WRAP 自检
 * （§4.1），禁发返回 false 且不消耗 seq；允许时写 seq/wrap_flag
 * 并立即递增记录 down_seq——发送失败也消耗，防 Nonce 复用。
 * hub_boot 世代变化时 down_seq 归零（§4.2）。 */
bool ajp1_gw_next_down_seq(struct ajp1_gateway *gw,
                           struct ajp1_device_record *rec,
                           uint32_t *seq_out, bool *wrap_flag_out);

/* 发一条 ACK（§9 固定部 12B，pending_cmd_len=0）。dest_mac 为
 * 链路目的地址（回复帧用源 MAC，定向通知同理）。WRAP 自检禁发
 * 或发送失败返回 false；成功 tx_ack++。 */
bool ajp1_gw_send_ack(struct ajp1_gateway *gw,
                      struct ajp1_device_record *rec,
                      const uint8_t dest_mac[6],
                      uint32_t ack_seq, uint16_t ack_boot,
                      uint8_t status, uint8_t error_code,
                      uint8_t new_channel, uint8_t level);

void ajp1_gw_emit_gen(struct ajp1_gateway *gw, uint8_t event,
                      const uint8_t node_id[6], uint16_t observed_boot,
                      uint8_t level, bool locked, uint32_t lock_ms);

void ajp1_gw_dirty(struct ajp1_gateway *gw);

/* 上行处理（ajp1_gateway_data.c），收帧分发调用。 */
void ajp1_gw_rx_data(struct ajp1_gateway *gw, const uint8_t *frame,
                     size_t len, const struct ajp1_hdr *hdr,
                     const uint8_t src_mac[6], uint64_t now_ms);
void ajp1_gw_rx_probe(struct ajp1_gateway *gw, const uint8_t *frame,
                      size_t len, const struct ajp1_hdr *hdr,
                      const uint8_t src_mac[6], uint64_t now_ms);
void ajp1_gw_rx_discover(struct ajp1_gateway *gw, const uint8_t *frame,
                         const struct ajp1_hdr *hdr);

#endif /* AJP1_GATEWAY_INTERNAL_H */
