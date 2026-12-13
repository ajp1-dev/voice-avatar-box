/*
 * AJP1 ESP-NOW 传输（线级 v0.4 §14 共存，第③b期）。
 *
 * 设计选择：
 *   - 接收走 FreeRTOS 队列：ESP-NOW 接收回调跑在 Wi-Fi 任务里，
 *     只做"拷贝帧 + 源 MAC + RSSI 入队"，绝不在回调里跑网关逻辑；
 *     上层（ajp1_bridge 任务）用 ajp1_espnow_recv() 带超时取帧，
 *     超时即 tick/信标节拍。队列满丢帧并计数（空口洪泛时保护
 *     Wi-Fi 任务不被拖死；丢帧由协议层重传/重放窗口兜底）。
 *   - 信道跟随 Wi-Fi：peer channel=0（跟随当前信道），本层从不
 *     主动切信道——音箱 Wi-Fi 关联在哪个信道，ESP-NOW 就在哪个
 *     信道（§5 信标 channel 字段由上层读 ajp1_espnow_channel()）。
 *   - ESP-NOW 自身加密关闭（peer encrypt=false）：机密性/认证由
 *     AJP1 的 AES-128-GCM + Ed25519 信标承担（§3），不叠 PMK/LMK。
 *   - 前置条件：Wi-Fi 必须已 init 且 start（STA 模式）。xiaozhi 的
 *     Wi-Fi 栈可能被 wifi_change 试连流程停掉再拉起，停栈后
 *     ESP-NOW 失效；本层 init 失败/失效时 ajp1_espnow_ready()
 *     返回 false，上层周期重试 init 即可自愈，不需要事件回调。
 */
#ifndef AJP1_TRANSPORT_ESPNOW_H
#define AJP1_TRANSPORT_ESPNOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_ESPNOW_RX_QUEUE_DEPTH 16u

/*
 * 初始化 ESP-NOW 并注册广播 peer（FF:FF:FF:FF:FF:FF）。
 * Wi-Fi 未启动时返回 false（上层稍后重试）；已初始化时直接
 * 返回 true（幂等）。接收队列在首次 init 时创建，deinit 不销毁
 * 队列（避免上层阻塞在已销毁队列上），队列内容在 re-init 时清空。
 */
bool ajp1_espnow_init(void);

/* 反初始化（Wi-Fi 停栈被上层感知时调用）；未初始化时为空操作。 */
void ajp1_espnow_deinit(void);

/* ESP-NOW 当前是否可用（已 init 且 Wi-Fi 仍在运行）。 */
bool ajp1_espnow_ready(void);

/*
 * 发送一帧，签名与 ajp1_send_fn 一致（user 忽略，可直接作网关/
 * 配对的 send 回调）。peer_mac 全 FF 为广播；单播 peer 按需
 * add（channel=0 跟随 Wi-Fi）。返回 true 仅表示已交给 ESP-NOW
 * 队列，不保证对端收到（链路层确认不做等待，协议层 ACK 兜底）。
 * 帧长超过 ESP-NOW 上限（250B，等于 AJP1_MTU）返回 false。
 */
bool ajp1_espnow_send(void *user, const uint8_t peer_mac[6],
                      const uint8_t *frame, size_t len);

/*
 * 取一帧接收数据。timeout_ms 内无帧返回 0；有帧返回帧长，
 * src_mac / rssi_out 可为 NULL。buf 容量须 >= AJP1_MTU(250)，
 * 小于时返回 0 且帧被丢弃（调用方 bug，不做截断交付）。
 */
size_t ajp1_espnow_recv(uint8_t *buf, size_t cap, uint8_t src_mac[6],
                        int8_t *rssi_out, uint32_t timeout_ms);

/* 当前 Wi-Fi 信道（1-13）；Wi-Fi 未运行/未知返回 0。 */
uint8_t ajp1_espnow_channel(void);

/* 接收队列满丢帧计数（排障可见性）。 */
uint32_t ajp1_espnow_rx_dropped(void);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_TRANSPORT_ESPNOW_H */
