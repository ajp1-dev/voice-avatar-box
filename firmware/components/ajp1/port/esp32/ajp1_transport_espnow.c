/*
 * AJP1 ESP-NOW 传输实现（见 ajp1_transport_espnow.h 设计说明）。
 *
 * 要点：
 *   - 接收回调（Wi-Fi 任务上下文）只入队，不跑网关逻辑；
 *   - peer channel=0 跟随 Wi-Fi 信道，本层不切信道（§14）；
 *   - Wi-Fi 被上层停栈（wifi_change 试连）后 ESP-NOW 失效，
 *     ready() 探活失败，上层周期重试 init 自愈；
 *   - 发送不等待链路层 ACK 回调，true = 已入 ESP-NOW 队列。
 */
#include "ajp1_transport_espnow.h"

#include <string.h>

#include "esp_log.h"
#include "esp_now.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include "ajp1_frame.h" /* AJP1_MTU */

static const char *TAG = "ajp1.espnow";

struct rx_item {
    uint8_t mac[6];
    int8_t rssi;
    uint16_t len;
    uint8_t data[AJP1_MTU];
};

static QueueHandle_t s_rx_queue;
static bool s_inited;
static uint32_t s_rx_dropped;

static const uint8_t k_broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

/* Wi-Fi 任务上下文：只拷贝入队。队列满丢弃并计数，绝不阻塞。 */
static void recv_cb(const esp_now_recv_info_t *info, const uint8_t *data,
                    int len)
{
    if (info == NULL || info->src_addr == NULL || data == NULL ||
        len <= 0 || len > (int)AJP1_MTU || s_rx_queue == NULL)
        return;
    struct rx_item item;
    memcpy(item.mac, info->src_addr, sizeof(item.mac));
    item.rssi = info->rx_ctrl != NULL ? (int8_t)info->rx_ctrl->rssi : 0;
    item.len = (uint16_t)len;
    memcpy(item.data, data, (size_t)len);
    if (xQueueSend(s_rx_queue, &item, 0) != pdTRUE)
        s_rx_dropped++;
}

static bool ensure_peer(const uint8_t mac[6])
{
    if (esp_now_is_peer_exist(mac))
        return true;
    esp_now_peer_info_t peer = {0};
    memcpy(peer.peer_addr, mac, sizeof(peer.peer_addr));
    peer.channel = 0; /* 跟随当前 Wi-Fi 信道，不主动切信道 */
    peer.ifidx = WIFI_IF_STA;
    peer.encrypt = false; /* 机密性由 AJP1 AEAD 承担（§3） */
    esp_err_t err = esp_now_add_peer(&peer);
    if (err != ESP_OK && err != ESP_ERR_ESPNOW_EXIST) {
        ESP_LOGW(TAG, "esp_now_add_peer %02x:%02x:%02x:%02x:%02x:%02x "
                      "失败: %s",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                 esp_err_to_name(err));
        return false;
    }
    return true;
}

bool ajp1_espnow_init(void)
{
    if (s_inited && ajp1_espnow_ready())
        return true;
    if (s_rx_queue == NULL) {
        s_rx_queue = xQueueCreate(AJP1_ESPNOW_RX_QUEUE_DEPTH,
                                  sizeof(struct rx_item));
        if (s_rx_queue == NULL) {
            ESP_LOGE(TAG, "接收队列创建失败");
            return false;
        }
    }
    /* Wi-Fi 未启动时 esp_now_init 返回 ESP_ERR_ESPNOW_NOT_INIT /
     * WIFI_NOT_STARTED，上层稍后重试。 */
    esp_err_t err = esp_now_init();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_now_init 失败: %s（Wi-Fi 未启动？稍后重试）",
                 esp_err_to_name(err));
        s_inited = false;
        return false;
    }
    err = esp_now_register_recv_cb(recv_cb);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_now_register_recv_cb 失败: %s",
                 esp_err_to_name(err));
        esp_now_deinit();
        s_inited = false;
        return false;
    }
    xQueueReset(s_rx_queue);
    s_inited = true;
    if (!ensure_peer(k_broadcast)) {
        /* 广播 peer 加不上则信标发不出，视为初始化失败。 */
        ajp1_espnow_deinit();
        return false;
    }
    ESP_LOGI(TAG, "ESP-NOW 就绪，信道 %u（跟随 Wi-Fi）",
             ajp1_espnow_channel());
    return true;
}

void ajp1_espnow_deinit(void)
{
    if (!s_inited)
        return;
    esp_now_unregister_recv_cb();
    esp_now_deinit();
    s_inited = false;
    /* 队列保留不销毁：上层可能正阻塞在 recv 上，销毁会让它
     * 悬空；re-init 时 Reset 清空旧帧。 */
}

bool ajp1_espnow_ready(void)
{
    if (!s_inited)
        return false;
    /* Wi-Fi 被停栈后 esp_now 内部状态失效，用信道查询探活：
     * 未 init/未 start 时返回错误。 */
    uint8_t primary = 0;
    wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
    return esp_wifi_get_channel(&primary, &second) == ESP_OK &&
           primary != 0;
}

bool ajp1_espnow_send(void *user, const uint8_t peer_mac[6],
                      const uint8_t *frame, size_t len)
{
    (void)user;
    if (peer_mac == NULL || frame == NULL || len == 0 ||
        len > AJP1_MTU || !s_inited)
        return false;
    if (!ensure_peer(peer_mac))
        return false;
    esp_err_t err = esp_now_send(peer_mac, frame, len);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_now_send 失败: %s", esp_err_to_name(err));
        return false;
    }
    return true;
}

size_t ajp1_espnow_recv(uint8_t *buf, size_t cap, uint8_t src_mac[6],
                        int8_t *rssi_out, uint32_t timeout_ms)
{
    if (buf == NULL || cap < AJP1_MTU || s_rx_queue == NULL) {
        /* 队列未建（init 未成功）时按超时节拍睡眠，避免上层忙转。 */
        if (timeout_ms != 0)
            vTaskDelay(pdMS_TO_TICKS(timeout_ms));
        return 0;
    }
    struct rx_item item;
    if (xQueueReceive(s_rx_queue, &item,
                      pdMS_TO_TICKS(timeout_ms)) != pdTRUE)
        return 0;
    memcpy(buf, item.data, item.len);
    if (src_mac != NULL)
        memcpy(src_mac, item.mac, sizeof(item.mac));
    if (rssi_out != NULL)
        *rssi_out = item.rssi;
    return item.len;
}

uint8_t ajp1_espnow_channel(void)
{
    uint8_t primary = 0;
    wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
    if (esp_wifi_get_channel(&primary, &second) != ESP_OK)
        return 0;
    return primary;
}

uint32_t ajp1_espnow_rx_dropped(void)
{
    return s_rx_dropped;
}
