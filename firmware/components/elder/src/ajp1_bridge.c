/*
 * ajp1_bridge.c —— AJP1 网关胶水（第③b期）：把 ajp1 组件的
 * 核心层/平台层接到 elder。照 rtc_ds1302.c 先例无条件加入
 * SRCS，文件内 Kconfig 条件编译：
 *   - CONFIG_ELDER_AJP1_ENABLE 关（默认）：空实现，零行为变化；
 *   - 开：初始化存储/网关/ESP-NOW，起任务跑收帧队列 + tick +
 *     1 秒信标，事件出口先打日志（MQTT 桥③c 接），配对窗口
 *     入口供串口/管理面调用（不做 UI）。
 *
 * 线程模型：网关状态机只在 ajp1_bridge 任务里跑（收帧、tick、
 * 信标、配对开窗命令都经队列汇入本任务），ESP-NOW 接收回调
 * 只入队（见 ajp1_transport_espnow.h），无锁。
 *
 * 注册表落盘节流（线级 §4.3 持久化频率）：设备数变化（配对/
 * 吊销）立即落盘；仅重放基线推进的 dirty 合并到 60 秒一次，
 * 防 Flash 磨损。
 */
#include "elder_ajp1.h"

#include "sdkconfig.h"

#if CONFIG_ELDER_AJP1_ENABLE

#include <string.h>

#include "esp_log.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include "ajp1_crypto.h"
#include "ajp1_gateway.h"
#include "ajp1_port_esp32.h"
#include "ajp1_registry.h"

static const char *TAG = "elder.ajp1";

#define BEACON_INTERVAL_MS   1000u  /* §5：信标约 1 条/秒 */
#define TICK_TIMEOUT_MS      100u   /* 收帧队列等待 = tick 节拍 */
#define TRANSPORT_RETRY_MS   2000u  /* Wi-Fi 未起时 ESP-NOW 重试间隔 */
#define REGISTRY_SAVE_MS     60000u /* §4.3：重放状态 60 秒落盘 */

static struct {
    bool started;
    struct ajp1_registry registry;
    struct ajp1_gateway gateway;
    struct ajp1_dual_slot slots;
    QueueHandle_t cmd_queue;
    bool registry_dirty;
    size_t last_saved_count;
    uint64_t last_save_ms;
    uint8_t blob[AJP1_REGISTRY_BLOB_MAX]; /* 序列化/加载共用，静态免栈压 */
} g;

struct bridge_cmd {
    uint8_t op; /* 1=开配对窗口 2=关配对窗口 */
    char code[AJP1_PAIR_CODE_LEN];
    uint32_t seconds;
};

static uint64_t now_ms(void)
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static void hex6(const uint8_t b[6], char out[13])
{
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 6; i++) {
        out[2 * i] = hexd[b[i] >> 4];
        out[2 * i + 1] = hexd[b[i] & 0x0F];
    }
    out[12] = '\0';
}

/* ---------------- 注册表落盘 ---------------- */

static void registry_save_now(void)
{
    size_t len = ajp1_registry_serialize(&g.registry, g.blob,
                                         sizeof(g.blob));
    if (len == 0 || !ajp1_dual_slot_save(&g.slots, g.blob, len)) {
        ESP_LOGE(TAG, "注册表落盘失败（len=%u）", (unsigned)len);
        return; /* dirty 保持，60 秒节拍重试 */
    }
    g.registry_dirty = false;
    g.last_saved_count = ajp1_registry_count(&g.registry);
    g.last_save_ms = now_ms();
}

static void on_registry_dirty(void *user)
{
    (void)user;
    /* 配对/吊销（设备数变化）立即落盘，重启不丢配对；
     * 仅基线推进则节流合并。回调在 bridge 任务上下文执行。 */
    if (ajp1_registry_count(&g.registry) != g.last_saved_count)
        registry_save_now();
    else
        g.registry_dirty = true;
}

/* ---------------- 事件出口（③b 先打日志，③c 接 MQTT） ---------------- */

static bool store_event(void *user, const struct ajp1_gateway_event *ev)
{
    (void)user;
    char node[13];
    hex6(ev->node_id, node);
    ESP_LOGI(TAG, "事件 node=%s type=%u event=%u level=L%u boot=%u "
                  "seq=%lu cbor=%uB",
             node, ev->device_type, ev->event, ev->level, ev->boot,
             (unsigned long)ev->seq, (unsigned)ev->cbor_len);
    /*
     * ⚠️ ③b 已知缺口：离线队列/MQTT 桥在③c，本期事件只打日志
     * 却返回 true（网关据此回 STORED ACK，设备会删本地副本）。
     * ELDER_AJP1_ENABLE 默认关、③b 仅供双板联调，此语义不可
     * 带进生产；③c 必须改为"落入 NVS 离线队列成功才 true"。
     */
    return true;
}

static void on_event(void *user, const struct ajp1_gateway_event *ev)
{
    (void)user;
    (void)ev; /* store_event 已打日志；L3 本地声光联动③c 接 */
}

static void on_gen_event(void *user,
                         const struct ajp1_gateway_gen_event *ev)
{
    (void)user;
    char node[13];
    hex6(ev->node_id, node);
    ESP_LOGW(TAG, "网关事件 event=%u node=%s observed_boot=%u level=L%u",
             ev->event, node, ev->observed_boot, ev->level);
}

static void on_discover(void *user, const uint8_t mac[6],
                        uint8_t device_type, const char *model,
                        uint16_t fw, const struct ajp1_caps *caps)
{
    (void)user;
    char mac_hex[13];
    hex6(mac, mac_hex);
    ESP_LOGI(TAG, "发现设备 mac=%s type=%u model=%s fw=%u "
                  "caps{ble=%d batt=%d relay=%d alarm=%d schema=%u}",
             mac_hex, device_type, model != NULL ? model : "?", fw,
             caps->ble, caps->battery, caps->relay, caps->local_alarm,
             caps->schema_version);
}

static void on_command_done(void *user, const uint8_t node_id[6],
                            const uint8_t correlation[6], uint8_t status,
                            uint8_t error_code)
{
    (void)user;
    char node[13];
    hex6(node_id, node);
    ESP_LOGI(TAG, "命令对账 node=%s corr=%02x%02x%02x%02x%02x%02x "
                  "status=%u err=0x%02x",
             node, correlation[0], correlation[1], correlation[2],
             correlation[3], correlation[4], correlation[5], status,
             error_code);
}

static bool bridge_rand(void *user, uint8_t *out, size_t len)
{
    (void)user;
    return ajp1_random(out, len);
}

/* ---------------- bridge 任务 ---------------- */

static void handle_cmd(const struct bridge_cmd *cmd)
{
    if (cmd->op == 1) {
        bool ok = ajp1_gateway_open_pair_window(
            &g.gateway, cmd->code, now_ms(), cmd->seconds * 1000u);
        ESP_LOGI(TAG, "配对窗口%s（%lu 秒）", ok ? "已打开" : "打开失败",
                 (unsigned long)cmd->seconds);
    } else if (cmd->op == 2) {
        ajp1_gateway_close_pair_window(&g.gateway);
        ESP_LOGI(TAG, "配对窗口已关闭");
    }
}

static void bridge_task(void *arg)
{
    (void)arg;
    uint8_t frame[AJP1_MTU];
    uint64_t last_beacon_ms = 0;
    uint64_t last_transport_try_ms = 0;

    for (;;) {
        struct bridge_cmd cmd;
        while (xQueueReceive(g.cmd_queue, &cmd, 0) == pdTRUE)
            handle_cmd(&cmd);

        uint64_t now = now_ms();
        if (!ajp1_espnow_ready() &&
            now - last_transport_try_ms >= TRANSPORT_RETRY_MS) {
            last_transport_try_ms = now;
            ajp1_espnow_init(); /* Wi-Fi 未起则失败，下轮重试 */
        }

        uint8_t src_mac[6];
        int8_t rssi = 0;
        size_t len = ajp1_espnow_recv(frame, sizeof(frame), src_mac,
                                      &rssi, TICK_TIMEOUT_MS);
        now = now_ms();
        if (len != 0)
            ajp1_gateway_rx(&g.gateway, frame, len, src_mac, now);
        ajp1_gateway_tick(&g.gateway, now);

        if (ajp1_espnow_ready() &&
            now - last_beacon_ms >= BEACON_INTERVAL_MS) {
            /* 信道跟随 Wi-Fi（§5/§14），每帧信标前刷新。 */
            g.gateway.cfg.channel = ajp1_espnow_channel();
            if (g.gateway.cfg.channel != 0 &&
                ajp1_gateway_send_beacon(&g.gateway))
                last_beacon_ms = now;
        }

        if (g.registry_dirty && now - g.last_save_ms >= REGISTRY_SAVE_MS)
            registry_save_now();
    }
}

/* ---------------- 对外接口 ---------------- */

bool elder_ajp1_start(void)
{
    if (g.started)
        return true;
    ajp1_crypto_esp32_init();

    uint8_t hub_mac[6];
    if (esp_read_mac(hub_mac, ESP_MAC_WIFI_STA) != ESP_OK) {
        ESP_LOGE(TAG, "读 hub MAC 失败，AJP1 网关不启动");
        return false;
    }

    /* §4.1：boot_counter +1 并 commit 后才允许发加密帧；
     * 失败进安全故障（不启动网关，语音/提醒不受影响）。 */
    uint32_t boot_counter = 0;
    if (!ajp1_storage_boot_counter_next(&boot_counter)) {
        ESP_LOGE(TAG, "boot_counter 提交失败，进安全故障：AJP1 不启动");
        return false;
    }

    uint8_t hub_node_id[6];
    uint8_t ed_priv[32];
    uint8_t home_id[AJP1_HOME_ID_LEN];
    bool home_created = false;
    if (!ajp1_storage_hub_identity(hub_mac, hub_node_id, ed_priv) ||
        !ajp1_storage_home_id(home_id, &home_created)) {
        ESP_LOGE(TAG, "hub 身份/home_id 初始化失败，AJP1 不启动");
        ajp1_memzero(ed_priv, sizeof(ed_priv));
        return false;
    }

    /* 注册表双槽加载；无有效槽 = 首次启动（空表）。 */
    ajp1_registry_init(&g.registry);
    g.slots.read = ajp1_storage_slot_read;
    g.slots.write = ajp1_storage_slot_write;
    g.slots.user = NULL;
    g.slots.slot_cap = AJP1_STORAGE_SLOT_CAP;
    g.slots.active_slot = -1;
    g.slots.generation = 0;
    size_t blob_len = 0;
    if (ajp1_dual_slot_load(&g.slots, g.blob, sizeof(g.blob),
                            &blob_len)) {
        if (!ajp1_registry_deserialize(&g.registry, g.blob, blob_len)) {
            ESP_LOGE(TAG, "注册表反序列化失败（槽数据损坏），以空表启动，"
                          "已配对设备需重配");
            ajp1_registry_init(&g.registry);
        }
    } else {
        ESP_LOGI(TAG, "注册表无有效槽，首次启动空表");
    }
    if (!g.registry.home_id_set) {
        memcpy(g.registry.home_id, home_id, AJP1_HOME_ID_LEN);
        g.registry.home_id_set = true;
    } else if (memcmp(g.registry.home_id, home_id,
                      AJP1_HOME_ID_LEN) != 0) {
        /* 部分擦除等异常：已配对设备按注册表 home_id 派生密钥，
         * 以注册表为准并告警，不静默切换。 */
        ESP_LOGW(TAG, "注册表 home_id 与存储 home_id 不一致，以注册表为准");
    }
    g.last_saved_count = ajp1_registry_count(&g.registry);
    g.last_save_ms = now_ms();

    struct ajp1_gateway_cfg cfg = {0};
    memcpy(cfg.hub_node_id, hub_node_id, sizeof(cfg.hub_node_id));
    memcpy(cfg.hub_mac, hub_mac, sizeof(cfg.hub_mac));
    memcpy(cfg.hub_ed_priv, ed_priv, sizeof(cfg.hub_ed_priv));
    ajp1_memzero(ed_priv, sizeof(ed_priv));
    cfg.hub_boot_counter = boot_counter;
    cfg.channel = ajp1_espnow_channel(); /* Wi-Fi 未起时为 0，任务内刷新 */
    cfg.hub_caps = 0; /* bit0 BLE / bit1 中继 / bit2 HA 本期均不支持 */
    cfg.send = ajp1_espnow_send;
    cfg.rand = bridge_rand;
    cfg.user = NULL;
    cfg.store_event = store_event;
    cfg.on_event = on_event;
    cfg.on_gen_event = on_gen_event;
    cfg.on_discover = on_discover;
    cfg.on_registry_dirty = on_registry_dirty;
    cfg.on_command_done = on_command_done;
    ajp1_gateway_init(&g.gateway, &cfg, &g.registry);
    ajp1_memzero(&cfg, sizeof(cfg));

    g.cmd_queue = xQueueCreate(4, sizeof(struct bridge_cmd));
    if (g.cmd_queue == NULL) {
        ESP_LOGE(TAG, "命令队列创建失败，AJP1 不启动");
        return false;
    }
    /* 栈 12KB：网关收帧 + SPAKE2+（transcript 640B + P-256 运算）
     * 在本任务跑；序列化缓冲已静态化不占栈。 */
    if (xTaskCreatePinnedToCore(bridge_task, "ajp1_bridge", 12288, NULL,
                                5, NULL, 1) != pdPASS) {
        ESP_LOGE(TAG, "ajp1_bridge 任务创建失败");
        return false;
    }
    g.started = true;

    char node[13];
    hex6(hub_node_id, node);
    ESP_LOGI(TAG, "AJP1 网关启动：hub_node=%s boot=%lu 设备=%u home=%s",
             node, (unsigned long)boot_counter,
             (unsigned)g.last_saved_count,
             home_created ? "新建" : "已存");
    return true;
}

bool elder_ajp1_open_pair_window(const char code[4], uint32_t seconds)
{
    if (!g.started || code == NULL || seconds == 0)
        return false;
    for (unsigned i = 0; i < AJP1_PAIR_CODE_LEN; i++) {
        if (code[i] < '0' || code[i] > '9')
            return false;
    }
    if (seconds > AJP1_PAIR_WINDOW_MAX_MS / 1000u)
        seconds = AJP1_PAIR_WINDOW_MAX_MS / 1000u;
    struct bridge_cmd cmd = {0};
    cmd.op = 1;
    memcpy(cmd.code, code, AJP1_PAIR_CODE_LEN);
    cmd.seconds = seconds;
    return xQueueSend(g.cmd_queue, &cmd, 0) == pdTRUE;
}

void elder_ajp1_close_pair_window(void)
{
    if (!g.started)
        return;
    struct bridge_cmd cmd = {0};
    cmd.op = 2;
    xQueueSend(g.cmd_queue, &cmd, 0);
}

#else /* !CONFIG_ELDER_AJP1_ENABLE —— 空实现，零行为变化 */

bool elder_ajp1_start(void)
{
    return false;
}

bool elder_ajp1_open_pair_window(const char code[4], uint32_t seconds)
{
    (void)code;
    (void)seconds;
    return false;
}

void elder_ajp1_close_pair_window(void)
{
}

#endif /* CONFIG_ELDER_AJP1_ENABLE */
