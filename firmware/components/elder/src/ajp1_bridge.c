/*
 * ajp1_bridge.c —— AJP1 网关胶水（第③b期网关 + 第③c期 MQTT 桥）：
 * 把 ajp1 组件的核心层/平台层接到 elder。照 rtc_ds1302.c 先例
 * 无条件加入 SRCS，文件内 Kconfig 条件编译：
 *   - CONFIG_ELDER_AJP1_ENABLE 关（默认）：空实现，零行为变化；
 *   - 开：初始化存储/网关/ESP-NOW，起任务跑收帧队列 + tick +
 *     1 秒信标；事件经翻译入 NVS 离线队列、由独立 MQTT 连接
 *     （凭据取 OTA 下发的 ajp1_mqtt 段，NVS 命名空间 ajp1_mqtt）
 *     节流上送后端，命令下行经网关发往设备、回执事件 27 对账。
 *
 * 线程模型：网关状态机与 MQTT 桥状态只在 ajp1_bridge 任务里
 * 跑（收帧、tick、信标、配对开窗、MQTT 连接/订阅/PUBACK/命令
 * 事件都经队列汇入本任务），ESP-NOW 接收回调与 esp-mqtt 事件
 * 回调只入队，无锁。publish 从本任务发出（esp-mqtt API 线程
 * 安全），QoS1 单条在途、PUBACK 后才删离线队列条目。
 *
 * MQTT 契约（后端实现为据，详见 ajp1_mqtt.h）：独立连接、
 * MQTT 3.1.1、clean session、不设遗嘱、retain 全 0、每次重连
 * 重新订阅；连接后顺序 订阅 -> hub/devices 快照 -> hub/status
 * -> 节流补发离线队列（110ms/条，后端令牌桶 10 条/秒超限
 * ack 静默丢弃是硬约束）；下行 QoS0、command_id 去重、过期/
 * 未知/设备未知回合成 27 失败回执。
 *
 * 连接安全（强制 TLS）：是否 TLS 由 OTA 段显式 tls 标志决定
 * （NVS int 0/1，ota.cc 存），不按端口推断；tls=true 时
 * esp_crt_bundle 校验证书链+主机名，TLS 失败只退避重连、
 * 绝不降级明文；tls=false/无标志（旧 NVS）默认拒绝连接，
 * 仅 CONFIG_ELDER_AJP1_MQTT_ALLOW_PLAINTEXT（默认关，仅
 * 开发/冒烟）打开才明文。决策纯逻辑在 ajp1_mqtt_conn.c。
 *
 * 失败隔离：MQTT 桥任何失败（无凭据/CONNACK 拒绝/断线）只影响
 * 事件上送，事件留在离线队列；本地 ESP-NOW 网关、语音、提醒
 * 不受影响。CONNACK 4/5（口令不符/未授权）长退避不紧循环，
 * 本期不做运行期 OTA 复查——重启后 OTA 拿新凭据。
 *
 * 注册表落盘节流（线级 §4.3 持久化频率）：设备数变化（配对/
 * 吊销）立即落盘并触发 hub/devices 快照；仅重放基线推进的
 * dirty 合并到 60 秒一次，防 Flash 磨损。
 */
#include "elder_ajp1.h"

#include "sdkconfig.h"

#if CONFIG_ELDER_AJP1_ENABLE

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_app_desc.h" /* esp_app_desc_t/esp_app_get_description（IDF 5.5 头文件已拆分） */
#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "mqtt_client.h"
#include "nvs.h"

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_gateway.h"
#include "ajp1_mqtt.h"
#include "ajp1_port_esp32.h"
#include "ajp1_registry.h"
#include "elder_rgb.h" /* L3 本地告警灯效（ALARM 优先级槽） */

static const char *TAG = "elder.ajp1";

#define BEACON_INTERVAL_MS   1000u  /* §5：信标约 1 条/秒 */
#define TICK_TIMEOUT_MS      100u   /* 收帧队列等待 = tick 节拍 */
#define TRANSPORT_RETRY_MS   2000u  /* Wi-Fi 未起时 ESP-NOW 重试间隔 */
#define REGISTRY_SAVE_MS     60000u /* §4.3：重放状态 60 秒落盘 */
#define STATUS_INTERVAL_MS   60000u /* hub/status 周期上报 */
#define INFLIGHT_TIMEOUT_MS  15000u /* QoS1 等 PUBACK 超时重发 */
#define RECONNECT_MIN_MS     5000u  /* 普通断线退避 5s->60s */
#define RECONNECT_MAX_MS     60000u
#define REFUSE_MIN_MS        300000u /* CONNACK 4/5 退避 5min->60min */
#define REFUSE_MAX_MS        3600000u
#define CMD_MAP_CAP          16u    /* command_id<->correlation 映射 */
#define TIME_VALID_MIN       1704067200 /* 2024-01-01，时钟可信下限 */

/* bridge 任务命令队列 op */
enum bridge_op {
    OP_PAIR_OPEN = 1,
    OP_PAIR_CLOSE,
    OP_MQTT_CONNECTED,
    OP_MQTT_DISCONNECTED,
    OP_MQTT_ERROR,      /* arg = CONNACK 返回码，-1 = 其他错误 */
    OP_MQTT_SUBSCRIBED, /* arg = granted QoS（0x80 = ACL 拒绝） */
    OP_MQTT_PUBLISHED,  /* arg = msg_id（PUBACK 对账） */
    OP_MQTT_DATA,       /* topic/payload 为 malloc 副本，任务释放 */
    OP_PUBLISH_OFFLINE, /* 优雅关机最后一报 online:false */
    OP_REVOKE_DEVICE,   /* node_id 本地吊销（§13） */
    OP_LOCAL_ALARM_CONFIRM, /* 本地确认解除 L3 告警，arg=来源 */
};

struct bridge_cmd {
    uint8_t op;
    char code[AJP1_PAIR_CODE_LEN];
    uint8_t node_id[6]; /* OP_REVOKE_DEVICE */
    uint32_t seconds;
    int32_t arg;
    char *topic;
    char *payload;
    size_t payload_len;
};

/* command_id 本地映射（后端不下发 correlation，网关分配后
 * 在此登记；设备回 27 时注入 command_id，对账过期/吊销时
 * 据此合成 27）。 */
struct cmd_map_entry {
    bool used;
    bool device_result_stored; /* 设备 27 已入队，不再合成 */
    int64_t command_id;
    uint8_t node_id[6];
    uint8_t correlation[6];
    uint16_t key_epoch;
    uint16_t boot;
    uint8_t device_type;
};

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
    uint8_t home_id[AJP1_HOME_ID_LEN];

    /* MQTT 桥（③c） */
    struct ajp1_mqtt_queue queue; /* 64 条 x 约 536B 静态表 */
    struct ajp1_mqtt_pacer pacer;
    struct ajp1_mqtt_cmd_dedup dedup;
    struct ajp1_local_alarm local_alarm;
    volatile bool local_alarm_active; /* 查询镜像（任务内写） */
    struct cmd_map_entry cmd_map[CMD_MAP_CAP];
    struct {
        bool used;
        uint8_t node_id[6];
        int16_t battery;
    } battery[AJP1_REGISTRY_MAX_DEVICES];
    esp_mqtt_client_handle_t mqtt;
    bool mqtt_connected;
    uint8_t sync_stage; /* 0 待发 devices 1 待发 status 2 完成可补发 */
    bool snapshot_pending;
    uint64_t status_due_ms;
    uint32_t inflight_seq; /* 0 = 无在途 */
    int inflight_msg_id;
    uint64_t inflight_since_ms;
    uint64_t next_reconnect_ms; /* 0 = 未排期 */
    uint64_t last_connect_attempt_ms; /* 重连看门狗锚点 */
    uint32_t reconnect_backoff_ms;
    uint32_t refuse_backoff_ms;
    bool connack_refused; /* 最近一次失败是 CONNACK 4/5 */
    /* 凭据（NVS ajp1_mqtt 命名空间，OTA 下发；口令不打日志） */
    char cred_host[96];
    int cred_port;
    bool cred_tls; /* 显式 tls 标志的决策结果（非端口推断） */
    char cred_client_id[96];
    char cred_username[64];
    char cred_password[128];
    int cred_keepalive;
    /* 诊断计数 */
    uint32_t stat_published;
    uint32_t stat_puback;
    uint32_t stat_reconnect;
    uint32_t stat_connack_refused;
    uint32_t stat_queue_lost; /* 入队失败丢失（网关事件/合成 27） */
    char snap_buf[4096];      /* hub/devices 快照拼装 */
} g;

static uint64_t now_ms(void)
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

/* Unix 秒；时钟不可信（未校时）返回 0，翻译层省略 ts。 */
static uint32_t now_unix(void)
{
    time_t t = time(NULL);
    return t >= TIME_VALID_MIN ? (uint32_t)t : 0;
}

static void hex6(const uint8_t b[6], char out[13])
{
    ajp1_mqtt_node_hex(b, out);
}

/* ---------------- 注册表落盘 ---------------- */

static bool registry_save_now(void)
{
    size_t len = ajp1_registry_serialize(&g.registry, g.blob,
                                         sizeof(g.blob));
    if (len == 0 || !ajp1_dual_slot_save(&g.slots, g.blob, len)) {
        ESP_LOGE(TAG, "注册表落盘失败（len=%u）", (unsigned)len);
        return false; /* dirty 保持，60 秒节拍重试 */
    }
    g.registry_dirty = false;
    g.last_saved_count = ajp1_registry_count(&g.registry);
    g.last_save_ms = now_ms();
    return true;
}

/* Rekey 事务/确认同步落盘（§8.6/§4.3 敏感帧立即落盘）：
 * 成功后触发 hub/devices 快照（key_epoch 已变化，后端对账
 * 须及时看到新 epoch）。回调在 bridge 任务上下文执行。 */
static bool persist_registry_now(void *user)
{
    (void)user;
    if (!registry_save_now())
        return false;
    g.snapshot_pending = true;
    return true;
}

static void on_registry_dirty(void *user)
{
    (void)user;
    /* 配对/吊销（设备数变化）立即落盘，重启不丢配对；
     * 仅基线推进则节流合并。回调在 bridge 任务上下文执行。
     * 设备数变化同时触发 hub/devices 快照（连接时发）。 */
    if (ajp1_registry_count(&g.registry) != g.last_saved_count) {
        (void)registry_save_now();
        g.snapshot_pending = true;
    } else {
        g.registry_dirty = true;
    }
}

/* ---------------- 离线队列 NVS 落盘 ----------------
 * 命名空间 ajp1、每槽一键 mq_q00..mq_q63：入队/淘汰写该槽
 * blob 并 commit 成功才算 stored；PUBACK 后擦键并 commit。
 * 写放大为每事件一次小 blob 写 + 一次擦除，NVS 页级磨损
 * 均衡承担；这是"STORED ACK 前必须持久化"的固有代价。 */

static bool queue_slot_persist(unsigned slot)
{
    if (slot >= AJP1_MQTT_QUEUE_CAP)
        return false;
    char key[8];
    snprintf(key, sizeof(key), "mq_q%02u", slot);
    uint8_t blob[AJP1_MQTT_ENTRY_BLOB_MAX];
    size_t len = ajp1_mqtt_entry_serialize(&g.queue.entries[slot],
                                           blob, sizeof(blob));
    if (len == 0)
        return false;
    nvs_handle_t h;
    if (nvs_open(AJP1_STORAGE_NS, NVS_READWRITE, &h) != ESP_OK)
        return false;
    esp_err_t err = nvs_set_blob(h, key, blob, len);
    if (err == ESP_OK)
        err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK)
        ESP_LOGE(TAG, "离线队列槽 %u 落盘失败: %s", slot,
                 esp_err_to_name(err));
    return err == ESP_OK;
}

static void queue_slot_erase(unsigned slot)
{
    if (slot >= AJP1_MQTT_QUEUE_CAP)
        return;
    char key[8];
    snprintf(key, sizeof(key), "mq_q%02u", slot);
    nvs_handle_t h;
    if (nvs_open(AJP1_STORAGE_NS, NVS_READWRITE, &h) != ESP_OK)
        return;
    esp_err_t err = nvs_erase_key(h, key);
    if (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND)
        err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK)
        /* 擦除失败：条目重启后会重发，后端去重兜底，只告警 */
        ESP_LOGW(TAG, "离线队列槽 %u 擦除失败: %s（重启后重发，"
                      "后端去重）",
                 slot, esp_err_to_name(err));
}

static void queue_load(void)
{
    ajp1_mqtt_queue_init(&g.queue);
    unsigned loaded = 0, bad = 0;
    nvs_handle_t h;
    if (nvs_open(AJP1_STORAGE_NS, NVS_READONLY, &h) != ESP_OK) {
        ESP_LOGI(TAG, "离线队列无 NVS 命名空间，空队启动");
        return;
    }
    for (unsigned slot = 0; slot < AJP1_MQTT_QUEUE_CAP; slot++) {
        char key[8];
        snprintf(key, sizeof(key), "mq_q%02u", slot);
        uint8_t blob[AJP1_MQTT_ENTRY_BLOB_MAX];
        size_t len = sizeof(blob);
        esp_err_t err = nvs_get_blob(h, key, blob, &len);
        if (err == ESP_ERR_NVS_NOT_FOUND)
            continue;
        struct ajp1_mqtt_queue_entry entry;
        if (err != ESP_OK ||
            !ajp1_mqtt_entry_deserialize(&entry, blob, len) ||
            !ajp1_mqtt_queue_restore(&g.queue, slot, &entry)) {
            bad++;
            continue;
        }
        loaded++;
    }
    nvs_close(h);
    if (loaded != 0 || bad != 0)
        ESP_LOGI(TAG, "离线队列恢复 %u 条（坏条目丢弃 %u 条）",
                 loaded, bad);
}

/* ---------------- command_id 去重 NVS 落盘（#21） ----------------
 * 命名空间 ajp1、单键 mq_dedup：执行前登记并 commit 成功
 * 才执行（先落盘后动作）；重启加载恢复，同一 command_id
 * 重投被拒。坏 blob 空表启动（命令过期判定仍兜底）。 */

static bool dedup_persist(void)
{
    uint8_t blob[AJP1_MQTT_CMD_DEDUP_BLOB_MAX];
    size_t len = ajp1_mqtt_cmd_dedup_serialize(&g.dedup, blob,
                                               sizeof(blob));
    if (len == 0)
        return false;
    nvs_handle_t h;
    if (nvs_open(AJP1_STORAGE_NS, NVS_READWRITE, &h) != ESP_OK)
        return false;
    esp_err_t err = nvs_set_blob(h, "mq_dedup", blob, len);
    if (err == ESP_OK)
        err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK)
        ESP_LOGE(TAG, "命令去重表落盘失败: %s", esp_err_to_name(err));
    return err == ESP_OK;
}

static void dedup_load(void)
{
    ajp1_mqtt_cmd_dedup_init(&g.dedup);
    nvs_handle_t h;
    if (nvs_open(AJP1_STORAGE_NS, NVS_READONLY, &h) != ESP_OK)
        return;
    uint8_t blob[AJP1_MQTT_CMD_DEDUP_BLOB_MAX];
    size_t len = sizeof(blob);
    esp_err_t err = nvs_get_blob(h, "mq_dedup", blob, &len);
    nvs_close(h);
    if (err == ESP_ERR_NVS_NOT_FOUND)
        return;
    if (err != ESP_OK ||
        !ajp1_mqtt_cmd_dedup_deserialize(&g.dedup, blob, len)) {
        ESP_LOGW(TAG, "命令去重表恢复失败，空表启动（过期判定兜底）");
        ajp1_mqtt_cmd_dedup_init(&g.dedup);
        return;
    }
    ESP_LOGI(TAG, "命令去重表恢复 %u 条", (unsigned)g.dedup.count);
}

/* ---------------- L3 本地告警声光（#22） ----------------
 * 现有可用能力：elder_rgb ALARM 优先级槽（红快闪、常驻
 * 直到释放，与服药升级共用同一槽——服药确认 elder_rgb_
 * med_done 也会释放 ALARM 槽，可能盖掉本告警灯效，状态
 * 机本身不受影响，下一次 L3 重触发；已知边界）。
 * 无跌倒/SOS 专用预录语音片段，不复用服药话术冒充告警
 * 播报；语音播报待专用片段/本地 TTS 接入。 */

static void local_alarm_raise(void *user,
                              const struct ajp1_local_alarm *a)
{
    (void)user;
    g.local_alarm_active = true;
    elder_rgb_request(ELDER_RGB_PRIO_ALARM, ELDER_FX_BLINK_FAST,
                      0xFF0000, 0);
    char node[13];
    hex6(a->node_id, node);
    ESP_LOGW(TAG, "L3 本地告警触发 node=%s event=%u（红快闪常驻，"
                  "云端 cancel 不能停，待本地确认）",
             node, a->event_no);
}

static void local_alarm_clear(void *user)
{
    (void)user;
    g.local_alarm_active = false;
    elder_rgb_release(ELDER_RGB_PRIO_ALARM);
    ESP_LOGW(TAG, "L3 本地告警已本地确认解除");
}

/* 入队 + 落盘。成功返回 true；失败队列保持不变（淘汰已发生
 * 时被淘汰条目在 RAM 中已覆写、NVS 中仍在，重启后恢复——
 * 宁可重发旧条目也不丢新条目的假象，日志明说）。 */
static bool queue_push_persist(enum ajp1_mqtt_topic_kind kind,
                               const uint8_t node_id[6],
                               uint8_t level, const char *json,
                               size_t len)
{
    bool evicted = false;
    int slot = ajp1_mqtt_queue_push(&g.queue, kind, node_id, level,
                                    json, len, &evicted);
    if (slot < 0)
        return false;
    if (evicted)
        ESP_LOGW(TAG, "离线队列满，淘汰最旧非 L3 条目（累计 %lu）",
                 (unsigned long)g.queue.stat_evicted);
    if (!queue_slot_persist((unsigned)slot)) {
        /* 落盘失败回滚 RAM 条目：stored 语义不成立 */
        ajp1_mqtt_queue_remove(&g.queue,
                               g.queue.entries[slot].seq_no);
        return false;
    }
    return true;
}

/* ---------------- 电量跟踪（快照 battery 字段） ---------------- */

static void battery_update(const uint8_t node_id[6], int16_t battery)
{
    int free_slot = -1;
    for (unsigned i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        if (g.battery[i].used &&
            memcmp(g.battery[i].node_id, node_id, 6) == 0) {
            g.battery[i].battery = battery;
            return;
        }
        if (!g.battery[i].used && free_slot < 0)
            free_slot = (int)i;
    }
    if (free_slot >= 0) {
        g.battery[free_slot].used = true;
        memcpy(g.battery[free_slot].node_id, node_id, 6);
        g.battery[free_slot].battery = battery;
    }
}

/* 从事件 CBOR data 取整数键值（bat/correlation 提取用）。 */
static bool cbor_data_int(const uint8_t *cbor, size_t len,
                          int64_t key, int64_t *out)
{
    struct ajp1_cbor_node nodes[96];
    size_t used = 0;
    if (ajp1_cbor_decode(cbor, len, nodes, 96, &used) != AJP1_OK ||
        nodes[0].type != AJP1_CBOR_MAP)
        return false;
    long data = ajp1_cbor_map_get(nodes, 0, 2);
    if (data < 0 || nodes[data].type != AJP1_CBOR_MAP)
        return false;
    long v = ajp1_cbor_map_get(nodes, (size_t)data, key);
    if (v < 0 || (nodes[v].type != AJP1_CBOR_UINT &&
                  nodes[v].type != AJP1_CBOR_NEGINT))
        return false;
    *out = nodes[v].i;
    return true;
}

static bool cbor_data_correlation(const uint8_t *cbor, size_t len,
                                  uint8_t out[6])
{
    struct ajp1_cbor_node nodes[96];
    size_t used = 0;
    if (ajp1_cbor_decode(cbor, len, nodes, 96, &used) != AJP1_OK ||
        nodes[0].type != AJP1_CBOR_MAP)
        return false;
    long data = ajp1_cbor_map_get(nodes, 0, 2);
    if (data < 0 || nodes[data].type != AJP1_CBOR_MAP)
        return false;
    long v = ajp1_cbor_map_get(nodes, (size_t)data, 20);
    if (v < 0 || nodes[v].type != AJP1_CBOR_BYTES ||
        nodes[v].len != 6)
        return false;
    memcpy(out, nodes[v].bytes, 6);
    return true;
}

/* ---------------- 事件出口（③c：翻译入离线队列） ---------------- */

static struct cmd_map_entry *cmd_map_find_corr(
    const uint8_t node_id[6], const uint8_t correlation[6])
{
    for (unsigned i = 0; i < CMD_MAP_CAP; i++) {
        if (g.cmd_map[i].used &&
            memcmp(g.cmd_map[i].node_id, node_id, 6) == 0 &&
            memcmp(g.cmd_map[i].correlation, correlation, 6) == 0)
            return &g.cmd_map[i];
    }
    return NULL;
}

static bool store_event(void *user, const struct ajp1_gateway_event *ev)
{
    (void)user;
    /* 事件 27：按 correlation 查本地映射注入 command_id
     * （后端对账首选键），并标记设备回执已入队防重复合成。 */
    int64_t command_id = -1;
    struct cmd_map_entry *mapping = NULL;
    if (ev->event == 27) {
        uint8_t corr[6];
        if (cbor_data_correlation(ev->cbor, ev->cbor_len, corr)) {
            mapping = cmd_map_find_corr(ev->node_id, corr);
            if (mapping != NULL)
                command_id = mapping->command_id;
        }
    }
    struct ajp1_device_record *rec =
        ajp1_registry_find(&g.registry, ev->node_id);
    char json[AJP1_MQTT_EVENT_JSON_MAX];
    unsigned skipped = 0;
    struct ajp1_mqtt_event_in in = {
        ev, rec != NULL ? rec->key_epoch : 0, now_unix(),
        command_id, &skipped,
    };
    size_t len = ajp1_mqtt_event_json(&in, json, sizeof(json));
    char node[13];
    hex6(ev->node_id, node);
    if (len == 0) {
        ESP_LOGW(TAG, "事件翻译失败 node=%s event=%u（必填字段"
                      "非法，不入队、回 RECEIVED）",
                 node, ev->event);
        return false;
    }
    if (skipped != 0)
        ESP_LOGW(TAG, "事件 node=%s event=%u 跳过 %u 个非法/未知"
                      "可选字段",
                 node, ev->event, skipped);
    if (!queue_push_persist(AJP1_MQTT_TOPIC_DEVICE_EVENT,
                            ev->node_id, ev->level, json, len)) {
        ESP_LOGW(TAG, "事件入队失败 node=%s event=%u level=L%u "
                      "队列=%u（回 RECEIVED，设备将重发）",
                 node, ev->event, ev->level,
                 ajp1_mqtt_queue_count(&g.queue));
        return false;
    }
    if (mapping != NULL)
        mapping->device_result_stored = true;
    int64_t bat;
    if (cbor_data_int(ev->cbor, ev->cbor_len, 17, &bat) &&
        bat >= 0 && bat <= 100)
        battery_update(ev->node_id, (int16_t)bat);
    ESP_LOGI(TAG, "事件入队 node=%s event=%u level=L%u seq=%lu "
                  "队列=%u",
             node, ev->event, ev->level, (unsigned long)ev->seq,
             ajp1_mqtt_queue_count(&g.queue));
    return true;
}

static void on_event(void *user, const struct ajp1_gateway_event *ev)
{
    (void)user;
    /* L3 跌倒/SOS/烟气即触发本地告警（不等云端、云端也
     * 停不掉）；事件本身已由 store_event 入离线队列上送。 */
    ajp1_local_alarm_on_event(&g.local_alarm, ev->node_id,
                              ev->event, ev->level, ev->boot,
                              ev->seq);
}

/* 合成 27 入队（过期/未知/设备未知/对账过期/吊销）。 */
static void synthesize_result(const uint8_t node_id[6],
                              int64_t command_id,
                              const uint8_t *correlation,
                              uint8_t status, uint8_t error_code)
{
    struct ajp1_device_record *rec =
        ajp1_registry_find(&g.registry, node_id);
    struct ajp1_mqtt_result_in in;
    memset(&in, 0, sizeof(in));
    memcpy(in.node_id, node_id, 6);
    in.key_epoch = rec != NULL ? rec->key_epoch : 0;
    in.boot = rec != NULL && rec->baseline_up.established
                  ? rec->baseline_up.last_boot
                  : 0;
    in.command_id = command_id;
    in.correlation = correlation;
    in.status = status;
    in.error_code = error_code;
    in.device_type = rec != NULL ? rec->device_type : 0xFF;
    in.ts = now_unix();
    char json[AJP1_MQTT_EVENT_JSON_MAX];
    size_t len = ajp1_mqtt_result_json(&in, json, sizeof(json));
    if (len == 0 ||
        !queue_push_persist(AJP1_MQTT_TOPIC_DEVICE_EVENT, node_id,
                            0, json, len)) {
        g.stat_queue_lost++;
        ESP_LOGE(TAG, "合成 command_result 入队失败 command_id=%ld "
                      "status=%u（后端命令将停在 sent）",
                 (long)command_id, status);
    }
}

static void on_gen_event(void *user,
                         const struct ajp1_gateway_gen_event *ev)
{
    (void)user;
    char json[AJP1_MQTT_EVENT_JSON_MAX];
    char node[13];
    hex6(ev->node_id, node);
    uint32_t ts = now_unix();
    size_t len = 0;
    enum ajp1_mqtt_topic_kind kind = AJP1_MQTT_TOPIC_DEVICE_EVENT;
    uint8_t level = ev->level;
    if (ev->event == 30) {
        /* 注册表无 serial 字段，以 node hex 占位（见报告） */
        len = ajp1_mqtt_gen30_json(ev->node_id, node, "local_delete",
                                   ts, json, sizeof(json));
        level = 0;
        g.snapshot_pending = true;
    } else if (ev->event == 31) {
        uint8_t pair_level = ev->level;
        if (pair_level < 1)
            pair_level = 1;
        if (pair_level > 3)
            pair_level = 3;
        uint32_t until = (ts != 0 ? ts : 0) + ev->lock_ms / 1000u;
        len = ajp1_mqtt_gen31_json(ev->node_id, pair_level, until,
                                   ev->locked, ts, json,
                                   sizeof(json));
        kind = AJP1_MQTT_TOPIC_HUB_EVENT;
        level = 1;
    } else if (ev->event == 32) {
        len = ajp1_mqtt_gen32_json(ev->node_id, ev->observed_boot,
                                   ev->level, ts, json,
                                   sizeof(json));
    }
    if (len == 0 ||
        !queue_push_persist(kind, ev->node_id, level, json, len)) {
        g.stat_queue_lost++;
        ESP_LOGE(TAG, "网关事件 %u 入队失败 node=%s（丢失）",
                 ev->event, node);
        return;
    }
    ESP_LOGW(TAG, "网关事件入队 event=%u node=%s level=L%u",
             ev->event, node, level);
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
                            const uint8_t correlation[6],
                            uint8_t status, uint8_t error_code)
{
    (void)user;
    struct cmd_map_entry *mapping =
        cmd_map_find_corr(node_id, correlation);
    char node[13];
    hex6(node_id, node);
    if (mapping == NULL) {
        ESP_LOGW(TAG, "命令对账无本地映射 node=%s status=%u"
                      "（无法合成带 command_id 的回执）",
                 node, status);
        return;
    }
    int64_t command_id = mapping->command_id;
    bool stored = mapping->device_result_stored;
    mapping->used = false;
    if (stored) {
        ESP_LOGI(TAG, "命令完成 node=%s command_id=%ld status=%u"
                      "（设备 27 已入队）",
                 node, (long)command_id, status);
        return;
    }
    /* 设备未回 27（对账过期 status=2 / 吊销 status=1）：
     * 网关合成回执，后端收到即置 acked。 */
    ESP_LOGW(TAG, "命令无设备回执 node=%s command_id=%ld "
                  "status=%u err=0x%02x，合成 27",
             node, (long)command_id, status, error_code);
    synthesize_result(node_id, command_id, correlation, status,
                      error_code);
}

static bool bridge_rand(void *user, uint8_t *out, size_t len)
{
    (void)user;
    return ajp1_random(out, len);
}

/* ---------------- MQTT 发布（bridge 任务内） ---------------- */

static int mqtt_publish_raw(const char *topic, const char *payload,
                            size_t len, int qos)
{
    if (!g.mqtt_connected || g.mqtt == NULL)
        return -1;
    int msg_id = esp_mqtt_client_publish(g.mqtt, topic, payload,
                                         (int)len, qos, 0);
    if (msg_id >= 0) {
        ajp1_mqtt_pacer_mark_sent(&g.pacer, now_ms());
        g.stat_published++;
    }
    return msg_id;
}

static bool publish_snapshot(void)
{
    int16_t battery[AJP1_REGISTRY_MAX_DEVICES];
    for (unsigned i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        battery[i] = -1;
        if (!g.registry.devices[i].used)
            continue;
        for (unsigned j = 0; j < AJP1_REGISTRY_MAX_DEVICES; j++) {
            if (g.battery[j].used &&
                memcmp(g.battery[j].node_id,
                       g.registry.devices[i].node_id, 6) == 0)
                battery[i] = g.battery[j].battery;
        }
    }
    size_t len = ajp1_mqtt_devices_json(&g.registry, battery,
                                        g.snap_buf,
                                        sizeof(g.snap_buf));
    char topic[AJP1_MQTT_TOPIC_MAX];
    if (len == 0 ||
        ajp1_mqtt_topic(AJP1_MQTT_TOPIC_HUB_DEVICES, g.home_id,
                        NULL, topic, sizeof(topic)) == 0) {
        ESP_LOGE(TAG, "hub/devices 快照拼装失败");
        return false;
    }
    /* 快照不入离线队列：断线后下次连接重发新快照。QoS1 发出
     * 即视为完成（PUBACK 不对账，权威对账靠下次快照自愈）。 */
    if (mqtt_publish_raw(topic, g.snap_buf, len, 1) < 0) {
        ESP_LOGW(TAG, "hub/devices 快照发布失败，下次连接重试");
        return false;
    }
    ESP_LOGI(TAG, "hub/devices 快照已发（%u 台）",
             (unsigned)ajp1_registry_count(&g.registry));
    g.snapshot_pending = false;
    return true;
}

static bool publish_status(bool online)
{
    char json[1024];
    const esp_app_desc_t *desc = esp_app_get_description();
    struct ajp1_mqtt_status_in in = {
        online,
        desc != NULL ? desc->version : NULL,
        (unsigned)ajp1_registry_count(&g.registry),
        ajp1_mqtt_queue_count(&g.queue),
        (uint32_t)(now_ms() / 1000u),
        &g.gateway,
    };
    size_t len = ajp1_mqtt_status_json(&in, json, sizeof(json));
    char topic[AJP1_MQTT_TOPIC_MAX];
    if (len == 0 ||
        ajp1_mqtt_topic(AJP1_MQTT_TOPIC_HUB_STATUS, g.home_id, NULL,
                        topic, sizeof(topic)) == 0)
        return false;
    if (mqtt_publish_raw(topic, json, len, 1) < 0)
        return false;
    g.status_due_ms = now_ms() + STATUS_INTERVAL_MS;
    return true;
}

static void drain_queue(void)
{
    const struct ajp1_mqtt_queue_entry *entry =
        ajp1_mqtt_queue_next(&g.queue, UINT32_MAX);
    if (entry == NULL)
        return;
    char topic[AJP1_MQTT_TOPIC_MAX];
    if (ajp1_mqtt_topic((enum ajp1_mqtt_topic_kind)entry->kind,
                        g.home_id, entry->node_id, topic,
                        sizeof(topic)) == 0) {
        ESP_LOGE(TAG, "队列条目主题拼装失败 seq=%lu，丢弃该条",
                 (unsigned long)entry->seq_no);
        int slot = ajp1_mqtt_queue_remove(&g.queue, entry->seq_no);
        if (slot >= 0)
            queue_slot_erase((unsigned)slot);
        return;
    }
    uint32_t seq = entry->seq_no;
    int msg_id = mqtt_publish_raw(topic, entry->payload, entry->len,
                                  1);
    if (msg_id < 0) {
        ESP_LOGW(TAG, "队列补发 publish 失败 seq=%lu，等重连",
                 (unsigned long)seq);
        return;
    }
    g.inflight_seq = seq;
    g.inflight_msg_id = msg_id;
    g.inflight_since_ms = now_ms();
}

static void schedule_reconnect(uint64_t now);

/* 每轮 housekeeping 至多发一条（节流器统一管控，含快照/status）。 */
static void mqtt_housekeeping(uint64_t now)
{
    if (g.mqtt == NULL)
        return;
    if (!g.mqtt_connected) {
        /* 看门狗：首连失败若既无 ERROR 也无 DISCONNECTED 事件
         * （Wi-Fi 未起时 esp-mqtt 行为依 IDF 版本而异），未排期
         * 超过退避间隔则自行排期，不靠事件兜底。 */
        if (g.next_reconnect_ms == 0 &&
            now - g.last_connect_attempt_ms >=
                g.reconnect_backoff_ms)
            schedule_reconnect(now);
        if (g.next_reconnect_ms != 0 && now >= g.next_reconnect_ms) {
            g.next_reconnect_ms = 0;
            g.last_connect_attempt_ms = now;
            g.stat_reconnect++;
            ESP_LOGI(TAG, "MQTT 重连尝试（累计 %lu）",
                     (unsigned long)g.stat_reconnect);
            esp_mqtt_client_reconnect(g.mqtt);
        }
        return;
    }
    if (g.inflight_seq != 0 &&
        now - g.inflight_since_ms >= INFLIGHT_TIMEOUT_MS) {
        /* PUBACK 超时：条目保留重发，后端去重兜底。esp-mqtt
         * outbox 可能也会重发同一条，重复由 event_uid 去重。 */
        ESP_LOGW(TAG, "PUBACK 超时 seq=%lu，重发",
                 (unsigned long)g.inflight_seq);
        g.inflight_seq = 0;
    }
    if (!ajp1_mqtt_pacer_can_send(&g.pacer, now))
        return;
    /* 连接后顺序：devices 快照 -> status -> 补发队列 */
    if (g.sync_stage == 0) {
        if (publish_snapshot())
            g.sync_stage = 1;
        return;
    }
    if (g.sync_stage == 1) {
        if (publish_status(true))
            g.sync_stage = 2;
        return;
    }
    const struct ajp1_mqtt_queue_entry *head =
        ajp1_mqtt_queue_next(&g.queue, UINT32_MAX);
    if (head != NULL && head->level >= 3 && g.inflight_seq == 0) {
        drain_queue(); /* L3 不等快照/status */
        return;
    }
    if (g.snapshot_pending) {
        publish_snapshot();
        return;
    }
    if (now >= g.status_due_ms) {
        publish_status(true);
        return;
    }
    if (head != NULL && g.inflight_seq == 0)
        drain_queue();
}

/* ---------------- 命令下行 ---------------- */

static void handle_command(const char *topic, size_t topic_len,
                           const char *payload, size_t payload_len)
{
    uint8_t node_id[6];
    if (!ajp1_mqtt_parse_command_topic(topic, topic_len, g.home_id,
                                       node_id)) {
        ESP_LOGW(TAG, "命令主题不符本 home，忽略");
        return;
    }
    char node[13];
    hex6(node_id, node);
    struct ajp1_mqtt_cmd_out out;
    enum ajp1_mqtt_cmd_verdict verdict = ajp1_mqtt_command_translate(
        payload, payload_len, now_unix(), &out);
    if (verdict == AJP1_MQTT_CMD_UNPARSEABLE) {
        ESP_LOGW(TAG, "命令 JSON 不可解析 node=%s（无 command_id，"
                      "无法回执）",
                 node);
        return;
    }
    uint32_t now_s = now_unix();
    if (ajp1_mqtt_cmd_dedup_seen(&g.dedup, out.command_id, now_s)) {
        ESP_LOGI(TAG, "命令重复投递忽略 command_id=%ld",
                 (long)out.command_id);
        return;
    }
    /* 先登记落盘后动作（#21）：重启后重投同一 id 被拒。
     * 落盘失败时可执行命令 fail-closed 回失败回执不执行
     * （后端可新建命令重试）；过期/拒绝命令本就不执行，
     * 落盘失败只告警、回执照发。 */
    ajp1_mqtt_cmd_dedup_add(
        &g.dedup, out.command_id,
        now_s != 0 ? now_s + out.ttl_ms / 1000u : 0);
    bool dedup_persisted = dedup_persist();
    if (verdict == AJP1_MQTT_CMD_EXECUTE && !dedup_persisted) {
        ESP_LOGE(TAG, "去重落盘失败，命令不执行 command_id=%ld",
                 (long)out.command_id);
        synthesize_result(node_id, out.command_id, NULL, 1, 0x06);
        return;
    }
    if (verdict == AJP1_MQTT_CMD_EXECUTE &&
        (out.command == 66 || out.command == 67) &&
        ajp1_local_alarm_cloud_cancel(&g.local_alarm, out.command)) {
        ESP_LOGW(TAG, "云端 %s 到达：本地 L3 告警继续鸣响，"
                      "仅停云端通知（待本地确认）",
                 out.command == 67 ? "cancel" : "sos_confirm");
    }
    if (verdict == AJP1_MQTT_CMD_EXPIRED ||
        verdict == AJP1_MQTT_CMD_REJECT) {
        ESP_LOGW(TAG, "命令不执行 node=%s command_id=%ld "
                      "command=%u verdict=%d err=0x%02x，回失败回执",
                 node, (long)out.command_id, out.command,
                 (int)verdict, out.error_code);
        synthesize_result(node_id, out.command_id, NULL,
                          verdict == AJP1_MQTT_CMD_EXPIRED ? 2 : 1,
                          out.error_code);
        return;
    }
    struct ajp1_device_record *rec =
        ajp1_registry_find(&g.registry, node_id);
    if (rec == NULL) {
        ESP_LOGW(TAG, "命令目标设备未知 node=%s command_id=%ld",
                 node, (long)out.command_id);
        synthesize_result(node_id, out.command_id, NULL, 1, 0x0A);
        return;
    }
    uint8_t correlation[6];
    if (!ajp1_gateway_send_command(&g.gateway, node_id,
                                   out.cmd_event,
                                   out.data_len != 0 ? out.data_cbor
                                                     : NULL,
                                   out.data_len, out.level, now_ms(),
                                   out.ttl_ms, correlation)) {
        ESP_LOGW(TAG, "命令下发失败 node=%s command_id=%ld"
                      "（对账队列满/WRAP 禁发）",
                 node, (long)out.command_id);
        synthesize_result(node_id, out.command_id, NULL, 1, 0x0E);
        return;
    }
    /* 登记映射：设备 27 注入 command_id / 过期合成回执 */
    struct cmd_map_entry *slot = NULL;
    for (unsigned i = 0; i < CMD_MAP_CAP; i++) {
        if (!g.cmd_map[i].used) {
            slot = &g.cmd_map[i];
            break;
        }
    }
    if (slot != NULL) {
        memset(slot, 0, sizeof(*slot));
        slot->used = true;
        slot->command_id = out.command_id;
        memcpy(slot->node_id, node_id, 6);
        memcpy(slot->correlation, correlation, 6);
        slot->key_epoch = rec->key_epoch;
        slot->boot = rec->baseline_up.established
                         ? rec->baseline_up.last_boot
                         : 0;
        slot->device_type = rec->device_type;
    } else {
        ESP_LOGW(TAG, "命令映射表满 command_id=%ld，回执将无 "
                      "command_id（后端按最旧 sent 对账）",
                 (long)out.command_id);
    }
    ESP_LOGI(TAG, "命令已下发 node=%s command_id=%ld command=%u "
                  "ttl=%lums",
             node, (long)out.command_id, out.command,
             (unsigned long)out.ttl_ms);
}

/* ---------------- MQTT 连接管理 ---------------- */

static void schedule_reconnect(uint64_t now)
{
    uint32_t backoff;
    if (g.connack_refused) {
        backoff = g.refuse_backoff_ms;
        g.refuse_backoff_ms =
            g.refuse_backoff_ms * 2 > REFUSE_MAX_MS
                ? REFUSE_MAX_MS
                : g.refuse_backoff_ms * 2;
    } else {
        backoff = g.reconnect_backoff_ms;
        g.reconnect_backoff_ms =
            g.reconnect_backoff_ms * 2 > RECONNECT_MAX_MS
                ? RECONNECT_MAX_MS
                : g.reconnect_backoff_ms * 2;
    }
    g.next_reconnect_ms = now + backoff;
    ESP_LOGW(TAG, "MQTT %lu 秒后重连%s",
             (unsigned long)(backoff / 1000u),
             g.connack_refused
                 ? "（凭据被拒：不紧循环，重启后 OTA 拿新凭据；"
                   "本期不做运行期 OTA 复查）"
                 : "");
}

static void handle_mqtt_op(const struct bridge_cmd *cmd)
{
    uint64_t now = now_ms();
    switch (cmd->op) {
    case OP_MQTT_CONNECTED: {
        g.mqtt_connected = true;
        g.connack_refused = false;
        g.reconnect_backoff_ms = RECONNECT_MIN_MS;
        g.refuse_backoff_ms = REFUSE_MIN_MS;
        g.inflight_seq = 0;
        g.sync_stage = 0;
        char topic[AJP1_MQTT_TOPIC_MAX];
        ajp1_mqtt_topic_subscribe_commands(g.home_id, topic,
                                           sizeof(topic));
        int msg_id = esp_mqtt_client_subscribe(g.mqtt, topic, 1);
        ESP_LOGI(TAG, "MQTT 已连接，订阅 %s（msg_id=%d，granted "
                      "恒 0）",
                 topic, msg_id);
        break;
    }
    case OP_MQTT_DISCONNECTED:
        if (g.mqtt_connected)
            ESP_LOGW(TAG, "MQTT 已断开，事件留在离线队列（%u 条）",
                     ajp1_mqtt_queue_count(&g.queue));
        g.mqtt_connected = false;
        g.inflight_seq = 0;
        if (g.mqtt != NULL && g.next_reconnect_ms == 0)
            schedule_reconnect(now);
        break;
    case OP_MQTT_ERROR:
        if (cmd->arg == MQTT_CONNECTION_REFUSE_BAD_USERNAME ||
            cmd->arg == MQTT_CONNECTION_REFUSE_NOT_AUTHORIZED) {
            g.connack_refused = true;
            g.stat_connack_refused++;
            ESP_LOGE(TAG, "MQTT CONNACK %ld 凭据被拒（累计 %lu），"
                          "长退避；重启后 OTA 拿新凭据",
                     (long)cmd->arg,
                     (unsigned long)g.stat_connack_refused);
        } else if (cmd->arg ==
                   MQTT_CONNECTION_REFUSE_SERVER_UNAVAILABLE) {
            ESP_LOGW(TAG, "MQTT CONNACK 3 服务不可用，退避重试");
        } else if (cmd->arg >= 0) {
            ESP_LOGW(TAG, "MQTT CONNACK 拒绝码 %ld", (long)cmd->arg);
        }
        /* 断开事件随后到达并排期重连；若只有 ERROR 无
         * DISCONNECTED（首连失败），housekeeping 看门狗兜底：
         * 未连接且未排期时在此排期。 */
        if (!g.mqtt_connected && g.next_reconnect_ms == 0 &&
            g.mqtt != NULL)
            schedule_reconnect(now);
        break;
    case OP_MQTT_SUBSCRIBED:
        if (cmd->arg == 0x80)
            ESP_LOGE(TAG, "命令订阅被 ACL 拒绝（0x80）：home 可能"
                          "已绑定其他 hub，命令下行不可用，事件"
                          "上送不受影响");
        else
            ESP_LOGI(TAG, "命令订阅 granted QoS=%ld", (long)cmd->arg);
        break;
    case OP_MQTT_PUBLISHED:
        if (g.inflight_seq != 0 && cmd->arg == g.inflight_msg_id) {
            int slot = ajp1_mqtt_queue_remove(&g.queue,
                                              g.inflight_seq);
            if (slot >= 0)
                queue_slot_erase((unsigned)slot);
            g.inflight_seq = 0;
            g.stat_puback++;
        }
        /* 快照/status 的 PUBACK 不对账，忽略 */
        break;
    case OP_MQTT_DATA:
        handle_command(cmd->topic, strlen(cmd->topic), cmd->payload,
                       cmd->payload_len);
        break;
    case OP_PUBLISH_OFFLINE:
        if (g.mqtt_connected) {
            /* 优雅关机最后一报：尽力发，不等节流/PUBACK */
            publish_status(false);
            ESP_LOGI(TAG, "已发 hub/status online:false");
        }
        break;
    default:
        break;
    }
}

/* esp-mqtt 事件回调：只入队，不碰桥状态。 */
static void mqtt_event_handler(void *args, esp_event_base_t base,
                               int32_t event_id, void *event_data)
{
    (void)args;
    (void)base;
    esp_mqtt_event_handle_t event = event_data;
    struct bridge_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    switch (event_id) {
    case MQTT_EVENT_CONNECTED:
        cmd.op = OP_MQTT_CONNECTED;
        break;
    case MQTT_EVENT_DISCONNECTED:
        cmd.op = OP_MQTT_DISCONNECTED;
        break;
    case MQTT_EVENT_ERROR:
        cmd.op = OP_MQTT_ERROR;
        cmd.arg = -1;
        if (event->error_handle != NULL &&
            event->error_handle->error_type ==
                MQTT_ERROR_TYPE_CONNECTION_REFUSED)
            cmd.arg = event->error_handle->connect_return_code;
        else if (g.cred_tls && event->error_handle != NULL &&
                 event->error_handle->error_type ==
                     MQTT_ERROR_TYPE_TCP_TRANSPORT)
            /* TLS 握手/证书校验失败在此明说：退避重连，
             * 绝不自动降级明文（本桥无降级路径）。证书链
             * 不受信、SAN 不覆盖主机名、时钟未校准都会走
             * 这里，esp_tls 错误码供排障。 */
            ESP_LOGE(TAG, "MQTT TLS 连接失败（esp_err=%s "
                          "tls_stack=0x%x），不降级明文，退避"
                          "重连；检查证书链/SAN 主机名/设备时钟",
                     esp_err_to_name(
                         event->error_handle->esp_tls_last_esp_err),
                     (unsigned)event->error_handle
                         ->esp_tls_stack_err);
        break;
    case MQTT_EVENT_SUBSCRIBED:
        cmd.op = OP_MQTT_SUBSCRIBED;
        cmd.arg = (event->data != NULL && event->data_len >= 1)
                      ? (uint8_t)event->data[0]
                      : -1;
        break;
    case MQTT_EVENT_PUBLISHED:
        cmd.op = OP_MQTT_PUBLISHED;
        cmd.arg = event->msg_id;
        break;
    case MQTT_EVENT_DATA: {
        /* buffer 已配 4KB，命令应整包到达；分片/超限丢弃
         * （后端命令 payload 远小于 4KB，出现即异常）。 */
        if (event->data_len != event->total_data_len ||
            event->total_data_len > 4096 || event->topic_len <= 0 ||
            event->topic_len >= (int)AJP1_MQTT_TOPIC_MAX) {
            ESP_LOGW(TAG, "命令报文分片/超限丢弃 len=%d total=%d",
                     event->data_len, event->total_data_len);
            return;
        }
        cmd.op = OP_MQTT_DATA;
        cmd.topic = malloc((size_t)event->topic_len + 1);
        cmd.payload = malloc((size_t)event->data_len + 1);
        if (cmd.topic == NULL || cmd.payload == NULL) {
            free(cmd.topic);
            free(cmd.payload);
            ESP_LOGE(TAG, "命令报文拷贝内存不足，丢弃");
            return;
        }
        memcpy(cmd.topic, event->topic, (size_t)event->topic_len);
        cmd.topic[event->topic_len] = '\0';
        memcpy(cmd.payload, event->data, (size_t)event->data_len);
        cmd.payload[event->data_len] = '\0';
        cmd.payload_len = (size_t)event->data_len;
        break;
    }
    default:
        return;
    }
    if (xQueueSend(g.cmd_queue, &cmd, 0) != pdTRUE) {
        free(cmd.topic);
        free(cmd.payload);
        ESP_LOGW(TAG, "bridge 命令队列满，MQTT 事件 op=%u 丢弃",
                 cmd.op);
    }
}

/* 读 NVS ajp1_mqtt 凭据并启动独立连接。无凭据返回 false：
 * MQTT 桥不启动，事件入离线队列等凭据（重启 OTA 下发后
 * 下次启动生效）。 */
static bool mqtt_bridge_start(void)
{
    nvs_handle_t h;
    if (nvs_open("ajp1_mqtt", NVS_READONLY, &h) != ESP_OK) {
        ESP_LOGW(TAG, "NVS 无 ajp1_mqtt 凭据段，MQTT 桥不启动，"
                      "事件入离线队列（后端未开 AJP1 或设备未绑定）");
        return false;
    }
    char endpoint[128] = {0};
    char host_field[96] = {0};
    size_t len = sizeof(endpoint);
    esp_err_t err = nvs_get_str(h, "endpoint", endpoint, &len);
    len = sizeof(host_field);
    esp_err_t host_err = nvs_get_str(h, "host", host_field, &len);
    int32_t port_field = 0;
    esp_err_t port_err = nvs_get_i32(h, "port", &port_field);
    /* tls 标志三态：键缺失（旧 NVS）= MISSING，与 ota.cc 在
     * 段无 tls 时存的 -1 同义，都按拒绝明文处理。 */
    int32_t tls_flag = AJP1_MQTT_TLS_MISSING;
    nvs_get_i32(h, "tls", &tls_flag);
    len = sizeof(g.cred_client_id);
    if (err == ESP_OK)
        err = nvs_get_str(h, "client_id", g.cred_client_id, &len);
    len = sizeof(g.cred_username);
    if (err == ESP_OK)
        err = nvs_get_str(h, "username", g.cred_username, &len);
    len = sizeof(g.cred_password);
    if (err == ESP_OK)
        err = nvs_get_str(h, "password", g.cred_password, &len);
    int32_t keepalive = 240;
    if (err == ESP_OK)
        nvs_get_i32(h, "keepalive", &keepalive);
    nvs_close(h);
    if (err != ESP_OK || g.cred_client_id[0] == '\0') {
        ESP_LOGW(TAG, "ajp1_mqtt 凭据不完整（%s），MQTT 桥不启动",
                 esp_err_to_name(err));
        return false;
    }
    /* host/port 显式字段优先（新段）；缺失时兜底解析旧格式
     * endpoint。两种形态的安全语义都只由 tls 标志决定。 */
    if (host_err == ESP_OK && host_field[0] != '\0' &&
        port_err == ESP_OK) {
        strcpy(g.cred_host, host_field);
        g.cred_port = (int)port_field;
    } else if (!ajp1_mqtt_parse_endpoint(endpoint, g.cred_host,
                                         sizeof(g.cred_host),
                                         &g.cred_port)) {
        ESP_LOGE(TAG, "ajp1_mqtt endpoint 形态非法，MQTT 桥不启动");
        return false;
    }
    g.cred_keepalive = keepalive < 30 ? 30
                       : keepalive > 1200 ? 1200
                                          : (int)keepalive;

    /* 连接安全决策（纯逻辑 ajp1_mqtt_conn_decide）：tls 标志
     * 决定 TLS/明文/拒绝，不由端口推断；无标志默认拒绝明文，
     * 仅编译期放行开关打开才明文。OTA 段的关校验字段在
     * ota.cc 已不存，这里也不读——insecure_requested 恒 false。 */
    struct ajp1_mqtt_conn_in conn_in = {
        .host = g.cred_host,
        .port = g.cred_port,
        .tls_flag = (int)tls_flag,
        .allow_plaintext =
#ifdef CONFIG_ELDER_AJP1_MQTT_ALLOW_PLAINTEXT
            true,
#else
            false,
#endif
        .insecure_requested = false,
    };
    enum ajp1_mqtt_conn_decision decision =
        ajp1_mqtt_conn_decide(&conn_in);
    if (decision == AJP1_MQTT_CONN_REFUSE_PLAINTEXT) {
        ESP_LOGE(TAG, "ajp1_mqtt %s:%d 无 tls 标志或 tls=false，"
                      "拒绝明文连接（AJP1 强制 TLS），MQTT 桥不"
                      "启动、事件留离线队列。后端需配 TLS 证书"
                      "下发 tls=true 段；开发环境可开 "
                      "CONFIG_ELDER_AJP1_MQTT_ALLOW_PLAINTEXT",
                 g.cred_host, g.cred_port);
        return false;
    }
    if (decision == AJP1_MQTT_CONN_REFUSE_INVALID) {
        ESP_LOGE(TAG, "ajp1_mqtt 配置畸形（host=%s port=%d "
                      "tls=%ld），MQTT 桥不启动",
                 g.cred_host, g.cred_port, (long)tls_flag);
        return false;
    }
    g.cred_tls = decision == AJP1_MQTT_CONN_TLS;

    esp_mqtt_client_config_t cfg = {0};
    cfg.broker.address.hostname = g.cred_host;
    cfg.broker.address.port = g.cred_port;
    if (g.cred_tls) {
        cfg.broker.address.transport = MQTT_TRANSPORT_OVER_SSL;
        /* cert bundle 校验证书链，主机名校验显式不跳过：
         * 证书 SAN 必须覆盖 cred_host。TLS 失败只退避重连，
         * 本桥不存在降级明文的路径。 */
        cfg.broker.verification.crt_bundle_attach =
            esp_crt_bundle_attach;
        cfg.broker.verification.skip_cert_common_name_check = false;
    } else {
        cfg.broker.address.transport = MQTT_TRANSPORT_OVER_TCP;
        ESP_LOGW(TAG, "AJP1 MQTT 明文连接（编译期放行开关已开，"
                      "仅开发/冒烟，生产绝不能开）");
    }
    cfg.credentials.client_id = g.cred_client_id;
    cfg.credentials.username = g.cred_username;
    cfg.credentials.authentication.password = g.cred_password;
    cfg.session.keepalive = g.cred_keepalive;
    cfg.session.disable_clean_session = false; /* clean session */
    cfg.session.protocol_ver = MQTT_PROTOCOL_V_3_1_1;
    /* 不设遗嘱（broker 不支持 LWT/retained），retain 全 0 */
    cfg.network.disable_auto_reconnect = true; /* 退避自管 */
    cfg.buffer.size = 4096;
    cfg.buffer.out_size = 4096; /* 快照最大约 3.2KB */
    cfg.task.stack_size = 6144;

    g.mqtt = esp_mqtt_client_init(&cfg);
    if (g.mqtt == NULL) {
        ESP_LOGE(TAG, "esp_mqtt_client_init 失败，MQTT 桥不启动");
        return false;
    }
    esp_mqtt_client_register_event(g.mqtt, ESP_EVENT_ANY_ID,
                                   mqtt_event_handler, NULL);
    g.last_connect_attempt_ms = now_ms();
    g.reconnect_backoff_ms = RECONNECT_MIN_MS;
    g.refuse_backoff_ms = REFUSE_MIN_MS;
    if (esp_mqtt_client_start(g.mqtt) != ESP_OK) {
        ESP_LOGE(TAG, "esp_mqtt_client_start 失败，MQTT 桥不启动");
        esp_mqtt_client_destroy(g.mqtt);
        g.mqtt = NULL;
        return false;
    }
    ESP_LOGI(TAG, "MQTT 桥启动：%s:%d tls=%s client_id=%s "
                  "keepalive=%d（口令不打日志）",
             g.cred_host, g.cred_port, g.cred_tls ? "是" : "否(放行)",
             g.cred_client_id, g.cred_keepalive);
    return true;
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
    } else if (cmd->op == OP_LOCAL_ALARM_CONFIRM) {
        bool ok = ajp1_local_alarm_local_confirm(
            &g.local_alarm,
            (enum ajp1_local_alarm_source)cmd->arg);
        ESP_LOGW(TAG, "本地确认解除 L3 告警来源=%ld %s",
                 (long)cmd->arg, ok ? "完成" : "无告警/来源非法");
    } else if (cmd->op == OP_REVOKE_DEVICE) {
        /* 吊销在网关任务内执行：事件 30 经 on_gen_event 入队
         * 并置 snapshot_pending，注册表计数变化经
         * on_registry_dirty 立即落盘 + 快照（现有路径）。 */
        char node[13];
        hex6(cmd->node_id, node);
        bool ok = ajp1_gateway_revoke(&g.gateway, cmd->node_id);
        ESP_LOGW(TAG, "本地吊销 node=%s %s", node,
                 ok ? "完成（事件30/快照已触发）" : "失败（设备不存在）");
    } else {
        handle_mqtt_op(cmd);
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
        while (xQueueReceive(g.cmd_queue, &cmd, 0) == pdTRUE) {
            handle_cmd(&cmd);
            free(cmd.topic);
            free(cmd.payload);
        }

        uint64_t now = now_ms();
        if (!ajp1_espnow_ready() &&
            now - last_transport_try_ms >= TRANSPORT_RETRY_MS) {
            last_transport_try_ms = now;
            ajp1_espnow_init(); /* Wi-Fi 未起则失败，下轮重试 */
        }

        mqtt_housekeeping(now);

        /* 等待超时：有待发队列且节流未到时缩短节拍，
         * 保证补发间隔贴近 110ms 而非 100ms tick 量化。 */
        uint32_t wait_ms = TICK_TIMEOUT_MS;
        if (g.mqtt_connected && g.inflight_seq == 0 &&
            ajp1_mqtt_queue_count(&g.queue) != 0) {
            uint32_t pace_wait =
                ajp1_mqtt_pacer_wait_ms(&g.pacer, now);
            if (pace_wait < wait_ms)
                wait_ms = pace_wait < 10 ? 10 : pace_wait;
        }

        uint8_t src_mac[6];
        int8_t rssi = 0;
        size_t len = ajp1_espnow_recv(frame, sizeof(frame), src_mac,
                                      &rssi, wait_ms);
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
         * 以注册表为准并告警，不静默切换。MQTT 主题 home 同样
         * 以注册表为准（与配对密钥同源）。 */
        ESP_LOGW(TAG, "注册表 home_id 与存储 home_id 不一致，以注册表为准");
    }
    memcpy(g.home_id, g.registry.home_id, AJP1_HOME_ID_LEN);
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
    cfg.relay_enabled = false; /* §11 中继默认不启用（见 relay 文件头） */
    cfg.send = ajp1_espnow_send;
    cfg.rand = bridge_rand;
    cfg.user = NULL;
    cfg.store_event = store_event;
    cfg.on_event = on_event;
    cfg.on_gen_event = on_gen_event;
    cfg.on_discover = on_discover;
    cfg.on_registry_dirty = on_registry_dirty;
    cfg.persist_registry_now = persist_registry_now;
    cfg.on_command_done = on_command_done;
    ajp1_gateway_init(&g.gateway, &cfg, &g.registry);
    ajp1_memzero(&cfg, sizeof(cfg));

    /* 离线队列恢复 + 节流/去重初始化（任务启动前完成，
     * store_event 只在任务内被调用，无并发） */
    queue_load();
    ajp1_mqtt_pacer_init(&g.pacer);
    dedup_load();
    ajp1_local_alarm_init(&g.local_alarm, local_alarm_raise,
                          local_alarm_clear, NULL);
    g.local_alarm_active = false;
    g.sync_stage = 2;
    g.snapshot_pending = true;

    g.cmd_queue = xQueueCreate(16, sizeof(struct bridge_cmd));
    if (g.cmd_queue == NULL) {
        ESP_LOGE(TAG, "命令队列创建失败，AJP1 不启动");
        return false;
    }
    /* 栈 16KB：网关收帧 + SPAKE2+（transcript 640B + P-256 运算）
     * + JSON 翻译临时缓冲（data 512B + cap 192B）+ 快照拼装
     * （静态缓冲不占栈）在本任务跑。 */
    if (xTaskCreatePinnedToCore(bridge_task, "ajp1_bridge", 16384,
                                NULL, 5, NULL, 1) != pdPASS) {
        ESP_LOGE(TAG, "ajp1_bridge 任务创建失败");
        return false;
    }
    g.started = true;

    /* MQTT 桥启动失败不影响本地网关（事件入队等凭据/重连）。
     * 必须在任务与命令队列就绪后启动：esp-mqtt 事件回调
     * 入队到 cmd_queue。 */
    mqtt_bridge_start();

    char node[13];
    hex6(hub_node_id, node);
    ESP_LOGI(TAG, "AJP1 网关启动：hub_node=%s boot=%lu 设备=%u home=%s "
                  "离线队列=%u",
             node, (unsigned long)boot_counter,
             (unsigned)g.last_saved_count,
             home_created ? "新建" : "已存",
             ajp1_mqtt_queue_count(&g.queue));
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
    cmd.op = OP_PAIR_OPEN;
    memcpy(cmd.code, code, AJP1_PAIR_CODE_LEN);
    cmd.seconds = seconds;
    return xQueueSend(g.cmd_queue, &cmd, 0) == pdTRUE;
}

void elder_ajp1_close_pair_window(void)
{
    if (!g.started)
        return;
    struct bridge_cmd cmd = {0};
    cmd.op = OP_PAIR_CLOSE;
    xQueueSend(g.cmd_queue, &cmd, 0);
}

void elder_ajp1_publish_offline(void)
{
    if (!g.started)
        return;
    struct bridge_cmd cmd = {0};
    cmd.op = OP_PUBLISH_OFFLINE;
    xQueueSend(g.cmd_queue, &cmd, 0);
}

bool elder_ajp1_revoke_device(const uint8_t node_id[6])
{
    if (!g.started || node_id == NULL)
        return false;
    struct bridge_cmd cmd = {0};
    cmd.op = OP_REVOKE_DEVICE;
    memcpy(cmd.node_id, node_id, 6);
    return xQueueSend(g.cmd_queue, &cmd, 0) == pdTRUE;
}

bool elder_ajp1_local_alarm_confirm(int source)
{
    if (!g.started)
        return false;
    struct bridge_cmd cmd = {0};
    cmd.op = OP_LOCAL_ALARM_CONFIRM;
    cmd.arg = source;
    return xQueueSend(g.cmd_queue, &cmd, 0) == pdTRUE;
}

bool elder_ajp1_local_alarm_active(void)
{
    return g.started && g.local_alarm_active;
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

void elder_ajp1_publish_offline(void)
{
}

bool elder_ajp1_revoke_device(const uint8_t node_id[6])
{
    (void)node_id;
    return false;
}

bool elder_ajp1_local_alarm_confirm(int source)
{
    (void)source;
    return false;
}

bool elder_ajp1_local_alarm_active(void)
{
    return false;
}

#endif /* CONFIG_ELDER_AJP1_ENABLE */
