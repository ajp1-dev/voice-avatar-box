/*
 * AJP1 第③c期主机测试：MQTT 桥纯逻辑（ajp1_mqtt_json.c /
 * ajp1_mqtt_cmd.c / ajp1_mqtt_queue.c）。
 *
 * 事件翻译用线级 v0.4 §8.3 的全部 30 个设备事件 CBOR 示例
 * （type=0）逐一翻译，断言 name/level/必填字段与后端
 * registry.py EVENT_REQUIRED_FIELDS 一致、整数形态（后端
 * 拒绝浮点冒充整数）。命令翻译断言 §8.6 CBOR 键与去重/过期。
 * 队列断言满策略（L3 永不淘汰）与补发顺序、节流恒速。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_mqtt.h"

static int g_pass, g_fail;
static const char *g_group;

static void check(bool ok, const char *name)
{
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        printf("  [FAIL] %s %s\n", g_group, name);
    }
}

static size_t unhex(const char *hex, uint8_t *out)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n;
}

static bool contains(const char *hay, const char *needle)
{
    return strstr(hay, needle) != NULL;
}

static const uint8_t HOME[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t NODE[6] = {0x24, 0x6f, 0x28, 0xab, 0xcd, 0xef};

/* ---------------- 主题 ---------------- */

static void test_topics(void)
{
    g_group = "[MQTT-TOPIC]";
    printf("%s 主题拼装/命令主题解析\n", g_group);
    char topic[AJP1_MQTT_TOPIC_MAX];
    size_t n = ajp1_mqtt_topic(AJP1_MQTT_TOPIC_DEVICE_EVENT, HOME,
                               NODE, topic, sizeof(topic));
    check(n == strlen(topic) &&
              strcmp(topic, "elder/00112233445566778899aabbccddeeff"
                            "/device/246f28abcdef/event") == 0,
          "device event 主题");
    ajp1_mqtt_topic(AJP1_MQTT_TOPIC_HUB_EVENT, HOME, NULL, topic,
                    sizeof(topic));
    check(strcmp(topic, "elder/00112233445566778899aabbccddeeff"
                        "/hub/event") == 0,
          "hub event 主题");
    ajp1_mqtt_topic(AJP1_MQTT_TOPIC_HUB_STATUS, HOME, NULL, topic,
                    sizeof(topic));
    check(contains(topic, "/hub/status"), "hub status 主题");
    ajp1_mqtt_topic(AJP1_MQTT_TOPIC_HUB_DEVICES, HOME, NULL, topic,
                    sizeof(topic));
    check(contains(topic, "/hub/devices"), "hub devices 主题");
    ajp1_mqtt_topic_subscribe_commands(HOME, topic, sizeof(topic));
    check(strcmp(topic, "elder/00112233445566778899aabbccddeeff"
                        "/device/+/command") == 0,
          "订阅通配主题");

    char cmd_topic[AJP1_MQTT_TOPIC_MAX];
    ajp1_mqtt_topic(AJP1_MQTT_TOPIC_DEVICE_COMMAND, HOME, NODE,
                    cmd_topic, sizeof(cmd_topic));
    uint8_t node_out[6] = {0};
    check(ajp1_mqtt_parse_command_topic(cmd_topic, strlen(cmd_topic),
                                        HOME, node_out) &&
              memcmp(node_out, NODE, 6) == 0,
          "命令主题解析还原 node");
    uint8_t other_home[16] = {0};
    check(!ajp1_mqtt_parse_command_topic(cmd_topic, strlen(cmd_topic),
                                         other_home, node_out),
          "home 不符拒绝");
    cmd_topic[46] = 'A'; /* node 段大写 hex */
    check(!ajp1_mqtt_parse_command_topic(cmd_topic, strlen(cmd_topic),
                                         HOME, node_out),
          "大写 hex 拒绝");
    check(ajp1_mqtt_topic(AJP1_MQTT_TOPIC_DEVICE_EVENT, HOME, NODE,
                          topic, 10) == 0,
          "缓冲不足返回 0");
}

/* ---------------- 事件翻译（§8.3 全部 30 例） ---------------- */

struct spec_event {
    uint8_t event;
    uint8_t level;
    const char *cbor_hex;
    const char *must_contain; /* 必填字段 JSON 片段 */
};

static const struct spec_event SPEC_EVENTS[30] = {
    {0, 0, "A40000010002A200010118550300", "\"room\":1"},
    {1, 0, "A40000010102A20001021902580300", "\"room\":1"},
    {2, 2, "A40000010202A30000011844020C0302", "\"conf\":68"},
    {3, 3, "A40000010302A2000001185C0303", "\"conf\":92"},
    {4, 1, "A40000010402A200000219012C0301", "\"room\":0"},
    {5, 0, "A40000010502A200010A010300", "\"state\":1"},
    {6, 0, "A40000010602A200010A000300", "\"state\":0"},
    {7, 0, "A40000010702A200020A010300", "\"state\":1"},
    {8, 0, "A40000010802A200010518FD0300", "\"temperature\":25.3"},
    {9, 0, "A40000010902A2000106183C0300", "\"humidity\":60"},
    {10, 3, "A40000010A02A4000307182A08F509F40303", "\"alarm\":true"},
    {11, 3, "A40000010B02A40003071904B008F509F40303", "\"value\":1200"},
    {12, 2, "A40000010C02A100020302", "\"room\":2"},
    {13, 0, "A40000010D02A200010118470300", "\"room\":1"},
    {14, 0, "A40000010E02A103020300", "\"slot\":2"},
    {15, 1, "A40000010F02A303020D1A6933C3400E1901E00301",
     "\"planned_time\":"},
    {16, 1, "A40000011002A20302110C0301", "\"bat\":12"},
    {17, 0, "A40000011102A103020300", "\"slot\":2"},
    {18, 3, "A40000011202A100000303", "\"room\":0"},
    {19, 0,
     "A40000011302A218184E246F28ABCDEF00000003000000801819010300",
     "\"cancel_reason\":1"},
    {20, 0, "A40000011402A103020300", "\"slot\":2"},
    {21, 0, "A40000011502A103020300", "\"slot\":2"},
    {22, 1, "A40000011602A1110F0301", "\"bat\":15"},
    {23, 2, "A40000011702A100010302", "\"room\":1"},
    {24, 0, "A300000118180300", "\"data\":{}"},
    {25, 1, "A300000118190301", "\"data\":{}"},
    {26, 0, "A4000001181A02A410001118551238401318660300",
     "\"bat\":85"},
    {27, 0, "A4000001181B02A4144600070000002A1500160017010300",
     "\"correlation\":\"00070000002a\""},
    {28, 1, "A4000001181C02A2030204020301", "\"mode\":2"},
    {29, 0, "A4000001181D02A200010B18500300", "\"bri\":80"},
};

static size_t translate(const uint8_t *cbor, size_t len, uint8_t event,
                        uint8_t level, int64_t command_id,
                        unsigned *skipped, char *out, size_t cap)
{
    struct ajp1_gateway_event ev;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.node_id, NODE, 6);
    ev.device_type = 0;
    ev.event = event;
    ev.level = level;
    ev.boot = 3;
    ev.seq = 128;
    ev.cbor = cbor;
    ev.cbor_len = len;
    struct ajp1_mqtt_event_in in = {&ev, 0, 1797095128u, command_id,
                                    skipped};
    return ajp1_mqtt_event_json(&in, out, cap);
}

static void test_event_translate(void)
{
    g_group = "[MQTT-EVENT]";
    printf("%s CBOR 事件->JSON（§8.3 三十例/必填/整数形态）\n",
           g_group);
    char json[AJP1_MQTT_EVENT_JSON_MAX];
    for (int i = 0; i < 30; i++) {
        uint8_t cbor[64];
        size_t len = unhex(SPEC_EVENTS[i].cbor_hex, cbor);
        size_t n = translate(cbor, len, SPEC_EVENTS[i].event,
                             SPEC_EVENTS[i].level, -1, NULL, json,
                             sizeof(json));
        char name_frag[64];
        snprintf(name_frag, sizeof(name_frag), "\"name\":\"%s\"",
                 ajp1_mqtt_event_name(SPEC_EVENTS[i].event));
        char lvl_frag[24];
        snprintf(lvl_frag, sizeof(lvl_frag), "\"level\":%u",
                 SPEC_EVENTS[i].level);
        bool ok = n > 0 && n == strlen(json) &&
                  contains(json, "\"v\":1") &&
                  contains(json, "\"node_id\":\"246f28abcdef\"") &&
                  contains(json, "\"key_epoch\":0") &&
                  contains(json, "\"boot\":3") &&
                  contains(json, "\"seq\":128") &&
                  contains(json, name_frag) &&
                  contains(json, lvl_frag) &&
                  contains(json, "\"ts\":1797095128") &&
                  contains(json, "\"type\":0") &&
                  contains(json, SPEC_EVENTS[i].must_contain);
        if (!ok)
            printf("  event %u json: %s\n", SPEC_EVENTS[i].event,
                   n ? json : "(fail)");
        char label[48];
        snprintf(label, sizeof(label), "事件 %u %s 翻译",
                 SPEC_EVENTS[i].event,
                 ajp1_mqtt_event_name(SPEC_EVENTS[i].event));
        check(ok, label);
    }

    /* cancel 的 data.event_id 对象形态 */
    uint8_t cbor[64];
    size_t len = unhex(SPEC_EVENTS[19].cbor_hex, cbor);
    translate(cbor, len, 19, 0, -1, NULL, json, sizeof(json));
    check(contains(json, "\"event_id\":{\"node_id\":\"246f28abcdef\""
                         ",\"key_epoch\":0,\"boot\":3,\"seq\":128}"),
          "cancel data.event_id 对象");
    /* heartbeat: bat 进 cap.battery，rssi/fw/err 进 data */
    len = unhex(SPEC_EVENTS[26].cbor_hex, cbor);
    translate(cbor, len, 26, 0, -1, NULL, json, sizeof(json));
    check(contains(json, "\"cap\":{\"battery\":85}") &&
              contains(json, "\"rssi\":-65") &&
              contains(json, "\"fw\":102") &&
              contains(json, "\"err\":0"),
          "heartbeat cap.battery/rssi/fw/err");
    /* command_result 注入 command_id */
    len = unhex(SPEC_EVENTS[27].cbor_hex, cbor);
    translate(cbor, len, 27, 0, 4242, NULL, json, sizeof(json));
    check(contains(json, "\"command_id\":4242") &&
              contains(json, "\"status\":0") &&
              contains(json, "\"error_code\":0") &&
              contains(json, "\"reported_state\":1"),
          "command_result 注入 command_id");
    /* seq 上限整数形态（无浮点/科学计数） */
    {
        struct ajp1_gateway_event ev;
        memset(&ev, 0, sizeof(ev));
        memcpy(ev.node_id, NODE, 6);
        ev.event = 24;
        ev.seq = 4294967295u;
        ev.cbor = cbor;
        len = unhex(SPEC_EVENTS[24].cbor_hex, cbor);
        ev.cbor_len = len;
        struct ajp1_mqtt_event_in in = {&ev, 65535, 0, -1, NULL};
        size_t n = ajp1_mqtt_event_json(&in, json, sizeof(json));
        check(n > 0 && contains(json, "\"seq\":4294967295") &&
                  contains(json, "\"key_epoch\":65535") &&
                  !contains(json, "\"ts\""),
              "seq/key_epoch 上限整数、ts=0 省略");
    }
}

static void test_event_reject(void)
{
    g_group = "[MQTT-EVENT-REJECT]";
    printf("%s 必填缺失/类型错拒绝、非法可选字段跳过\n", g_group);
    char json[AJP1_MQTT_EVENT_JSON_MAX];
    uint8_t buf[128];
    struct ajp1_cbor_writer w;

    /* fall_confirmed 缺 conf 必填键 */
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 3);
    size_t len = ajp1_cbor_writer_finish(&w);
    check(translate(buf, len, 3, 3, -1, NULL, json, sizeof(json)) == 0,
          "必填 conf 缺失拒绝");

    /* room 类型错（text）必填字段非法整条拒绝 */
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_text(&w, "bedroom", 7);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    len = ajp1_cbor_writer_finish(&w);
    check(translate(buf, len, 0, 0, -1, NULL, json, sizeof(json)) == 0,
          "必填 room 类型错拒绝");

    /* room 越界 5 拒绝（后端 room 只收 0-4） */
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 5);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    len = ajp1_cbor_writer_finish(&w);
    check(translate(buf, len, 0, 0, -1, NULL, json, sizeof(json)) == 0,
          "room 越界拒绝");

    /* heartbeat 带非法可选 rssi=5、未知键 99、已删除键 12：
     * 跳过计数 3，bat 正常翻译 */
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 26);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 12); ajp1_cbor_put_uint(&w, 50);
    ajp1_cbor_put_uint(&w, 17); ajp1_cbor_put_uint(&w, 85);
    ajp1_cbor_put_uint(&w, 18); ajp1_cbor_put_uint(&w, 5);
    ajp1_cbor_put_uint(&w, 99); ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    len = ajp1_cbor_writer_finish(&w);
    unsigned skipped = 0;
    struct ajp1_gateway_event ev;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.node_id, NODE, 6);
    ev.device_type = 3;
    ev.event = 26;
    ev.cbor = buf;
    ev.cbor_len = len;
    struct ajp1_mqtt_event_in in = {&ev, 0, 1797095128u, -1, &skipped};
    size_t n = ajp1_mqtt_event_json(&in, json, sizeof(json));
    check(n > 0 && skipped == 3 && contains(json, "\"bat\":85") &&
              !contains(json, "rssi"),
          "非法可选/未知/已删除键跳过计数");

    /* temperature 负定点 -5 -> -0.5 */
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 8);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 2);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, 5); ajp1_cbor_put_int(&w, -5);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    len = ajp1_cbor_writer_finish(&w);
    ev.event = 8;
    ev.cbor_len = len;
    n = ajp1_mqtt_event_json(&in, json, sizeof(json));
    check(n > 0 && contains(json, "\"temperature\":-0.5"),
          "temperature 负定点渲染");

    /* cap map 能力位进 cap，battery 布尔不冒充电量 */
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 24);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 4);
    ajp1_cbor_put_map_hdr(&w, 5);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 2); ajp1_cbor_put_bool(&w, false);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 4); ajp1_cbor_put_uint(&w, 1);
    len = ajp1_cbor_writer_finish(&w);
    ev.device_type = 0;
    ev.event = 24;
    ev.cbor_len = len;
    n = ajp1_mqtt_event_json(&in, json, sizeof(json));
    check(n > 0 && contains(json, "\"ble\":true") &&
              contains(json, "\"local_alarm\":true") &&
              contains(json, "\"schema_version\":1") &&
              !contains(json, "\"battery\""),
          "cap 能力位、battery 布尔不进 JSON");
}

/* ---------------- 网关事件/合成 27/快照 ---------------- */

static void test_gen_and_snapshot(void)
{
    g_group = "[MQTT-GEN]";
    printf("%s 网关事件30/31/32、合成27、status/devices 快照\n",
           g_group);
    char json[4096];
    size_t n = ajp1_mqtt_gen30_json(NODE, "246f28abcdef",
                                    "local_delete", 1797095128u,
                                    json, sizeof(json));
    check(n > 0 && contains(json, "\"event\":30") &&
              contains(json, "\"node_id\":\"246f28abcdef\"") &&
              contains(json, "\"serial\":\"246f28abcdef\"") &&
              contains(json, "\"reason\":\"local_delete\""),
          "gen30 必填字段");
    n = ajp1_mqtt_gen31_json(NODE, 2, 1797096000u, true,
                             1797095128u, json, sizeof(json));
    check(n > 0 && contains(json, "\"event\":31") &&
              contains(json, "\"level\":1") &&
              contains(json, "\"link_mac\":\"246f28abcdef\"") &&
              contains(json, "\"level\":2") &&
              contains(json, "\"until\":1797096000") &&
              contains(json, "\"locked\":true"),
          "gen31 顶层 level=1、data.level=配对级别");
    check(ajp1_mqtt_gen31_json(NODE, 0, 1, true, 1, json,
                               sizeof(json)) == 0,
          "gen31 配对级别越界拒绝");
    n = ajp1_mqtt_gen32_json(NODE, 2, 1, 1797095128u, json,
                             sizeof(json));
    check(n > 0 && contains(json, "\"event\":32") &&
              contains(json, "\"observed_boot\":2"),
          "gen32 observed_boot");

    const uint8_t corr[6] = {0, 7, 0, 0, 0, 42};
    struct ajp1_mqtt_result_in rin;
    memset(&rin, 0, sizeof(rin));
    memcpy(rin.node_id, NODE, 6);
    rin.key_epoch = 1;
    rin.boot = 5;
    rin.command_id = 123;
    rin.correlation = corr;
    rin.status = 2;
    rin.error_code = 0x0D;
    rin.device_type = 1;
    rin.ts = 1797095128u;
    n = ajp1_mqtt_result_json(&rin, json, sizeof(json));
    /* seq = 0x80000000|123 = 2147483771 */
    check(n > 0 && contains(json, "\"seq\":2147483771") &&
              contains(json, "\"correlation\":\"00070000002a\"") &&
              contains(json, "\"status\":2") &&
              contains(json, "\"error_code\":13") &&
              contains(json, "\"command_id\":123") &&
              contains(json, "\"type\":1"),
          "合成27 seq 高位隔离+command_id");
    rin.device_type = 0xFF;
    rin.correlation = NULL;
    n = ajp1_mqtt_result_json(&rin, json, sizeof(json));
    check(n > 0 && !contains(json, "\"type\"") &&
              contains(json, "\"correlation\":\"000000000000\""),
          "合成27 未知类型省略 type、全零 correlation");

    struct ajp1_gateway gw;
    memset(&gw, 0, sizeof(gw));
    gw.stat.rx_total = 10;
    gw.stat.rx_event_ok = 8;
    struct ajp1_mqtt_status_in sin = {true, "1.2.3", 2, 5, 3600,
                                      &gw};
    n = ajp1_mqtt_status_json(&sin, json, sizeof(json));
    check(n > 0 && contains(json, "\"online\":true") &&
              contains(json, "\"fw\":\"1.2.3\"") &&
              contains(json, "\"device_count\":2") &&
              contains(json, "\"queue_depth\":5") &&
              contains(json, "\"rx_event_ok\":8"),
          "hub/status online+caps+stat");
    sin.online = false;
    n = ajp1_mqtt_status_json(&sin, json, sizeof(json));
    check(n > 0 && contains(json, "\"online\":false"),
          "hub/status 显式离线");

    struct ajp1_registry reg;
    ajp1_registry_init(&reg);
    struct ajp1_device_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.used = true;
    memcpy(rec.node_id, NODE, 6);
    rec.device_type = 4;
    rec.key_epoch = 2;
    rec.pair_level = 2;
    rec.caps.battery = true;
    rec.caps.local_alarm = true;
    rec.caps.schema_version = 1;
    rec.online = true;
    ajp1_registry_upsert(&reg, &rec);
    int16_t battery[AJP1_REGISTRY_MAX_DEVICES];
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++)
        battery[i] = -1;
    /* upsert 落在哪个槽不确定，逐槽给同一电量验证出现即可 */
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++)
        if (reg.devices[i].used)
            battery[i] = 87;
    n = ajp1_mqtt_devices_json(&reg, battery, json, sizeof(json));
    check(n > 0 && contains(json, "\"node_id\":\"246f28abcdef\"") &&
              contains(json, "\"device_type\":4") &&
              contains(json, "\"pairing_level\":2") &&
              contains(json, "\"key_epoch\":2") &&
              contains(json, "\"battery\":87") &&
              contains(json, "\"online\":true") &&
              !contains(json, "\"room\"") &&
              !contains(json, "\"name\""),
          "hub/devices 全量快照字段（device_type 非 type）");
    /* 空注册表快照 = 空数组（权威对账会吊销全部已知设备，
     * 调用方只在注册表真空时才发） */
    ajp1_registry_init(&reg);
    n = ajp1_mqtt_devices_json(&reg, NULL, json, sizeof(json));
    check(n > 0 && strcmp(json, "{\"v\":1,\"devices\":[]}") == 0,
          "空快照形态");
}

/* ---------------- 命令翻译 ---------------- */

static bool cbor_map_int(const uint8_t *buf, size_t len, int64_t key,
                         int64_t *out)
{
    struct ajp1_cbor_node nodes[48];
    size_t used = 0;
    if (ajp1_cbor_decode(buf, len, nodes, 48, &used) != AJP1_OK)
        return false;
    long v = ajp1_cbor_map_get(nodes, 0, key);
    if (v < 0 || nodes[v].type != AJP1_CBOR_UINT)
        return false;
    *out = nodes[v].i;
    return true;
}

static enum ajp1_mqtt_cmd_verdict translate_cmd(const char *json,
                                                uint32_t now,
                                                struct ajp1_mqtt_cmd_out *out)
{
    return ajp1_mqtt_command_translate(json, strlen(json), now, out);
}

static void test_command(void)
{
    g_group = "[MQTT-CMD]";
    printf("%s 命令 JSON->CBOR/过期/未知/去重\n", g_group);
    struct ajp1_mqtt_cmd_out out;
    int64_t v;

    check(translate_cmd("{\"v\":1,\"command_id\":123,\"command\":64,"
                        "\"name\":\"light_set\",\"data\":{\"state\":1,"
                        "\"bri\":80},\"expires_at\":1797095428}",
                        1797095128u, &out) == AJP1_MQTT_CMD_EXECUTE &&
              out.cmd_event == 0x40 && out.command_id == 123 &&
              out.ttl_ms == 300000 &&
              cbor_map_int(out.data_cbor, out.data_len, 10, &v) &&
              v == 1 &&
              cbor_map_int(out.data_cbor, out.data_len, 11, &v) &&
              v == 80,
          "light_set 翻译+ttl 推导");
    check(translate_cmd("{\"v\":1,\"command_id\":124,\"command\":64,"
                        "\"data\":{\"state\":1,\"bri\":200},"
                        "\"expires_at\":null}",
                        1797095128u, &out) == AJP1_MQTT_CMD_EXECUTE &&
              cbor_map_int(out.data_cbor, out.data_len, 11, &v) &&
              v == 100,
          "bri=200 钳到线级上限 100");
    check(translate_cmd("{\"v\":1,\"command_id\":125,\"command\":65,"
                        "\"data\":{\"slot\":2,\"mode\":2}}",
                        0, &out) == AJP1_MQTT_CMD_EXECUTE &&
              out.cmd_event == 0x41 && out.level == 1 &&
              cbor_map_int(out.data_cbor, out.data_len, 3, &v) &&
              v == 2 &&
              cbor_map_int(out.data_cbor, out.data_len, 4, &v) &&
              v == 2,
          "remind 翻译");
    check(translate_cmd("{\"v\":1,\"command_id\":126,\"command\":66,"
                        "\"data\":null}",
                        0, &out) == AJP1_MQTT_CMD_EXECUTE &&
              out.data_len == 0,
          "sos_confirm 无 data");
    check(translate_cmd("{\"v\":1,\"command_id\":127,\"command\":68}",
                        0, &out) == AJP1_MQTT_CMD_EXECUTE &&
              out.data_len == 0,
          "device_query 无 data");
    check(translate_cmd(
              "{\"v\":1,\"command_id\":128,\"command\":67,\"data\":"
              "{\"event_id\":\"246f28abcdef0000000300000080\","
              "\"cancel_reason\":1}}",
              0, &out) == AJP1_MQTT_CMD_EXECUTE &&
              out.cmd_event == 0x43,
          "cancel hex event_id");
    check(translate_cmd(
              "{\"v\":1,\"command_id\":129,\"command\":67,\"data\":"
              "{\"event_id\":{\"node_id\":\"246f28abcdef\","
              "\"key_epoch\":0,\"boot\":3,\"seq\":128},"
              "\"cancel_reason\":2}}",
              0, &out) == AJP1_MQTT_CMD_EXECUTE,
          "cancel 对象 event_id");
    check(translate_cmd("{\"v\":1,\"command_id\":130,\"command\":70,"
                        "\"data\":{\"state\":0}}",
                        0, &out) == AJP1_MQTT_CMD_EXECUTE &&
              out.cmd_event == 0x46,
          "switch_set 翻译");

    check(translate_cmd("{\"v\":1,\"command_id\":131,\"command\":64,"
                        "\"data\":{\"state\":1},"
                        "\"expires_at\":1797095000}",
                        1797095128u, &out) == AJP1_MQTT_CMD_EXPIRED &&
              out.error_code == 0x0D,
          "过期不执行");
    check(translate_cmd("{\"v\":1,\"command_id\":132,\"command\":99,"
                        "\"data\":{}}",
                        0, &out) == AJP1_MQTT_CMD_REJECT &&
              out.command_id == 132,
          "未知命令号拒绝（可回执）");
    check(translate_cmd("{\"v\":1,\"command_id\":133,\"command\":69,"
                        "\"data\":{}}",
                        0, &out) == AJP1_MQTT_CMD_EXECUTE &&
              out.cmd_event == 0x45 && out.data_len == 0 &&
              out.level == 0,
          "rekey 69 翻译为 0x45 无 data");
    check(translate_cmd("{\"v\":1,\"command_id\":134,\"command\":64,"
                        "\"name\":\"switch_set\","
                        "\"data\":{\"state\":1}}",
                        0, &out) == AJP1_MQTT_CMD_REJECT,
          "name 与命令号不一致拒绝");
    check(translate_cmd("{\"v\":1,\"command_id\":135,\"command\":64,"
                        "\"data\":{\"bri\":80}}",
                        0, &out) == AJP1_MQTT_CMD_REJECT,
          "light_set 缺 state 拒绝");
    check(translate_cmd("{\"v\":1,\"command_id\":136,\"command\":64,"
                        "\"data\":{\"state\":1.0}}",
                        0, &out) == AJP1_MQTT_CMD_REJECT,
          "state 浮点冒充整数拒绝");
    check(translate_cmd("{\"v\":1,\"command_id\":137,\"command\":70,"
                        "\"data\":{\"state\":true}}",
                        0, &out) == AJP1_MQTT_CMD_REJECT,
          "state 布尔冒充整数拒绝");
    check(translate_cmd("{\"v\":1,\"command\":64,\"data\":{}}", 0,
                        &out) == AJP1_MQTT_CMD_UNPARSEABLE,
          "无 command_id 不可回执");
    check(translate_cmd("{\"v\":1,\"command_id\":138,", 0, &out) ==
              AJP1_MQTT_CMD_UNPARSEABLE,
          "截断 JSON 不可回执");
    check(translate_cmd("{\"v\":1,\"command_id\":139,\"command\":66}"
                        "garbage",
                        0, &out) == AJP1_MQTT_CMD_UNPARSEABLE,
          "尾随垃圾拒绝");
    check(translate_cmd("{\"v\":2,\"command_id\":140,\"command\":66}",
                        0, &out) == AJP1_MQTT_CMD_REJECT,
          "v!=1 拒绝");

    struct ajp1_mqtt_cmd_dedup dedup;
    ajp1_mqtt_cmd_dedup_init(&dedup);
    check(!ajp1_mqtt_cmd_dedup_seen_or_add(&dedup, 100) &&
              ajp1_mqtt_cmd_dedup_seen_or_add(&dedup, 100) &&
              !ajp1_mqtt_cmd_dedup_seen_or_add(&dedup, 101),
          "command_id 去重");
    for (int64_t i = 0; i < 70; i++)
        ajp1_mqtt_cmd_dedup_seen_or_add(&dedup, 1000 + i);
    check(ajp1_mqtt_cmd_dedup_seen_or_add(&dedup, 1069) &&
              !ajp1_mqtt_cmd_dedup_seen_or_add(&dedup, 100),
          "去重表环形淘汰最旧（容量64）");
}

/* ---------------- 离线队列 ---------------- */

static void test_queue(void)
{
    g_group = "[MQTT-QUEUE]";
    printf("%s 离线队列满策略/L3优先/补发顺序/序列化\n", g_group);
    static struct ajp1_mqtt_queue q;
    ajp1_mqtt_queue_init(&q);
    char payload[64];

    for (int i = 0; i < 5; i++) {
        snprintf(payload, sizeof(payload), "{\"n\":%d}", i);
        check(ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT,
                                   NODE, 0, payload,
                                   strlen(payload), NULL) >= 0,
              "入队");
    }
    /* L3 插队补发优先，其余 FIFO */
    ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT, NODE, 3,
                         "{\"fall\":1}", 10, NULL);
    const struct ajp1_mqtt_queue_entry *next =
        ajp1_mqtt_queue_next(&q, UINT32_MAX);
    check(next != NULL && next->level == 3, "L3 补发优先");
    uint32_t fall_seq = next->seq_no;
    next = ajp1_mqtt_queue_next(&q, fall_seq);
    check(next != NULL && strcmp(next->payload, "{\"n\":0}") == 0,
          "在途跳过、其余 FIFO");
    check(ajp1_mqtt_queue_remove(&q, fall_seq) >= 0 &&
              ajp1_mqtt_queue_count(&q) == 5,
          "PUBACK 后删除");
    check(ajp1_mqtt_queue_remove(&q, 99999) == -1, "删不存在条目");

    /* 序列化往返 + CRC 篡改拒绝 */
    next = ajp1_mqtt_queue_next(&q, UINT32_MAX);
    uint8_t blob[AJP1_MQTT_ENTRY_BLOB_MAX];
    size_t blen = ajp1_mqtt_entry_serialize(next, blob, sizeof(blob));
    struct ajp1_mqtt_queue_entry restored;
    check(blen > 0 &&
              ajp1_mqtt_entry_deserialize(&restored, blob, blen) &&
              restored.seq_no == next->seq_no &&
              strcmp(restored.payload, next->payload) == 0,
          "条目序列化往返");
    blob[20] ^= 0xFF;
    check(!ajp1_mqtt_entry_deserialize(&restored, blob, blen),
          "CRC 篡改拒绝");

    /* 满策略：64 条 L0，L3 入队淘汰最旧 L0 */
    ajp1_mqtt_queue_init(&q);
    for (unsigned i = 0; i < AJP1_MQTT_QUEUE_CAP; i++) {
        snprintf(payload, sizeof(payload), "{\"n\":%u}", i);
        ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT, NODE,
                             0, payload, strlen(payload), NULL);
    }
    bool evicted = false;
    int slot = ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT,
                                    NODE, 3, "{\"fall\":1}", 10,
                                    &evicted);
    check(slot >= 0 && evicted &&
              ajp1_mqtt_queue_count(&q) == AJP1_MQTT_QUEUE_CAP &&
              q.stat_evicted == 1,
          "满时 L3 淘汰最旧非 L3");
    next = ajp1_mqtt_queue_next(&q, UINT32_MAX);
    check(next != NULL && next->level == 3, "淘汰后 L3 在队首补发");
    /* 淘汰掉的是 n=0，次旧 n=1 成为 FIFO 首 */
    ajp1_mqtt_queue_remove(&q, next->seq_no);
    next = ajp1_mqtt_queue_next(&q, UINT32_MAX);
    check(next != NULL && strcmp(next->payload, "{\"n\":1}") == 0,
          "被淘汰的是最旧条目");

    /* 全 L2 时 L0 不能淘汰（心跳不挤告警），L2 可淘汰最旧 L2 */
    ajp1_mqtt_queue_init(&q);
    for (unsigned i = 0; i < AJP1_MQTT_QUEUE_CAP; i++)
        ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT, NODE,
                             2, "{\"a\":1}", 7, NULL);
    check(ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT,
                               NODE, 0, "{\"hb\":1}", 8, NULL) == -1,
          "L0 不能淘汰 L2");
    check(ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT,
                               NODE, 2, "{\"a\":2}", 7, &evicted) >=
                  0 &&
              evicted,
          "L2 淘汰最旧 L2");

    /* 全 L3 时任何入队都拒绝，L3 永不淘汰 */
    ajp1_mqtt_queue_init(&q);
    for (unsigned i = 0; i < AJP1_MQTT_QUEUE_CAP; i++)
        ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT, NODE,
                             3, "{\"fall\":1}", 10, NULL);
    check(ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT,
                               NODE, 3, "{\"fall\":2}", 10,
                               NULL) == -1 &&
              ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_DEVICE_EVENT,
                                   NODE, 0, "{\"hb\":1}", 8,
                                   NULL) == -1 &&
              ajp1_mqtt_queue_count(&q) == AJP1_MQTT_QUEUE_CAP,
          "全 L3 时拒绝入队、L3 永不淘汰");

    /* 重启恢复：槽位恢复 + seq_no 续号 + 顺序保持 */
    static struct ajp1_mqtt_queue q2;
    ajp1_mqtt_queue_init(&q);
    ajp1_mqtt_queue_init(&q2);
    for (int i = 0; i < 3; i++) {
        snprintf(payload, sizeof(payload), "{\"n\":%d}", i);
        int s = ajp1_mqtt_queue_push(&q, AJP1_MQTT_TOPIC_HUB_EVENT,
                                     NODE, 1, payload,
                                     strlen(payload), NULL);
        blen = ajp1_mqtt_entry_serialize(&q.entries[s], blob,
                                         sizeof(blob));
        check(ajp1_mqtt_entry_deserialize(&restored, blob, blen) &&
                  ajp1_mqtt_queue_restore(&q2, (unsigned)s,
                                          &restored),
              "重启恢复条目");
    }
    ajp1_mqtt_queue_push(&q2, AJP1_MQTT_TOPIC_HUB_EVENT, NODE, 1,
                         "{\"n\":3}", 7, NULL);
    next = ajp1_mqtt_queue_next(&q2, UINT32_MAX);
    check(next != NULL && strcmp(next->payload, "{\"n\":0}") == 0 &&
              ajp1_mqtt_queue_count(&q2) == 4,
          "恢复后顺序与续号");
    /* payload 超限拒绝 */
    static char big[AJP1_MQTT_EVENT_JSON_MAX + 1];
    memset(big, 'x', sizeof(big));
    check(ajp1_mqtt_queue_push(&q2, AJP1_MQTT_TOPIC_DEVICE_EVENT,
                               NODE, 0, big, sizeof(big),
                               NULL) == -1,
          "payload 超 512 拒绝");
}

static void test_pacer(void)
{
    g_group = "[MQTT-PACE]";
    printf("%s 补发节流恒速（后端 10条/秒硬约束）\n", g_group);
    struct ajp1_mqtt_pacer p;
    ajp1_mqtt_pacer_init(&p);
    check(ajp1_mqtt_pacer_can_send(&p, 1000), "首条立即放行");
    ajp1_mqtt_pacer_mark_sent(&p, 1000);
    check(!ajp1_mqtt_pacer_can_send(&p, 1109) &&
              ajp1_mqtt_pacer_can_send(&p, 1110) &&
              ajp1_mqtt_pacer_wait_ms(&p, 1050) == 60,
          "110ms 间隔");
    /* 连续发送 20 条：任意 1 秒窗内 <=10 条 */
    uint64_t t = 1000;
    unsigned in_window = 0;
    for (int i = 0; i < 20; i++) {
        t += ajp1_mqtt_pacer_wait_ms(&p, t);
        if (t < 2000)
            in_window++;
        ajp1_mqtt_pacer_mark_sent(&p, t);
    }
    check(in_window <= 10, "1 秒窗内不超过 10 条");
    /* 长空闲后不攒突发额度 */
    ajp1_mqtt_pacer_mark_sent(&p, 100000);
    check(!ajp1_mqtt_pacer_can_send(&p, 100050) &&
              ajp1_mqtt_pacer_can_send(&p, 100110),
          "空闲后仍恒速、无突发");
}

/* ---------------- 连接安全决策（强制 TLS） ---------------- */

static enum ajp1_mqtt_conn_decision decide(const char *host, int port,
                                           int tls_flag, bool allow,
                                           bool insecure)
{
    struct ajp1_mqtt_conn_in in = {host, port, tls_flag, allow,
                                   insecure};
    return ajp1_mqtt_conn_decide(&in);
}

static void test_conn_decision(void)
{
    g_group = "[MQTT-TLS]";
    printf("%s 连接安全决策/endpoint 解析（显式 tls 标志，不按端口推断）\n",
           g_group);
    /* tls=true：任意端口都 TLS（8883 不是判据） */
    check(decide("mqtt.example.com", 8883, AJP1_MQTT_TLS_TRUE,
                 false, false) == AJP1_MQTT_CONN_TLS,
          "tls=true 8883 走 TLS");
    check(decide("mqtt.example.com", 8443, AJP1_MQTT_TLS_TRUE,
                 false, false) == AJP1_MQTT_CONN_TLS,
          "tls=true 非 8883 端口仍走 TLS");
    check(decide("mqtt.example.com", 1883, AJP1_MQTT_TLS_TRUE,
                 false, false) == AJP1_MQTT_CONN_TLS,
          "tls=true 1883 也走 TLS（不由端口推断）");
    /* tls=false / 缺失：默认拒绝明文（安全默认，旧 NVS 无标志） */
    check(decide("mqtt.example.com", 1883, AJP1_MQTT_TLS_FALSE,
                 false, false) == AJP1_MQTT_CONN_REFUSE_PLAINTEXT,
          "tls=false 未放行拒绝明文");
    check(decide("mqtt.example.com", 8883, AJP1_MQTT_TLS_FALSE,
                 false, false) == AJP1_MQTT_CONN_REFUSE_PLAINTEXT,
          "tls=false 即使 8883 也拒绝（不由端口推断）");
    check(decide("mqtt.example.com", 1883, AJP1_MQTT_TLS_MISSING,
                 false, false) == AJP1_MQTT_CONN_REFUSE_PLAINTEXT,
          "无 tls 标志（旧 NVS）拒绝明文");
    /* 编译期放行：仅此路径允许明文 */
    check(decide("127.0.0.1", 1883, AJP1_MQTT_TLS_FALSE,
                 true, false) == AJP1_MQTT_CONN_PLAINTEXT,
          "放行开关开 + tls=false 允许明文");
    check(decide("127.0.0.1", 1883, AJP1_MQTT_TLS_MISSING,
                 true, false) == AJP1_MQTT_CONN_PLAINTEXT,
          "放行开关开 + 无标志允许明文");
    check(decide("mqtt.example.com", 8883, AJP1_MQTT_TLS_TRUE,
                 true, false) == AJP1_MQTT_CONN_TLS,
          "放行开关开也不降级 tls=true");
    /* OTA 段要求关校验：一律忽略，决策不变 */
    check(decide("mqtt.example.com", 8883, AJP1_MQTT_TLS_TRUE,
                 false, true) == AJP1_MQTT_CONN_TLS,
          "insecure 字段忽略（仍 TLS+校验）");
    check(decide("mqtt.example.com", 1883, AJP1_MQTT_TLS_FALSE,
                 false, true) == AJP1_MQTT_CONN_REFUSE_PLAINTEXT,
          "insecure 字段不能换来明文放行");
    /* 畸形配置 fail-closed */
    check(decide("mqtt.example.com", 8883, 2, false, false) ==
              AJP1_MQTT_CONN_REFUSE_INVALID,
          "tls 标志=2 畸形拒绝");
    check(decide("mqtt.example.com", 8883, -2, true, false) ==
              AJP1_MQTT_CONN_REFUSE_INVALID,
          "tls 标志=-2 畸形拒绝（放行开关也不救）");
    check(decide(NULL, 8883, AJP1_MQTT_TLS_TRUE, false, false) ==
              AJP1_MQTT_CONN_REFUSE_INVALID,
          "host=NULL 拒绝");
    check(decide("", 8883, AJP1_MQTT_TLS_TRUE, false, false) ==
              AJP1_MQTT_CONN_REFUSE_INVALID,
          "host 空串拒绝");
    check(decide("mqtt.example.com", 0, AJP1_MQTT_TLS_TRUE,
                 false, false) == AJP1_MQTT_CONN_REFUSE_INVALID,
          "port=0 拒绝");
    check(decide("mqtt.example.com", 65536, AJP1_MQTT_TLS_TRUE,
                 false, false) == AJP1_MQTT_CONN_REFUSE_INVALID,
          "port=65536 拒绝");
    check(ajp1_mqtt_conn_decide(NULL) ==
              AJP1_MQTT_CONN_REFUSE_INVALID,
          "in=NULL 拒绝");

    /* endpoint 兜底解析 */
    char host[96];
    int port = 0;
    check(ajp1_mqtt_parse_endpoint("mqtt.example.com:8883", host,
                                   sizeof(host), &port) &&
              strcmp(host, "mqtt.example.com") == 0 && port == 8883,
          "endpoint 域名:8883 解析");
    check(ajp1_mqtt_parse_endpoint("192.168.1.10:1883", host,
                                   sizeof(host), &port) &&
              strcmp(host, "192.168.1.10") == 0 && port == 1883,
          "endpoint IPv4:1883 解析");
    check(!ajp1_mqtt_parse_endpoint("mqtt.example.com", host,
                                    sizeof(host), &port),
          "endpoint 无冒号拒绝");
    check(!ajp1_mqtt_parse_endpoint(":8883", host, sizeof(host),
                                    &port),
          "endpoint 空 host 拒绝");
    check(!ajp1_mqtt_parse_endpoint("mqtt.example.com:", host,
                                    sizeof(host), &port),
          "endpoint 空端口拒绝");
    check(!ajp1_mqtt_parse_endpoint("mqtt.example.com:8883x", host,
                                    sizeof(host), &port),
          "endpoint 端口带字母拒绝（不许 atoi 猜）");
    check(!ajp1_mqtt_parse_endpoint("mqtt.example.com:0", host,
                                    sizeof(host), &port),
          "endpoint 端口 0 拒绝");
    check(!ajp1_mqtt_parse_endpoint("mqtt.example.com:65536", host,
                                    sizeof(host), &port),
          "endpoint 端口越界拒绝");
    check(!ajp1_mqtt_parse_endpoint("mqtt.example.com:99999999999",
                                    host, sizeof(host), &port),
          "endpoint 端口超长数字拒绝（不溢出）");
    char tiny[8];
    check(!ajp1_mqtt_parse_endpoint("mqtt.example.com:8883", tiny,
                                    sizeof(tiny), &port),
          "endpoint host 缓冲不足拒绝");
    check(!ajp1_mqtt_parse_endpoint(NULL, host, sizeof(host), &port),
          "endpoint NULL 拒绝");
}

/* ---------------- 去重持久化 + L3 本地告警（#21/#22） ---------------- */

static void test_dedup_persist(void)
{
    g_group = "[MQTT-DEDUP-PERSIST]";
    printf("%s 去重表序列化/重启恢复/过期清理/坏blob\n", g_group);

    struct ajp1_mqtt_cmd_dedup d;
    ajp1_mqtt_cmd_dedup_init(&d);
    ajp1_mqtt_cmd_dedup_add(&d, 5001, 2000003600u);
    ajp1_mqtt_cmd_dedup_add(&d, 5002, 2000003600u);
    ajp1_mqtt_cmd_dedup_add(&d, 5003, 1000u); /* 已过期条目 */
    uint8_t blob[AJP1_MQTT_CMD_DEDUP_BLOB_MAX];
    size_t len = ajp1_mqtt_cmd_dedup_serialize(&d, blob, sizeof(blob));
    check(len == 5 + 3 * 12 + 4, "去重 blob 长度");

    /* 重启模拟：新表从 blob 恢复，重投同一 id 被拒 */
    struct ajp1_mqtt_cmd_dedup d2;
    check(ajp1_mqtt_cmd_dedup_deserialize(&d2, blob, len) &&
              ajp1_mqtt_cmd_dedup_seen(&d2, 5001, 2000000000u) &&
              ajp1_mqtt_cmd_dedup_seen(&d2, 5002, 2000000000u) &&
              !ajp1_mqtt_cmd_dedup_seen(&d2, 5004, 2000000000u),
          "★ 重启恢复后重投 command_id 被拒");
    /* 过期清理：5003 过期被清，未过期保留；时钟不可信不清理 */
    check(!ajp1_mqtt_cmd_dedup_seen(&d2, 5003, 2000000000u) &&
              d2.count == 2,
          "过期条目清理回收容量");
    struct ajp1_mqtt_cmd_dedup d3;
    ajp1_mqtt_cmd_dedup_deserialize(&d3, blob, len);
    check(ajp1_mqtt_cmd_dedup_seen(&d3, 5003, 0) && d3.count == 3,
          "时钟不可信不清理（防误删放行重复）");
    /* 满表序列化往返：顺序与淘汰语义保持 */
    struct ajp1_mqtt_cmd_dedup full;
    ajp1_mqtt_cmd_dedup_init(&full);
    for (int64_t i = 0; i < 70; i++)
        ajp1_mqtt_cmd_dedup_add(&full, 6000 + i, 0);
    len = ajp1_mqtt_cmd_dedup_serialize(&full, blob, sizeof(blob));
    struct ajp1_mqtt_cmd_dedup full2;
    check(len == AJP1_MQTT_CMD_DEDUP_BLOB_MAX &&
              ajp1_mqtt_cmd_dedup_deserialize(&full2, blob, len) &&
              ajp1_mqtt_cmd_dedup_seen(&full2, 6069, 0) &&
              !ajp1_mqtt_cmd_dedup_seen(&full2, 6000, 0),
          "满表往返：最新保留、最旧已淘汰");
    ajp1_mqtt_cmd_dedup_add(&full2, 7000, 0);
    check(!ajp1_mqtt_cmd_dedup_seen(&full2, 6006, 0) &&
              ajp1_mqtt_cmd_dedup_seen(&full2, 7000, 0),
          "恢复后新增淘汰最旧（顺序语义保持）");
    /* 坏 blob：篡改/截断/错 magic 一律拒绝且空表 */
    blob[10] ^= 0xFF;
    struct ajp1_mqtt_cmd_dedup bad;
    check(!ajp1_mqtt_cmd_dedup_deserialize(&bad, blob, len) &&
              bad.count == 0,
          "篡改 blob CRC 拒绝");
    check(!ajp1_mqtt_cmd_dedup_deserialize(&bad, blob, len - 1),
          "截断 blob 拒绝");
    check(ajp1_mqtt_cmd_dedup_serialize(&full, blob, 8) == 0,
          "缓冲不足序列化返回 0");
}

static int g_alarm_raises, g_alarm_clears;
static void alarm_raise_cb(void *user,
                           const struct ajp1_local_alarm *a)
{
    (void)user;
    (void)a;
    g_alarm_raises++;
}
static void alarm_clear_cb(void *user)
{
    (void)user;
    g_alarm_clears++;
}

static void test_local_alarm(void)
{
    g_group = "[LOCAL-ALARM]";
    printf("%s L3 本地告警触发/云端cancel压制不了/本地确认解除\n",
           g_group);
    static const uint8_t node[6] = {0x24, 0x6f, 0x28, 0xab, 0xcd, 0xef};
    struct ajp1_local_alarm a;
    g_alarm_raises = g_alarm_clears = 0;
    ajp1_local_alarm_init(&a, alarm_raise_cb, alarm_clear_cb, NULL);

    check(!ajp1_local_alarm_on_event(&a, node, 3, 2, 1, 10) &&
              !a.active,
          "L2 跌倒不触发本地告警");
    check(!ajp1_local_alarm_on_event(&a, node, 19, 3, 1, 11) &&
              !a.active,
          "cancel 事件本身不触发");
    check(ajp1_local_alarm_on_event(&a, node, 3, 3, 1, 12) &&
              a.active && g_alarm_raises == 1,
          "★ L3 跌倒触发本地告警并回调鸣响");
    /* 云端 cancel/sos_confirm 压制不了 */
    check(ajp1_local_alarm_cloud_cancel(&a, 67) && a.active &&
              g_alarm_clears == 0,
          "★ 云端 cancel 后本地告警仍 active");
    check(ajp1_local_alarm_cloud_cancel(&a, 66) && a.active &&
              a.cloud_cancel_ignored == 2,
          "★ 云端 sos_confirm 后本地告警仍 active");
    check(ajp1_local_alarm_cloud_cancel(&a, 64) && a.active &&
              a.cloud_cancel_ignored == 2,
          "普通命令不计云端取消");
    /* 告警中再来 L3 SOS：更新事件并重触发，不叠加状态 */
    check(ajp1_local_alarm_on_event(&a, node, 18, 3, 1, 13) &&
              a.active && a.event_no == 18 && g_alarm_raises == 2,
          "告警中 L3 SOS 重触发");
    /* 非法来源不能解除；本地确认才解除 */
    check(!ajp1_local_alarm_local_confirm(
              &a, (enum ajp1_local_alarm_source)99) &&
              a.active,
          "非法确认来源不解除");
    check(ajp1_local_alarm_local_confirm(
              &a, AJP1_LOCAL_CONFIRM_BUTTON) &&
              !a.active && g_alarm_clears == 1,
          "本地按键确认解除并回调停鸣");
    check(!ajp1_local_alarm_local_confirm(
              &a, AJP1_LOCAL_CONFIRM_VOICE),
          "未告警时本地确认无操作");
    check(ajp1_local_alarm_on_event(&a, node, 10, 3, 1, 14) &&
              a.active,
          "L3 烟雾触发本地告警");
}

int main(void)
{
    test_topics();
    test_event_translate();
    test_event_reject();
    test_gen_and_snapshot();
    test_command();
    test_queue();
    test_pacer();
    test_conn_decision();
    test_dedup_persist();
    test_local_alarm();
    printf("AJP1 mqtt host test: 通过 %d 项，失败 %d 项\n", g_pass,
           g_fail);
    printf("结论：**%s**\n", g_fail == 0 ? "绿" : "红");
    return g_fail == 0 ? 0 : 1;
}
