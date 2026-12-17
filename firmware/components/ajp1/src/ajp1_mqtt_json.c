/*
 * AJP1 MQTT JSON 拼装（第③c期）：主题、设备事件 CBOR->JSON、
 * 网关事件 30/31/32、合成 command_result、hub/status、
 * hub/devices 快照。契约与选型理由见 ajp1_mqtt.h。
 *
 * CBOR data 键 -> JSON 字段名映射（线级 v0.4 §8.3 冻结表，
 * 与后端 registry.py EVENT_REQUIRED_FIELDS 逐事件核对）：
 *   0 room 整数0-4（任务书定版发整数，后端亦收字符串）
 *   1 conf 整数0-100（后端冒烟 payload 为 92 整数形态；
 *     §8.3 JSON 列示例 0.92 与之冲突，以后端实现为据）
 *   2 duration 整数秒   3 slot 1-16   4 mode 整数0-2
 *   5 temperature 十进制一位小数（CBOR 0.1°C 定点 253 ->
 *     JSON 25.3，§8.3 JSON 列；整数定点精确渲染、无浮点）
 *   6 humidity 0-100    7 value 整数  8 alarm 布尔
 *   9 fault 布尔        10 state 整数0-2  11 bri 0-100
 *   12 已删除（跳过）   13 planned_time  14 tz_offset
 *   15 已删除 loc（跳过） 16 err  17 bat 0-255（FE未知/FF市电）
 *   18 rssi -100..0     19 fw
 *   20 correlation 6B -> 12 位小写 hex 串
 *   21 status 整数0/1   22 error_code  23 reported_state 0-2
 *   24 event_id 14B -> {node_id,key_epoch,boot,seq} 对象
 *   25 cancel_reason 0-5  26 epoch_new
 *   27 rekey_nonce 16B -> hex 串  28 rekey_hmac 16B -> hex 串
 * state/mode/status/cancel_reason 发整数枚举：§8.3 JSON 列的
 * 字符串示例（"open"/"flash"/"success"）只给了单个取值、
 * 其余取值无英文名定义（state=1 对门是 open、对开关是 on），
 * 整数无歧义；任务书对合成 27 的口径亦为 status 非 0。
 */
#include "ajp1_mqtt.h"

#include <string.h>

#include "ajp1_cbor.h"

/* ---------------- 注册表名 ---------------- */

static const char *const EVENT_NAMES[33] = {
    "presence", "absence", "fall_suspected", "fall_confirmed",
    "still", "on", "off", "door", "temp", "humidity", "smoke",
    "gas", "water", "motion", "taken", "missed", "low", "opened",
    "sos", "cancel", "confirm", "reminder_ack", "battery_low",
    "tamper", "online", "offline", "heartbeat", "command_result",
    "remind", "brightness", "device_revoked", "pair_attempt_blocked",
    "device_needs_repair",
};

static const char *const COMMAND_NAMES[7] = {
    "light_set", "remind", "sos_confirm", "cancel",
    "device_query", "rekey", "switch_set",
};

const char *ajp1_mqtt_event_name(uint8_t event)
{
    return event <= 32 ? EVENT_NAMES[event] : NULL;
}

const char *ajp1_mqtt_command_name(uint8_t command)
{
    return command >= 64 && command <= 70
               ? COMMAND_NAMES[command - 64]
               : NULL;
}

/* ---------------- JSON 写出器（零分配、整数逐位确定） ---------------- */

struct jw {
    char  *buf;
    size_t cap;
    size_t len;
    bool   err;
};

static void jw_init(struct jw *w, char *buf, size_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->err = buf == NULL || cap == 0;
    if (!w->err)
        buf[0] = '\0';
}

static void jw_raw(struct jw *w, const char *s, size_t n)
{
    if (w->err)
        return;
    if (w->len + n + 1 > w->cap) {
        w->err = true;
        return;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

static void jw_str(struct jw *w, const char *s)
{
    jw_raw(w, s, strlen(s));
}

static void jw_u64(struct jw *w, uint64_t v)
{
    char tmp[20];
    size_t n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0);
    /* 逆序写出 */
    if (w->err || w->len + n + 1 > w->cap) {
        w->err = true;
        return;
    }
    for (size_t i = 0; i < n; i++)
        w->buf[w->len + i] = tmp[n - 1 - i];
    w->len += n;
    w->buf[w->len] = '\0';
}

static void jw_i64(struct jw *w, int64_t v)
{
    if (v < 0) {
        jw_raw(w, "-", 1);
        /* INT64_MIN 取负溢出，用无符号域算绝对值 */
        jw_u64(w, (uint64_t)(-(v + 1)) + 1u);
    } else {
        jw_u64(w, (uint64_t)v);
    }
}

/* 0.1 定点 -> 一位小数十进制（253 -> "25.3"，-5 -> "-0.5"，
 * 250 -> "25.0"）。JSON 数字形态，后端 json.loads 得 float。 */
static void jw_tenths(struct jw *w, int64_t v)
{
    if (v < 0) {
        jw_raw(w, "-", 1);
        v = -v;
    }
    jw_u64(w, (uint64_t)(v / 10));
    jw_raw(w, ".", 1);
    char d = (char)('0' + (v % 10));
    jw_raw(w, &d, 1);
}

static const char HEXD[] = "0123456789abcdef";

static void jw_hex(struct jw *w, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char pair[2] = {HEXD[b[i] >> 4], HEXD[b[i] & 0x0F]};
        jw_raw(w, pair, 2);
    }
}

/* 带引号字符串，JSON 转义（控制字符 \u00XX、引号、反斜杠；
 * UTF-8 字节原样透传）。 */
static void jw_qstr(struct jw *w, const char *s)
{
    jw_raw(w, "\"", 1);
    for (const uint8_t *p = (const uint8_t *)s; *p != 0; p++) {
        if (*p == '"' || *p == '\\') {
            char esc[2] = {'\\', (char)*p};
            jw_raw(w, esc, 2);
        } else if (*p < 0x20) {
            char esc[6] = {'\\', 'u', '0', '0',
                           HEXD[*p >> 4], HEXD[*p & 0x0F]};
            jw_raw(w, esc, 6);
        } else {
            jw_raw(w, (const char *)p, 1);
        }
    }
    jw_raw(w, "\"", 1);
}

static size_t jw_finish(struct jw *w)
{
    return w->err ? 0 : w->len;
}

/* "key":value 的键部分（含前导逗号由调用方管） */
static void jw_key(struct jw *w, const char *key)
{
    jw_qstr(w, key);
    jw_raw(w, ":", 1);
}

/* ---------------- hex 与主题 ---------------- */

void ajp1_mqtt_home_hex(const uint8_t home_id[AJP1_HOME_ID_LEN],
                        char out[33])
{
    for (unsigned i = 0; i < AJP1_HOME_ID_LEN; i++) {
        out[2 * i] = HEXD[home_id[i] >> 4];
        out[2 * i + 1] = HEXD[home_id[i] & 0x0F];
    }
    out[32] = '\0';
}

void ajp1_mqtt_node_hex(const uint8_t node_id[6], char out[13])
{
    for (int i = 0; i < 6; i++) {
        out[2 * i] = HEXD[node_id[i] >> 4];
        out[2 * i + 1] = HEXD[node_id[i] & 0x0F];
    }
    out[12] = '\0';
}

size_t ajp1_mqtt_topic(enum ajp1_mqtt_topic_kind kind,
                       const uint8_t home_id[AJP1_HOME_ID_LEN],
                       const uint8_t node_id[6], char *out, size_t cap)
{
    if (home_id == NULL || out == NULL || cap == 0)
        return 0;
    char home[33];
    ajp1_mqtt_home_hex(home_id, home);
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "elder/");
    jw_str(&w, home);
    switch (kind) {
    case AJP1_MQTT_TOPIC_DEVICE_EVENT:
    case AJP1_MQTT_TOPIC_DEVICE_COMMAND: {
        if (node_id == NULL)
            return 0;
        char node[13];
        ajp1_mqtt_node_hex(node_id, node);
        jw_str(&w, "/device/");
        jw_str(&w, node);
        jw_str(&w, kind == AJP1_MQTT_TOPIC_DEVICE_EVENT ? "/event"
                                                        : "/command");
        break;
    }
    case AJP1_MQTT_TOPIC_HUB_EVENT:
        jw_str(&w, "/hub/event");
        break;
    case AJP1_MQTT_TOPIC_HUB_STATUS:
        jw_str(&w, "/hub/status");
        break;
    case AJP1_MQTT_TOPIC_HUB_DEVICES:
        jw_str(&w, "/hub/devices");
        break;
    default:
        return 0;
    }
    return jw_finish(&w);
}

size_t ajp1_mqtt_topic_subscribe_commands(
    const uint8_t home_id[AJP1_HOME_ID_LEN], char *out, size_t cap)
{
    if (home_id == NULL || out == NULL || cap == 0)
        return 0;
    char home[33];
    ajp1_mqtt_home_hex(home_id, home);
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "elder/");
    jw_str(&w, home);
    jw_str(&w, "/device/+/command");
    return jw_finish(&w);
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1; /* 大写 hex 不接受：后端主题白名单只认小写 */
}

bool ajp1_mqtt_parse_command_topic(
    const char *topic, size_t topic_len,
    const uint8_t home_id[AJP1_HOME_ID_LEN], uint8_t node_out[6])
{
    /* elder/{32}/device/{12}/command 定长 66 */
    if (topic == NULL || home_id == NULL || node_out == NULL ||
        topic_len != 66)
        return false;
    char home[33];
    ajp1_mqtt_home_hex(home_id, home);
    if (memcmp(topic, "elder/", 6) != 0 ||
        memcmp(topic + 6, home, 32) != 0 ||
        memcmp(topic + 38, "/device/", 8) != 0 ||
        memcmp(topic + 58, "/command", 8) != 0)
        return false;
    for (int i = 0; i < 6; i++) {
        int hi = hex_val(topic[46 + 2 * i]);
        int lo = hex_val(topic[47 + 2 * i]);
        if (hi < 0 || lo < 0)
            return false;
        node_out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

/* ---------------- data 键表（§8.3） ---------------- */

enum data_key_type {
    DK_INT,       /* 整数，[lo,hi] */
    DK_BOOL,      /* 布尔 */
    DK_TENTHS,    /* 0.1 定点整数 -> 一位小数（temperature） */
    DK_HEX,       /* 定长字节串 -> hex 串（len=期望长度） */
    DK_EVENT_ID,  /* 14B -> 对象 */
};

struct data_key {
    const char *name; /* NULL = 未知/已删除键，跳过 */
    uint8_t     type;
    int64_t     lo, hi;
    uint8_t     len; /* DK_HEX 期望字节数 */
};

static const struct data_key DATA_KEYS[29] = {
    /* 0 room */        {"room", DK_INT, 0, 4, 0},
    /* 1 conf */        {"conf", DK_INT, 0, 100, 0},
    /* 2 duration */    {"duration", DK_INT, 0, 86400, 0},
    /* 3 slot */        {"slot", DK_INT, 1, 16, 0},
    /* 4 mode */        {"mode", DK_INT, 0, 2, 0},
    /* 5 temperature */ {"temperature", DK_TENTHS, -400, 850, 0},
    /* 6 humidity */    {"humidity", DK_INT, 0, 100, 0},
    /* 7 value */       {"value", DK_INT, 0, 10000, 0},
    /* 8 alarm */       {"alarm", DK_BOOL, 0, 0, 0},
    /* 9 fault */       {"fault", DK_BOOL, 0, 0, 0},
    /* 10 state */      {"state", DK_INT, 0, 2, 0},
    /* 11 bri */        {"bri", DK_INT, 0, 100, 0},
    /* 12 已删除 */     {NULL, 0, 0, 0, 0},
    /* 13 planned_time */ {"planned_time", DK_INT, 0, 4294967295LL, 0},
    /* 14 tz_offset */  {"tz_offset", DK_INT, -720, 840, 0},
    /* 15 已删除 loc */ {NULL, 0, 0, 0, 0},
    /* 16 err */        {"err", DK_INT, 0, 65535, 0},
    /* 17 bat */        {"bat", DK_INT, 0, 255, 0},
    /* 18 rssi */       {"rssi", DK_INT, -100, 0, 0},
    /* 19 fw */         {"fw", DK_INT, 0, 65535, 0},
    /* 20 correlation */ {"correlation", DK_HEX, 0, 0, 6},
    /* 21 status */     {"status", DK_INT, 0, 1, 0},
    /* 22 error_code */ {"error_code", DK_INT, 0, 255, 0},
    /* 23 reported_state */ {"reported_state", DK_INT, 0, 2, 0},
    /* 24 event_id */   {"event_id", DK_EVENT_ID, 0, 0, 14},
    /* 25 cancel_reason */ {"cancel_reason", DK_INT, 0, 5, 0},
    /* 26 epoch_new */  {"epoch_new", DK_INT, 0, 65535, 0},
    /* 27 rekey_nonce */ {"rekey_nonce", DK_HEX, 0, 0, 16},
    /* 28 rekey_hmac */ {"rekey_hmac", DK_HEX, 0, 0, 16},
};

/* 每事件必填 data 键位掩码（与 ajp1_gateway_data.c 的
 * required_data_mask 同表、与后端 EVENT_REQUIRED_FIELDS
 * 逐事件一致；主机测试对 30 个事件逐一断言）。 */
static uint32_t required_data_mask(uint8_t event)
{
    switch (event) {
    case 0: case 1: case 4: case 12: case 13: case 23:
        return 1u << 0;                              /* room */
    case 2: case 3:
        return (1u << 0) | (1u << 1);                /* room, conf */
    case 5: case 6: case 7:
        return 1u << 10;                             /* state */
    case 8:
        return (1u << 0) | (1u << 5);                /* room, temperature */
    case 9:
        return (1u << 0) | (1u << 6);                /* room, humidity */
    case 10: case 11:
        return (1u << 0) | (1u << 7) | (1u << 8);    /* room,value,alarm */
    case 14: case 16: case 17: case 20: case 21:
        return 1u << 3;                              /* slot */
    case 15:
        return (1u << 3) | (1u << 13) | (1u << 14);  /* slot,planned_time,tz_offset */
    case 19:
        return (1u << 24) | (1u << 25);              /* event_id,cancel_reason */
    case 22:
        return 1u << 17;                             /* bat */
    case 27:
        return (1u << 20) | (1u << 21);              /* correlation,status */
    case 28:
        return (1u << 3) | (1u << 4);                /* slot,mode */
    case 29:
        return 1u << 11;                             /* bri */
    default: /* 18 sos / 24 online / 25 offline / 26 heartbeat */
        return 0;
    }
}

/* 写一个 data 字段值；类型/量程非法返回 false（不写出）。 */
static bool write_data_value(struct jw *w, const struct data_key *dk,
                             const struct ajp1_cbor_node *v)
{
    switch (dk->type) {
    case DK_INT:
    case DK_TENTHS:
        if ((v->type != AJP1_CBOR_UINT && v->type != AJP1_CBOR_NEGINT) ||
            v->i < dk->lo || v->i > dk->hi)
            return false;
        if (dk->type == DK_TENTHS)
            jw_tenths(w, v->i);
        else
            jw_i64(w, v->i);
        return !w->err;
    case DK_BOOL:
        if (v->type != AJP1_CBOR_BOOL)
            return false;
        jw_str(w, v->i != 0 ? "true" : "false");
        return !w->err;
    case DK_HEX:
        if (v->type != AJP1_CBOR_BYTES || v->len != dk->len)
            return false;
        jw_raw(w, "\"", 1);
        jw_hex(w, v->bytes, v->len);
        jw_raw(w, "\"", 1);
        return !w->err;
    case DK_EVENT_ID: {
        if (v->type != AJP1_CBOR_BYTES || v->len != 14)
            return false;
        const uint8_t *b = v->bytes;
        char node[13];
        ajp1_mqtt_node_hex(b, node);
        jw_str(w, "{\"node_id\":");
        jw_qstr(w, node);
        jw_str(w, ",\"key_epoch\":");
        jw_u64(w, ((unsigned)b[6] << 8) | b[7]);
        jw_str(w, ",\"boot\":");
        jw_u64(w, ((unsigned)b[8] << 8) | b[9]);
        jw_str(w, ",\"seq\":");
        jw_u64(w, ((uint32_t)b[10] << 24) | ((uint32_t)b[11] << 16) |
                      ((uint32_t)b[12] << 8) | b[13]);
        jw_raw(w, "}", 1);
        return !w->err;
    }
    default:
        return false;
    }
}

/* event_id 对象（顶层身份）：node/key_epoch/boot/seq。 */
static void write_event_id(struct jw *w, const uint8_t node_id[6],
                           uint16_t key_epoch, uint16_t boot,
                           uint32_t seq)
{
    char node[13];
    ajp1_mqtt_node_hex(node_id, node);
    jw_str(w, "{\"node_id\":");
    jw_qstr(w, node);
    jw_str(w, ",\"key_epoch\":");
    jw_u64(w, key_epoch);
    jw_str(w, ",\"boot\":");
    jw_u64(w, boot);
    jw_str(w, ",\"seq\":");
    jw_u64(w, seq);
    jw_raw(w, "}", 1);
}

size_t ajp1_mqtt_event_json(const struct ajp1_mqtt_event_in *in,
                            char *out, size_t cap)
{
    if (in == NULL || in->ev == NULL || out == NULL || cap == 0)
        return 0;
    const struct ajp1_gateway_event *ev = in->ev;
    if (ev->event > 29 || ev->level > 3 || ev->device_type > 6 ||
        ev->cbor == NULL || ev->cbor_len == 0)
        return 0;
    if (in->skipped_keys != NULL)
        *in->skipped_keys = 0;

    struct ajp1_cbor_node nodes[96];
    size_t used = 0;
    if (ajp1_cbor_decode(ev->cbor, ev->cbor_len, nodes, 96, &used) !=
            AJP1_OK ||
        nodes[0].type != AJP1_CBOR_MAP)
        return 0;
    /* 顶层 type/event/level 必须与网关出口一致（防调用方串话；
     * 网关已校验 level 与帧头一致，这里再核 CBOR 与 ev 一致）。 */
    long t_type = ajp1_cbor_map_get(nodes, 0, 0);
    long t_event = ajp1_cbor_map_get(nodes, 0, 1);
    long t_level = ajp1_cbor_map_get(nodes, 0, 3);
    if (t_type < 0 || nodes[t_type].type != AJP1_CBOR_UINT ||
        nodes[t_type].i != ev->device_type ||
        t_event < 0 || nodes[t_event].type != AJP1_CBOR_UINT ||
        nodes[t_event].i != ev->event ||
        t_level < 0 || nodes[t_level].type != AJP1_CBOR_UINT ||
        nodes[t_level].i != ev->level)
        return 0;

    /* data 先拼到临时缓冲：必填校验全过才组装整条。 */
    char data_buf[AJP1_MQTT_EVENT_JSON_MAX];
    struct jw dw;
    jw_init(&dw, data_buf, sizeof(data_buf));
    jw_raw(&dw, "{", 1);
    uint32_t need = required_data_mask(ev->event);
    uint32_t got = 0;
    bool first = true;
    int64_t bat = -1;
    long data_idx = ajp1_cbor_map_get(nodes, 0, 2);
    if (data_idx >= 0) {
        if (nodes[data_idx].type != AJP1_CBOR_MAP)
            return 0;
        size_t idx = (size_t)data_idx + 1;
        for (uint32_t pair = 0; pair < nodes[data_idx].count; pair++) {
            const struct ajp1_cbor_node *k = &nodes[idx];
            size_t vidx = ajp1_cbor_skip(nodes, idx);
            const struct ajp1_cbor_node *v = &nodes[vidx];
            idx = ajp1_cbor_skip(nodes, vidx);
            if (k->type != AJP1_CBOR_UINT || k->i > 28 ||
                DATA_KEYS[k->i].name == NULL) {
                /* 未知/已删除键：§8.3 未知可选键忽略 */
                if (in->skipped_keys != NULL)
                    (*in->skipped_keys)++;
                continue;
            }
            const struct data_key *dk = &DATA_KEYS[k->i];
            /* 先写到试探缓冲验证类型/量程，非法可选字段丢弃
             * 且不留半截 JSON；必填字段非法整条失败。 */
            char probe[160];
            struct jw pw;
            jw_init(&pw, probe, sizeof(probe));
            if (!write_data_value(&pw, dk, v) || pw.err) {
                if (need & (1u << k->i))
                    return 0;
                if (in->skipped_keys != NULL)
                    (*in->skipped_keys)++;
                continue;
            }
            if (!first)
                jw_raw(&dw, ",", 1);
            first = false;
            jw_key(&dw, dk->name);
            jw_raw(&dw, probe, pw.len);
            got |= 1u << k->i;
            if (k->i == 17)
                bat = v->i;
        }
    }
    if ((got & need) != need)
        return 0; /* 必填缺失：不产出毒丸 */
    if (ev->event == 27 && in->command_id >= 0) {
        if (!first)
            jw_raw(&dw, ",", 1);
        first = false;
        jw_key(&dw, "command_id");
        jw_i64(&dw, in->command_id);
    }
    jw_raw(&dw, "}", 1);
    if (dw.err)
        return 0;

    /* cap：CBOR cap map 的能力位 + bat 电量（见头文件说明）。 */
    char cap_buf[192];
    struct jw cw;
    jw_init(&cw, cap_buf, sizeof(cap_buf));
    bool cap_first = true;
    long cap_idx = ajp1_cbor_map_get(nodes, 0, 4);
    if (cap_idx >= 0 && nodes[cap_idx].type == AJP1_CBOR_MAP) {
        static const struct { int64_t key; const char *name; } CAP_BOOL[4] = {
            {0, "ble"}, {1, NULL}, {2, "relay"}, {3, "local_alarm"},
        };
        /* 键 1 battery 是能力布尔，不进 JSON（电量走 bat） */
        for (int i = 0; i < 4; i++) {
            if (CAP_BOOL[i].name == NULL)
                continue;
            long v = ajp1_cbor_map_get(nodes, (size_t)cap_idx,
                                       CAP_BOOL[i].key);
            if (v < 0 || nodes[v].type != AJP1_CBOR_BOOL)
                continue;
            if (!cap_first)
                jw_raw(&cw, ",", 1);
            cap_first = false;
            jw_key(&cw, CAP_BOOL[i].name);
            jw_str(&cw, nodes[v].i != 0 ? "true" : "false");
        }
        long sv = ajp1_cbor_map_get(nodes, (size_t)cap_idx, 4);
        if (sv >= 0 && nodes[sv].type == AJP1_CBOR_UINT &&
            nodes[sv].i <= 255) {
            if (!cap_first)
                jw_raw(&cw, ",", 1);
            cap_first = false;
            jw_key(&cw, "schema_version");
            jw_i64(&cw, nodes[sv].i);
        }
    }
    if (bat >= 0 && bat <= 100) {
        if (!cap_first)
            jw_raw(&cw, ",", 1);
        cap_first = false;
        jw_key(&cw, "battery");
        jw_i64(&cw, bat);
    }
    if (cw.err)
        return 0;

    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "{\"v\":1,\"event_id\":");
    write_event_id(&w, ev->node_id, in->key_epoch, ev->boot, ev->seq);
    jw_str(&w, ",\"event\":");
    jw_u64(&w, ev->event);
    jw_str(&w, ",\"name\":");
    jw_qstr(&w, EVENT_NAMES[ev->event]);
    jw_str(&w, ",\"level\":");
    jw_u64(&w, ev->level);
    if (in->ts != 0) {
        jw_str(&w, ",\"ts\":");
        jw_u64(&w, in->ts);
    }
    jw_str(&w, ",\"data\":");
    jw_raw(&w, data_buf, dw.len);
    if (!cap_first) {
        jw_str(&w, ",\"cap\":{");
        jw_raw(&w, cap_buf, cw.len);
        jw_raw(&w, "}", 1);
    }
    jw_str(&w, ",\"type\":");
    jw_u64(&w, ev->device_type);
    jw_raw(&w, "}", 1);
    return jw_finish(&w);
}

/* ---------------- 网关事件与合成 27 ---------------- */

size_t ajp1_mqtt_gen30_json(const uint8_t node_id[6],
                            const char *serial, const char *reason,
                            uint32_t ts, char *out, size_t cap)
{
    if (node_id == NULL || serial == NULL || reason == NULL)
        return 0;
    char node[13];
    ajp1_mqtt_node_hex(node_id, node);
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "{\"v\":1,\"event\":30,\"name\":\"device_revoked\","
               "\"level\":0");
    if (ts != 0) {
        jw_str(&w, ",\"ts\":");
        jw_u64(&w, ts);
    }
    jw_str(&w, ",\"data\":{\"node_id\":");
    jw_qstr(&w, node);
    jw_str(&w, ",\"serial\":");
    jw_qstr(&w, serial);
    jw_str(&w, ",\"reason\":");
    jw_qstr(&w, reason);
    jw_str(&w, "}}");
    return jw_finish(&w);
}

size_t ajp1_mqtt_gen31_json(const uint8_t link_mac[6],
                            uint8_t pair_level, uint32_t until,
                            bool locked, uint32_t ts,
                            char *out, size_t cap)
{
    if (link_mac == NULL || pair_level < 1 || pair_level > 3)
        return 0;
    char mac[13];
    ajp1_mqtt_node_hex(link_mac, mac);
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "{\"v\":1,\"event\":31,"
               "\"name\":\"pair_attempt_blocked\",\"level\":1");
    if (ts != 0) {
        jw_str(&w, ",\"ts\":");
        jw_u64(&w, ts);
    }
    jw_str(&w, ",\"data\":{\"link_mac\":");
    jw_qstr(&w, mac);
    jw_str(&w, ",\"level\":");
    jw_u64(&w, pair_level);
    jw_str(&w, ",\"until\":");
    jw_u64(&w, until);
    jw_str(&w, ",\"locked\":");
    jw_str(&w, locked ? "true" : "false");
    jw_str(&w, "}}");
    return jw_finish(&w);
}

size_t ajp1_mqtt_gen32_json(const uint8_t node_id[6],
                            uint16_t observed_boot, uint8_t level,
                            uint32_t ts, char *out, size_t cap)
{
    if (node_id == NULL || level > 3)
        return 0;
    char node[13];
    ajp1_mqtt_node_hex(node_id, node);
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "{\"v\":1,\"event\":32,"
               "\"name\":\"device_needs_repair\",\"level\":");
    jw_u64(&w, level);
    if (ts != 0) {
        jw_str(&w, ",\"ts\":");
        jw_u64(&w, ts);
    }
    jw_str(&w, ",\"data\":{\"node_id\":");
    jw_qstr(&w, node);
    jw_str(&w, ",\"observed_boot\":");
    jw_u64(&w, observed_boot);
    jw_str(&w, "}}");
    return jw_finish(&w);
}

size_t ajp1_mqtt_result_json(const struct ajp1_mqtt_result_in *in,
                             char *out, size_t cap)
{
    if (in == NULL || in->command_id < 0 || in->status > 2)
        return 0;
    static const uint8_t ZERO_CORR[6] = {0};
    const uint8_t *corr = in->correlation != NULL ? in->correlation
                                                  : ZERO_CORR;
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "{\"v\":1,\"event_id\":");
    /* seq 高位置 1 与设备真实 seq 空间隔离（见头文件） */
    write_event_id(&w, in->node_id, in->key_epoch, in->boot,
                   0x80000000u | (uint32_t)in->command_id);
    jw_str(&w, ",\"event\":27,\"name\":\"command_result\",\"level\":0");
    if (in->ts != 0) {
        jw_str(&w, ",\"ts\":");
        jw_u64(&w, in->ts);
    }
    jw_str(&w, ",\"data\":{\"correlation\":\"");
    jw_hex(&w, corr, 6);
    jw_str(&w, "\",\"status\":");
    jw_u64(&w, in->status);
    jw_str(&w, ",\"error_code\":");
    jw_u64(&w, in->error_code);
    jw_str(&w, ",\"command_id\":");
    jw_i64(&w, in->command_id);
    jw_raw(&w, "}", 1);
    if (in->device_type <= 6) {
        jw_str(&w, ",\"type\":");
        jw_u64(&w, in->device_type);
    }
    jw_raw(&w, "}", 1);
    return jw_finish(&w);
}

/* ---------------- hub/status 与 hub/devices ---------------- */

size_t ajp1_mqtt_status_json(const struct ajp1_mqtt_status_in *in,
                             char *out, size_t cap)
{
    if (in == NULL)
        return 0;
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "{\"v\":1,\"online\":");
    jw_str(&w, in->online ? "true" : "false");
    jw_str(&w, ",\"caps\":{");
    bool first = true;
    if (in->fw != NULL) {
        jw_key(&w, "fw");
        jw_qstr(&w, in->fw);
        first = false;
    }
    struct {
        const char *name;
        uint64_t    value;
    } nums[] = {
        {"device_count", in->device_count},
        {"max_devices", AJP1_REGISTRY_MAX_DEVICES},
        {"queue_depth", in->queue_depth},
        {"uptime_s", in->uptime_s},
        {"schema_version", 1},
    };
    for (size_t i = 0; i < sizeof(nums) / sizeof(nums[0]); i++) {
        if (!first)
            jw_raw(&w, ",", 1);
        first = false;
        jw_key(&w, nums[i].name);
        jw_u64(&w, nums[i].value);
    }
    if (in->gw != NULL) {
        const struct ajp1_gateway *gw = in->gw;
        struct {
            const char *name;
            uint32_t    value;
        } stats[] = {
            {"rx_total", gw->stat.rx_total},
            {"rx_bad_frame", gw->stat.rx_bad_frame},
            {"rx_unknown_peer", gw->stat.rx_unknown_peer},
            {"rx_aead_fail", gw->stat.rx_aead_fail},
            {"rx_replay", gw->stat.rx_replay},
            {"rx_rollback", gw->stat.rx_rollback},
            {"rx_bad_cbor", gw->stat.rx_bad_cbor},
            {"rx_event_ok", gw->stat.rx_event_ok},
            {"rx_discover", gw->stat.rx_discover},
            {"rx_probe", gw->stat.rx_probe},
            {"rx_relay_dropped", gw->stat.rx_relay_dropped},
            {"tx_ack", gw->stat.tx_ack},
            {"tx_beacon", gw->stat.tx_beacon},
            {"tx_cmd", gw->stat.tx_cmd},
            {"tx_notify08", gw->stat.tx_notify08},
            {"tx_blocked", gw->stat.tx_blocked},
            {"pair_rate_limited", gw->stat.pair_rate_limited},
            {"pair_busy_dropped", gw->stat.pair_busy_dropped},
            {"pair_budget_dropped", gw->stat.pair_budget_dropped},
            {"pair_abort_limited", gw->stat.pair_abort_limited},
            {"pair_priority_admitted", gw->stat.pair_priority_admitted},
            {"rx_relay_ok", gw->stat.rx_relay_ok},
            {"rx_relay_aead_fail", gw->stat.rx_relay_aead_fail},
            {"rx_relay_replay", gw->stat.rx_relay_replay},
            {"rx_relay_rollback", gw->stat.rx_relay_rollback},
            {"tx_relay", gw->stat.tx_relay},
        };
        jw_str(&w, ",\"stat\":{");
        for (size_t i = 0; i < sizeof(stats) / sizeof(stats[0]); i++) {
            if (i != 0)
                jw_raw(&w, ",", 1);
            jw_key(&w, stats[i].name);
            jw_u64(&w, stats[i].value);
        }
        jw_raw(&w, "}", 1);
    }
    jw_str(&w, "}}");
    return jw_finish(&w);
}

size_t ajp1_mqtt_devices_json(
    const struct ajp1_registry *registry,
    const int16_t battery[AJP1_REGISTRY_MAX_DEVICES],
    char *out, size_t cap)
{
    if (registry == NULL)
        return 0;
    struct jw w;
    jw_init(&w, out, cap);
    jw_str(&w, "{\"v\":1,\"devices\":[");
    bool first = true;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        const struct ajp1_device_record *rec = &registry->devices[i];
        if (!rec->used)
            continue;
        if (!first)
            jw_raw(&w, ",", 1);
        first = false;
        char node[13];
        ajp1_mqtt_node_hex(rec->node_id, node);
        jw_str(&w, "{\"node_id\":");
        jw_qstr(&w, node);
        jw_str(&w, ",\"device_type\":");
        jw_u64(&w, rec->device_type);
        jw_str(&w, ",\"pairing_level\":");
        jw_u64(&w, rec->pair_level);
        jw_str(&w, ",\"key_epoch\":");
        jw_u64(&w, rec->key_epoch);
        jw_str(&w, ",\"schema_version\":");
        jw_u64(&w, rec->caps.schema_version != 0
                       ? rec->caps.schema_version
                       : rec->neg_schema);
        jw_str(&w, ",\"capabilities\":{\"ble\":");
        jw_str(&w, rec->caps.ble ? "true" : "false");
        jw_str(&w, ",\"battery\":");
        jw_str(&w, rec->caps.battery ? "true" : "false");
        jw_str(&w, ",\"relay\":");
        jw_str(&w, rec->caps.relay ? "true" : "false");
        jw_str(&w, ",\"local_alarm\":");
        jw_str(&w, rec->caps.local_alarm ? "true" : "false");
        jw_raw(&w, "}", 1);
        if (battery != NULL && battery[i] >= 0 && battery[i] <= 100) {
            jw_str(&w, ",\"battery\":");
            jw_u64(&w, (uint64_t)battery[i]);
        }
        jw_str(&w, ",\"online\":");
        jw_str(&w, rec->online ? "true" : "false");
        jw_raw(&w, "}", 1);
    }
    jw_str(&w, "]}");
    return jw_finish(&w);
}
