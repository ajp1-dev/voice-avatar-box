/*
 * AJP1 MQTT 命令下行翻译（第③c期）：后端命令 JSON -> 线级
 * §8.6 下行 CBOR data + 过期判定 + command_id 去重表。
 *
 * JSON 解析器是契约子集的最小严格实现（选型理由见
 * ajp1_mqtt.h）：只解析后端机器生成的定形 JSON——深度 <=5、
 * 节点 <=96、字符串以 span 引用原文（带转义的键/值不匹配
 * 已知字段、按非法处理，命令契约的键与 hex 值均为无转义
 * ASCII）；数字区分整数/非整数形态（1.0、1e2 不是整数，
 * 与后端 _is_int 拒绝浮点冒充整数同口径）；尾随垃圾、
 * 未闭合结构一律整包拒绝。
 */
#include "ajp1_mqtt.h"

#include <string.h>

#include "ajp1_cbor.h"

/* ---------------- 最小 JSON 解析 ---------------- */

enum jtype { J_OBJ, J_ARR, J_STR, J_INT, J_FLOAT, J_BOOL, J_NULL };

struct jnode {
    uint8_t     type;
    int64_t     i;      /* J_INT / J_BOOL */
    const char *str;    /* J_STR 原文 span（未反转义） */
    uint32_t    len;    /* J_STR 长度 */
    uint32_t    count;  /* J_OBJ 对数 / J_ARR 元素数 */
    bool        esc;    /* J_STR 含转义（已知字段匹配时拒绝） */
};

#define J_MAX_NODES 96u
#define J_MAX_DEPTH 5u

struct jparser {
    const char *p;
    const char *end;
    struct jnode *nodes;
    size_t used;
    size_t cap;
};

static void j_skip_ws(struct jparser *ps)
{
    while (ps->p < ps->end &&
           (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' ||
            *ps->p == '\r'))
        ps->p++;
}

static long j_new_node(struct jparser *ps, uint8_t type)
{
    if (ps->used >= ps->cap)
        return -1;
    long idx = (long)ps->used++;
    memset(&ps->nodes[idx], 0, sizeof(ps->nodes[idx]));
    ps->nodes[idx].type = type;
    return idx;
}

static bool j_parse_value(struct jparser *ps, unsigned depth);

static bool j_parse_string(struct jparser *ps, long idx)
{
    /* ps->p 指向开引号 */
    ps->p++;
    const char *start = ps->p;
    bool esc = false;
    while (ps->p < ps->end && *ps->p != '"') {
        uint8_t c = (uint8_t)*ps->p;
        if (c < 0x20)
            return false;
        if (c == '\\') {
            esc = true;
            ps->p++;
            if (ps->p >= ps->end)
                return false;
            char e = *ps->p;
            if (e == 'u') {
                if (ps->end - ps->p < 5)
                    return false;
                for (int i = 1; i <= 4; i++) {
                    char h = ps->p[i];
                    bool ok = (h >= '0' && h <= '9') ||
                              (h >= 'a' && h <= 'f') ||
                              (h >= 'A' && h <= 'F');
                    if (!ok)
                        return false;
                }
                ps->p += 4;
            } else if (e != '"' && e != '\\' && e != '/' &&
                       e != 'b' && e != 'f' && e != 'n' &&
                       e != 'r' && e != 't') {
                return false;
            }
        }
        ps->p++;
    }
    if (ps->p >= ps->end)
        return false; /* 未闭合 */
    ps->nodes[idx].str = start;
    ps->nodes[idx].len = (uint32_t)(ps->p - start);
    ps->nodes[idx].esc = esc;
    ps->p++; /* 闭引号 */
    return true;
}

static bool j_parse_number(struct jparser *ps, long idx)
{
    const char *start = ps->p;
    bool neg = false;
    if (ps->p < ps->end && *ps->p == '-') {
        neg = true;
        ps->p++;
    }
    if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9')
        return false;
    uint64_t mag = 0;
    bool overflow = false;
    if (*ps->p == '0') {
        ps->p++;
    } else {
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
            unsigned d = (unsigned)(*ps->p - '0');
            if (mag > (UINT64_MAX - d) / 10u)
                overflow = true;
            else
                mag = mag * 10u + d;
            ps->p++;
        }
    }
    bool is_float = false;
    if (ps->p < ps->end && *ps->p == '.') {
        is_float = true;
        ps->p++;
        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9')
            return false;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')
            ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        is_float = true;
        ps->p++;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-'))
            ps->p++;
        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9')
            return false;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')
            ps->p++;
    }
    (void)start;
    if (is_float || overflow ||
        mag > (neg ? (uint64_t)INT64_MAX + 1u : (uint64_t)INT64_MAX)) {
        ps->nodes[idx].type = J_FLOAT; /* 非整数形态，整数字段拒绝 */
        return true;
    }
    ps->nodes[idx].type = J_INT;
    ps->nodes[idx].i = neg ? -(int64_t)(mag - 1u) - 1 : (int64_t)mag;
    if (mag == 0)
        ps->nodes[idx].i = 0;
    return true;
}

static bool j_parse_literal(struct jparser *ps, long idx,
                            const char *lit, uint8_t type, int64_t v)
{
    size_t n = strlen(lit);
    if ((size_t)(ps->end - ps->p) < n ||
        memcmp(ps->p, lit, n) != 0)
        return false;
    ps->p += n;
    ps->nodes[idx].type = type;
    ps->nodes[idx].i = v;
    return true;
}

static bool j_parse_value(struct jparser *ps, unsigned depth)
{
    if (depth > J_MAX_DEPTH)
        return false;
    j_skip_ws(ps);
    if (ps->p >= ps->end)
        return false;
    char c = *ps->p;
    if (c == '{') {
        long idx = j_new_node(ps, J_OBJ);
        if (idx < 0)
            return false;
        ps->p++;
        j_skip_ws(ps);
        if (ps->p < ps->end && *ps->p == '}') {
            ps->p++;
            return true;
        }
        for (;;) {
            j_skip_ws(ps);
            if (ps->p >= ps->end || *ps->p != '"')
                return false;
            long k = j_new_node(ps, J_STR);
            if (k < 0 || !j_parse_string(ps, k))
                return false;
            j_skip_ws(ps);
            if (ps->p >= ps->end || *ps->p != ':')
                return false;
            ps->p++;
            if (!j_parse_value(ps, depth + 1))
                return false;
            ps->nodes[idx].count++;
            j_skip_ws(ps);
            if (ps->p < ps->end && *ps->p == ',') {
                ps->p++;
                continue;
            }
            if (ps->p < ps->end && *ps->p == '}') {
                ps->p++;
                return true;
            }
            return false;
        }
    }
    if (c == '[') {
        long idx = j_new_node(ps, J_ARR);
        if (idx < 0)
            return false;
        ps->p++;
        j_skip_ws(ps);
        if (ps->p < ps->end && *ps->p == ']') {
            ps->p++;
            return true;
        }
        for (;;) {
            if (!j_parse_value(ps, depth + 1))
                return false;
            ps->nodes[idx].count++;
            j_skip_ws(ps);
            if (ps->p < ps->end && *ps->p == ',') {
                ps->p++;
                continue;
            }
            if (ps->p < ps->end && *ps->p == ']') {
                ps->p++;
                return true;
            }
            return false;
        }
    }
    if (c == '"') {
        long idx = j_new_node(ps, J_STR);
        return idx >= 0 && j_parse_string(ps, idx);
    }
    if (c == 't') {
        long idx = j_new_node(ps, J_BOOL);
        return idx >= 0 && j_parse_literal(ps, idx, "true", J_BOOL, 1);
    }
    if (c == 'f') {
        long idx = j_new_node(ps, J_BOOL);
        return idx >= 0 && j_parse_literal(ps, idx, "false", J_BOOL, 0);
    }
    if (c == 'n') {
        long idx = j_new_node(ps, J_NULL);
        return idx >= 0 && j_parse_literal(ps, idx, "null", J_NULL, 0);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        long idx = j_new_node(ps, J_INT);
        return idx >= 0 && j_parse_number(ps, idx);
    }
    return false;
}

static size_t j_skip(const struct jnode *nodes, size_t idx)
{
    const struct jnode *n = &nodes[idx];
    size_t next = idx + 1;
    if (n->type == J_OBJ) {
        for (uint32_t i = 0; i < n->count; i++) {
            next = j_skip(nodes, next); /* key */
            next = j_skip(nodes, next); /* value */
        }
    } else if (n->type == J_ARR) {
        for (uint32_t i = 0; i < n->count; i++)
            next = j_skip(nodes, next);
    }
    return next;
}

/* 在对象中按无转义键名查找，返回值下标，未找到 -1。 */
static long j_obj_get(const struct jnode *nodes, size_t obj_idx,
                      const char *key)
{
    if (nodes[obj_idx].type != J_OBJ)
        return -1;
    size_t klen = strlen(key);
    size_t idx = obj_idx + 1;
    for (uint32_t i = 0; i < nodes[obj_idx].count; i++) {
        const struct jnode *k = &nodes[idx];
        size_t vidx = j_skip(nodes, idx);
        if (k->type == J_STR && !k->esc && k->len == klen &&
            memcmp(k->str, key, klen) == 0)
            return (long)vidx;
        idx = j_skip(nodes, vidx);
    }
    return -1;
}

/* 取整数字段：存在且为整数且在 [lo,hi] 返回 true。 */
static bool j_get_int(const struct jnode *nodes, size_t obj_idx,
                      const char *key, int64_t lo, int64_t hi,
                      int64_t *out)
{
    long v = j_obj_get(nodes, obj_idx, key);
    if (v < 0 || nodes[v].type != J_INT || nodes[v].i < lo ||
        nodes[v].i > hi)
        return false;
    *out = nodes[v].i;
    return true;
}

/* ---------------- 命令翻译 ---------------- */

#define ERR_FORMAT   0x0Cu /* §9 格式错误 */
#define ERR_EXPIRED  0x0Du /* §9 命令已过期 */
#define ERR_INTERNAL 0x06u /* §9 内部错误 */
#define TTL_DEFAULT_MS 120000u
#define TTL_MIN_MS     5000u
#define TTL_MAX_MS     3600000u

static enum ajp1_mqtt_cmd_verdict reject(struct ajp1_mqtt_cmd_out *out,
                                         uint8_t error_code)
{
    out->verdict = AJP1_MQTT_CMD_REJECT;
    out->error_code = error_code;
    return out->verdict;
}

/* cancel 的 event_id：28 位 hex 串或 {node_id,key_epoch,boot,seq}。 */
static bool parse_event_id_value(const struct jnode *nodes, long v,
                                 uint8_t out14[14])
{
    if (v < 0)
        return false;
    if (nodes[v].type == J_STR && !nodes[v].esc &&
        nodes[v].len == 28) {
        for (int i = 0; i < 14; i++) {
            int hi, lo;
            char a = nodes[v].str[2 * i];
            char b = nodes[v].str[2 * i + 1];
            hi = (a >= '0' && a <= '9') ? a - '0'
                 : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : -1;
            lo = (b >= '0' && b <= '9') ? b - '0'
                 : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : -1;
            if (hi < 0 || lo < 0)
                return false;
            out14[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;
    }
    if (nodes[v].type == J_OBJ) {
        long node = j_obj_get(nodes, (size_t)v, "node_id");
        int64_t epoch, boot, seq;
        if (node < 0 || nodes[node].type != J_STR ||
            nodes[node].esc || nodes[node].len != 12 ||
            !j_get_int(nodes, (size_t)v, "key_epoch", 0, 65535,
                       &epoch) ||
            !j_get_int(nodes, (size_t)v, "boot", 0, 65535, &boot) ||
            !j_get_int(nodes, (size_t)v, "seq", 0, 4294967295LL,
                       &seq))
            return false;
        for (int i = 0; i < 6; i++) {
            char a = nodes[node].str[2 * i];
            char b = nodes[node].str[2 * i + 1];
            int hi = (a >= '0' && a <= '9') ? a - '0'
                     : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : -1;
            int lo = (b >= '0' && b <= '9') ? b - '0'
                     : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : -1;
            if (hi < 0 || lo < 0)
                return false;
            out14[i] = (uint8_t)((hi << 4) | lo);
        }
        out14[6] = (uint8_t)(epoch >> 8);
        out14[7] = (uint8_t)epoch;
        out14[8] = (uint8_t)(boot >> 8);
        out14[9] = (uint8_t)boot;
        out14[10] = (uint8_t)((uint64_t)seq >> 24);
        out14[11] = (uint8_t)((uint64_t)seq >> 16);
        out14[12] = (uint8_t)((uint64_t)seq >> 8);
        out14[13] = (uint8_t)seq;
        return true;
    }
    return false;
}

enum ajp1_mqtt_cmd_verdict ajp1_mqtt_command_translate(
    const char *json, size_t json_len, uint32_t now_unix,
    struct ajp1_mqtt_cmd_out *out)
{
    memset(out, 0, sizeof(*out));
    out->verdict = AJP1_MQTT_CMD_UNPARSEABLE;
    out->command_id = -1;
    if (json == NULL || json_len == 0 || json_len > 4096)
        return out->verdict;

    struct jnode nodes[J_MAX_NODES];
    struct jparser ps = {json, json + json_len, nodes, 0, J_MAX_NODES};
    if (!j_parse_value(&ps, 0))
        return out->verdict;
    j_skip_ws(&ps);
    if (ps.p != ps.end || nodes[0].type != J_OBJ)
        return out->verdict;

    int64_t command_id;
    if (!j_get_int(nodes, 0, "command_id", 0, INT64_MAX, &command_id))
        return out->verdict; /* 无 id 无法回执 */
    out->command_id = command_id;

    int64_t v;
    if (!j_get_int(nodes, 0, "v", 1, 1, &v))
        return reject(out, ERR_FORMAT);
    int64_t command;
    if (!j_get_int(nodes, 0, "command", 0, 255, &command))
        return reject(out, ERR_FORMAT);
    out->command = (uint8_t)command;
    const char *expected = ajp1_mqtt_command_name(out->command);
    if (expected == NULL)
        return reject(out, ERR_FORMAT); /* 未知命令号回失败回执 */
    long name = j_obj_get(nodes, 0, "name");
    if (name >= 0 &&
        (nodes[name].type != J_STR || nodes[name].esc ||
         nodes[name].len != strlen(expected) ||
         memcmp(nodes[name].str, expected, nodes[name].len) != 0))
        return reject(out, ERR_FORMAT);

    /* 过期判定（时钟不可信 now_unix=0 时不判，ttl 取默认） */
    out->ttl_ms = TTL_DEFAULT_MS;
    long expires = j_obj_get(nodes, 0, "expires_at");
    if (expires >= 0 && nodes[expires].type != J_NULL) {
        if (nodes[expires].type != J_INT || nodes[expires].i < 0)
            return reject(out, ERR_FORMAT);
        if (now_unix != 0) {
            if (nodes[expires].i <= (int64_t)now_unix) {
                out->verdict = AJP1_MQTT_CMD_EXPIRED;
                out->error_code = ERR_EXPIRED;
                return out->verdict;
            }
            uint64_t ttl = (uint64_t)(nodes[expires].i - now_unix) *
                           1000u;
            if (ttl < TTL_MIN_MS)
                ttl = TTL_MIN_MS;
            if (ttl > TTL_MAX_MS)
                ttl = TTL_MAX_MS;
            out->ttl_ms = (uint32_t)ttl;
        }
    }

    long data = j_obj_get(nodes, 0, "data");
    bool has_data = data >= 0 && nodes[data].type != J_NULL;
    if (has_data && nodes[data].type != J_OBJ)
        return reject(out, ERR_FORMAT);
    size_t d = has_data ? (size_t)data : 0;

    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, out->data_cbor, sizeof(out->data_cbor));
    int64_t a, b;

    switch (out->command) {
    case 64: /* light_set {10:state, 11:bri?} */
        if (!has_data ||
            !j_get_int(nodes, d, "state", 0, 2, &a))
            return reject(out, ERR_FORMAT);
        bool has_bri = j_obj_get(nodes, d, "bri") >= 0;
        if (has_bri && !j_get_int(nodes, d, "bri", 0, 255, &b))
            return reject(out, ERR_FORMAT);
        if (has_bri && b > 100)
            b = 100; /* 后端冒烟下发过 bri=200，线级量程 0-100 钳位 */
        ajp1_cbor_put_map_hdr(&w, has_bri ? 2 : 1);
        ajp1_cbor_put_uint(&w, 10);
        ajp1_cbor_put_uint(&w, (uint64_t)a);
        if (has_bri) {
            ajp1_cbor_put_uint(&w, 11);
            ajp1_cbor_put_uint(&w, (uint64_t)b);
        }
        out->level = 0;
        break;
    case 65: /* remind {3:slot, 4:mode} */
        if (!has_data ||
            !j_get_int(nodes, d, "slot", 1, 16, &a) ||
            !j_get_int(nodes, d, "mode", 0, 2, &b))
            return reject(out, ERR_FORMAT);
        ajp1_cbor_put_map_hdr(&w, 2);
        ajp1_cbor_put_uint(&w, 3);
        ajp1_cbor_put_uint(&w, (uint64_t)a);
        ajp1_cbor_put_uint(&w, 4);
        ajp1_cbor_put_uint(&w, (uint64_t)b);
        out->level = 1;
        break;
    case 66: /* sos_confirm 无 data */
    case 68: /* device_query 无 data */
        out->level = out->command == 66 ? 1 : 0;
        break;
    case 67: { /* cancel {24:event_id, 25:cancel_reason} */
        uint8_t event_id[14];
        if (!has_data ||
            !parse_event_id_value(
                nodes, j_obj_get(nodes, d, "event_id"), event_id) ||
            !j_get_int(nodes, d, "cancel_reason", 0, 5, &a))
            return reject(out, ERR_FORMAT);
        ajp1_cbor_put_map_hdr(&w, 2);
        ajp1_cbor_put_uint(&w, 24);
        ajp1_cbor_put_bytes(&w, event_id, 14);
        ajp1_cbor_put_uint(&w, 25);
        ajp1_cbor_put_uint(&w, (uint64_t)a);
        out->level = 1;
        break;
    }
    case 69: /* rekey（§8.6）：无 data，epoch/nonce/HMAC 由
              * 网关状态机生成；对账在收敛时以合成 27 完成，
              * 口径与其它命令一致（过期/失败同理） */
        out->level = 0;
        break;
    case 70: /* switch_set {10:state 0/1} */
        if (!has_data ||
            !j_get_int(nodes, d, "state", 0, 1, &a))
            return reject(out, ERR_FORMAT);
        ajp1_cbor_put_map_hdr(&w, 1);
        ajp1_cbor_put_uint(&w, 10);
        ajp1_cbor_put_uint(&w, (uint64_t)a);
        out->level = 0;
        break;
    default:
        return reject(out, ERR_FORMAT);
    }

    out->data_len = ajp1_cbor_writer_finish(&w);
    if (w.err)
        return reject(out, ERR_INTERNAL);
    out->cmd_event = out->command; /* 64-70 与 0x40-0x46 同值 */
    out->verdict = AJP1_MQTT_CMD_EXECUTE;
    return out->verdict;
}

/* ---------------- command_id 去重表 ---------------- */

void ajp1_mqtt_cmd_dedup_init(struct ajp1_mqtt_cmd_dedup *d)
{
    memset(d, 0, sizeof(*d));
}

bool ajp1_mqtt_cmd_dedup_seen_or_add(struct ajp1_mqtt_cmd_dedup *d,
                                     int64_t command_id)
{
    for (uint8_t i = 0; i < d->count; i++) {
        if (d->ids[i] == command_id)
            return true;
    }
    d->ids[d->head] = command_id;
    d->head = (uint8_t)((d->head + 1) % AJP1_MQTT_CMD_DEDUP_CAP);
    if (d->count < AJP1_MQTT_CMD_DEDUP_CAP)
        d->count++;
    return false;
}
