/*
 * AJP1 最小 CBOR 编解码实现（线级 v0.4 §8.1）。
 * 解码严格性是安全边界：非确定性编码一律拒绝，避免同一语义
 * 多种字节形态绕过去重/签名比对。
 */
#include "ajp1_cbor.h"

#include <string.h>

/* ---------------- 编码 ---------------- */

void ajp1_cbor_writer_init(struct ajp1_cbor_writer *w,
                           uint8_t *buf, size_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->err = (buf == NULL && cap > 0);
}

static void put_raw(struct ajp1_cbor_writer *w,
                    const uint8_t *data, size_t len)
{
    if (w->err)
        return;
    if (w->len + len > w->cap) {
        w->err = true;
        return;
    }
    memcpy(w->buf + w->len, data, len);
    w->len += len;
}

/* major type + argument，最短形式 */
static void put_head(struct ajp1_cbor_writer *w, uint8_t major, uint64_t arg)
{
    uint8_t tmp[9];
    size_t n;
    major = (uint8_t)(major << 5);
    if (arg < 24) {
        tmp[0] = (uint8_t)(major | arg);
        n = 1;
    } else if (arg <= 0xFFu) {
        tmp[0] = (uint8_t)(major | 24);
        tmp[1] = (uint8_t)arg;
        n = 2;
    } else if (arg <= 0xFFFFu) {
        tmp[0] = (uint8_t)(major | 25);
        tmp[1] = (uint8_t)(arg >> 8);
        tmp[2] = (uint8_t)arg;
        n = 3;
    } else if (arg <= 0xFFFFFFFFu) {
        tmp[0] = (uint8_t)(major | 26);
        for (int i = 0; i < 4; i++)
            tmp[1 + i] = (uint8_t)(arg >> (24 - 8 * i));
        n = 5;
    } else {
        tmp[0] = (uint8_t)(major | 27);
        for (int i = 0; i < 8; i++)
            tmp[1 + i] = (uint8_t)(arg >> (56 - 8 * i));
        n = 9;
    }
    put_raw(w, tmp, n);
}

void ajp1_cbor_put_uint(struct ajp1_cbor_writer *w, uint64_t v)
{
    put_head(w, 0, v);
}

void ajp1_cbor_put_int(struct ajp1_cbor_writer *w, int64_t v)
{
    if (v >= 0)
        put_head(w, 0, (uint64_t)v);
    else
        put_head(w, 1, (uint64_t)(-(v + 1)));
}

void ajp1_cbor_put_bytes(struct ajp1_cbor_writer *w,
                         const uint8_t *data, size_t len)
{
    put_head(w, 2, len);
    put_raw(w, data, len);
}

void ajp1_cbor_put_text(struct ajp1_cbor_writer *w,
                        const char *text, size_t len)
{
    put_head(w, 3, len);
    put_raw(w, (const uint8_t *)text, len);
}

void ajp1_cbor_put_bool(struct ajp1_cbor_writer *w, bool v)
{
    uint8_t b = v ? 0xF5u : 0xF4u;
    put_raw(w, &b, 1);
}

void ajp1_cbor_put_null(struct ajp1_cbor_writer *w)
{
    uint8_t b = 0xF6u;
    put_raw(w, &b, 1);
}

void ajp1_cbor_put_array_hdr(struct ajp1_cbor_writer *w, size_t count)
{
    put_head(w, 4, count);
}

void ajp1_cbor_put_map_hdr(struct ajp1_cbor_writer *w, size_t pairs)
{
    put_head(w, 5, pairs);
}

size_t ajp1_cbor_writer_finish(const struct ajp1_cbor_writer *w)
{
    return w->err ? 0 : w->len;
}

/* ---------------- 解码 ---------------- */

struct decoder {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
    struct ajp1_cbor_node *nodes;
    size_t         node_cap;
    size_t         used;
};

/* 读 head：返回 major 与 argument；严格最短形式。 */
static enum ajp1_err read_head(struct decoder *d,
                               uint8_t *major_out, uint64_t *arg_out)
{
    if (d->pos >= d->len)
        return AJP1_ERR_CBOR;
    uint8_t b = d->buf[d->pos++];
    uint8_t major = (uint8_t)(b >> 5);
    uint8_t ai = (uint8_t)(b & 0x1Fu);
    uint64_t arg;
    if (ai < 24) {
        arg = ai;
    } else if (ai == 24) {
        if (d->pos + 1 > d->len)
            return AJP1_ERR_CBOR;
        arg = d->buf[d->pos++];
        /* major 7 的 ai=24 是 simple 值扩展，本规范不用，一律拒 */
        if (major == 7 || arg < 24)
            return AJP1_ERR_CBOR;
    } else if (ai == 25 || ai == 26 || ai == 27) {
        if (major == 7)
            return AJP1_ERR_CBOR; /* 半/单/双精度浮点不用 */
        size_t n = (ai == 25) ? 2 : (ai == 26) ? 4 : 8;
        if (d->pos + n > d->len)
            return AJP1_ERR_CBOR;
        arg = 0;
        for (size_t i = 0; i < n; i++)
            arg = (arg << 8) | d->buf[d->pos++];
        uint64_t min = (ai == 25) ? 0x100u
                       : (ai == 26) ? 0x10000u : 0x100000000ull;
        if (arg < min)
            return AJP1_ERR_CBOR; /* 非最短形式 */
    } else {
        return AJP1_ERR_CBOR; /* 28-30 保留、31 不定长 */
    }
    *major_out = major;
    *arg_out = arg;
    return AJP1_OK;
}

static enum ajp1_err decode_one(struct decoder *d, unsigned depth);

static enum ajp1_err decode_container(struct decoder *d, unsigned depth,
                                      struct ajp1_cbor_node *node,
                                      uint64_t count, bool is_map)
{
    /* depth 是本容器所在层级（根=1）；规范最大嵌套深度 2 */
    if (depth > AJP1_CBOR_MAX_DEPTH)
        return AJP1_ERR_CBOR;
    if (count > 1024)
        return AJP1_ERR_CBOR; /* 载荷上限 216B，防计数溢出式 DoS */
    node->count = (uint32_t)count;
    uint64_t items = is_map ? count * 2 : count;
    int64_t prev_key = 0;
    for (uint64_t i = 0; i < items; i++) {
        size_t child_idx = d->used;
        enum ajp1_err e = decode_one(d, depth + 1);
        if (e != AJP1_OK)
            return e;
        if (is_map && (i % 2 == 0)) {
            /* 键必须是整数且严格升序（确定性编码，§8.1）：
             * 重复键与乱序键一并拒绝。 */
            const struct ajp1_cbor_node *k = &d->nodes[child_idx];
            if (k->type != AJP1_CBOR_UINT && k->type != AJP1_CBOR_NEGINT)
                return AJP1_ERR_CBOR;
            if (i > 0 && k->i <= prev_key)
                return AJP1_ERR_CBOR;
            prev_key = k->i;
        }
    }
    return AJP1_OK;
}

static enum ajp1_err decode_one(struct decoder *d, unsigned depth)
{
    if (d->used >= d->node_cap)
        return AJP1_ERR_ARG;
    struct ajp1_cbor_node *node = &d->nodes[d->used++];
    memset(node, 0, sizeof(*node));

    uint8_t major;
    uint64_t arg;
    enum ajp1_err e = read_head(d, &major, &arg);
    if (e != AJP1_OK)
        return e;

    switch (major) {
    case 0:
        if (arg > (uint64_t)INT64_MAX)
            return AJP1_ERR_CBOR;
        node->type = AJP1_CBOR_UINT;
        node->i = (int64_t)arg;
        return AJP1_OK;
    case 1:
        if (arg > (uint64_t)INT64_MAX)
            return AJP1_ERR_CBOR;
        node->type = AJP1_CBOR_NEGINT;
        node->i = -1 - (int64_t)arg;
        return AJP1_OK;
    case 2:
    case 3: {
        if (arg > d->len - d->pos)
            return AJP1_ERR_CBOR;
        if (major == 3 && arg > AJP1_CBOR_MAX_TEXT)
            return AJP1_ERR_CBOR;
        node->type = (major == 2) ? AJP1_CBOR_BYTES : AJP1_CBOR_TEXT;
        node->bytes = d->buf + d->pos;
        node->len = (uint32_t)arg;
        d->pos += (size_t)arg;
        return AJP1_OK;
    }
    case 4:
        node->type = AJP1_CBOR_ARRAY;
        return decode_container(d, depth, node, arg, false);
    case 5:
        node->type = AJP1_CBOR_MAP;
        return decode_container(d, depth, node, arg, true);
    case 7:
        if (arg == 20) {
            node->type = AJP1_CBOR_BOOL;
            node->i = 0;
            return AJP1_OK;
        }
        if (arg == 21) {
            node->type = AJP1_CBOR_BOOL;
            node->i = 1;
            return AJP1_OK;
        }
        if (arg == 22) {
            node->type = AJP1_CBOR_NULL;
            return AJP1_OK;
        }
        return AJP1_ERR_CBOR; /* 其他 simple 值不用 */
    default:
        return AJP1_ERR_CBOR; /* major 6 标签不用 */
    }
}

enum ajp1_err ajp1_cbor_decode(const uint8_t *buf, size_t len,
                               struct ajp1_cbor_node *nodes, size_t node_cap,
                               size_t *used_nodes)
{
    if (!buf || !nodes || node_cap == 0)
        return AJP1_ERR_ARG;
    struct decoder d = { buf, len, 0, nodes, node_cap, 0 };
    enum ajp1_err e = decode_one(&d, 1);
    if (e != AJP1_OK)
        return e;
    if (d.pos != d.len)
        return AJP1_ERR_CBOR; /* 尾随字节 */
    if (used_nodes)
        *used_nodes = d.used;
    return AJP1_OK;
}

size_t ajp1_cbor_skip(const struct ajp1_cbor_node *nodes, size_t idx)
{
    const struct ajp1_cbor_node *n = &nodes[idx];
    size_t next = idx + 1;
    if (n->type == AJP1_CBOR_ARRAY) {
        for (uint32_t i = 0; i < n->count; i++)
            next = ajp1_cbor_skip(nodes, next);
    } else if (n->type == AJP1_CBOR_MAP) {
        for (uint32_t i = 0; i < n->count * 2u; i++)
            next = ajp1_cbor_skip(nodes, next);
    }
    return next;
}

long ajp1_cbor_map_get(const struct ajp1_cbor_node *nodes, size_t map_idx,
                       int64_t key)
{
    const struct ajp1_cbor_node *m = &nodes[map_idx];
    if (m->type != AJP1_CBOR_MAP)
        return -1;
    size_t idx = map_idx + 1;
    for (uint32_t i = 0; i < m->count; i++) {
        const struct ajp1_cbor_node *k = &nodes[idx];
        size_t val_idx = ajp1_cbor_skip(nodes, idx);
        if ((k->type == AJP1_CBOR_UINT || k->type == AJP1_CBOR_NEGINT) &&
            k->i == key)
            return (long)val_idx;
        idx = ajp1_cbor_skip(nodes, val_idx);
    }
    return -1;
}
