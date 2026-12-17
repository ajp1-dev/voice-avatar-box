/*
 * AJP1 第③b期主机测试：注册表 ajp1_registry.c + 网关调度
 * ajp1_gateway.c / ajp1_gateway_cmd.c。
 *
 * GW-PAIR 组用真配对状态机（ajp1_pair.c 设备侧）与网关对跑，
 * 验证三条接线：Pair 帧转发、audit 转 gen_event 31、on_paired
 * 写注册表。
 *
 * 编译（在仓库根目录）：
 *   gcc -std=c11 -Wall -Wextra -Werror -O2 -Wno-deprecated-declarations \
 *     -I firmware/components/ajp1/include \
 *     tools/test_ajp1_host/test_registry_gateway.c \
 *     firmware/components/ajp1/src/ajp1_frame.c \
 *     firmware/components/ajp1/src/ajp1_cbor.c \
 *     firmware/components/ajp1/src/ajp1_keys.c \
 *     firmware/components/ajp1/src/ajp1_replay.c \
 *     firmware/components/ajp1/src/ajp1_crypto_util.c \
 *     firmware/components/ajp1/src/ajp1_registry.c \
 *     firmware/components/ajp1/src/ajp1_gateway.c \
 *     firmware/components/ajp1/src/ajp1_gateway_cmd.c \
 *     firmware/components/ajp1/src/ajp1_pair.c \
 *     firmware/components/ajp1/src/ajp1_pair_crypto.c \
 *     firmware/components/ajp1/src/ajp1_pair_dev.c \
 *     firmware/components/ajp1/src/ajp1_pair_backoff.c \
 *     firmware/components/ajp1/port/host/ajp1_crypto_openssl.c \
 *     -lcrypto -o /tmp/test_rg && /tmp/test_rg
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_frame.h"
#include "ajp1_gateway.h"
#include "ajp1_keys.h"
#include "ajp1_pair.h"
#include "ajp1_registry.h"
#include "ajp1_replay.h"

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

static bool hex_eq(const uint8_t *buf, size_t len, const char *hex)
{
    uint8_t expect[512];
    size_t n = unhex(hex, expect);
    return n == len && memcmp(buf, expect, len) == 0;
}

/* 公共输入（规范 §15 前言，与 test_ajp1_host.c 同） */
static const uint8_t HUB_NODE[6] = {0x24, 0x6F, 0x28, 0xAB, 0xCD, 0xF0};
static const uint8_t HUB_MAC[6] = {0x24, 0x6F, 0x28, 0xAB, 0xCD, 0xF1};
static const uint8_t DEV_NODE[6] = {0x24, 0x6F, 0x28, 0xAB, 0xCD, 0xEF};
static const uint8_t DEV_MAC[6] = {0x24, 0x6F, 0x28, 0xAB, 0xCD, 0xEE};
static const uint8_t HOME_ID[16] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                                    0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB,
                                    0xAC, 0xAD, 0xAE, 0xAF};

static void fill_device_key(uint8_t key[32])
{
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)i;
}

/* ---------------- 捕获回调 ---------------- */

struct capture {
    struct {
        uint8_t mac[6];
        uint8_t frame[AJP1_MTU];
        size_t len;
    } sent[32];
    int sent_count;
    int event_count;
    struct ajp1_gateway_event last_event;
    uint8_t last_event_cbor[AJP1_MAX_PAYLOAD];
    bool store_result;
    int store_count;
    int gen_count;
    struct ajp1_gateway_gen_event gens[16];
    int discover_count;
    uint8_t discover_mac[6];
    uint8_t discover_type;
    char discover_model[17];
    uint16_t discover_fw;
    struct ajp1_caps discover_caps;
    int dirty_count;
    int done_count;
    uint8_t done_status[16];
    uint8_t done_error[16];
    uint8_t done_corr[16][6];
    char order[64]; /* S=store E=event G=gen D=done V=discover */
    int order_len;
    uint8_t rand_seed;
};

static void cap_order(struct capture *c, char ch)
{
    if (c->order_len < (int)sizeof(c->order) - 1) {
        c->order[c->order_len++] = ch;
        c->order[c->order_len] = '\0';
    }
}

static bool cap_send(void *user, const uint8_t mac[6],
                     const uint8_t *frame, size_t len)
{
    struct capture *c = user;
    if (c->sent_count < 32) {
        memcpy(c->sent[c->sent_count].mac, mac, 6);
        memcpy(c->sent[c->sent_count].frame, frame, len);
        c->sent[c->sent_count].len = len;
        c->sent_count++;
    }
    return true;
}

static bool cap_rand(void *user, uint8_t *out, size_t len)
{
    struct capture *c = user;
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)(c->rand_seed + i);
    c->rand_seed = (uint8_t)(c->rand_seed + len);
    return true;
}

static bool cap_store(void *user, const struct ajp1_gateway_event *ev)
{
    struct capture *c = user;
    (void)ev;
    c->store_count++;
    cap_order(c, 'S');
    return c->store_result;
}

static void cap_event(void *user, const struct ajp1_gateway_event *ev)
{
    struct capture *c = user;
    c->event_count++;
    c->last_event = *ev;
    memcpy(c->last_event_cbor, ev->cbor, ev->cbor_len);
    c->last_event.cbor = c->last_event_cbor;
    cap_order(c, 'E');
}

static void cap_gen(void *user, const struct ajp1_gateway_gen_event *ev)
{
    struct capture *c = user;
    if (c->gen_count < 16)
        c->gens[c->gen_count] = *ev;
    c->gen_count++;
    cap_order(c, 'G');
}

static void cap_discover(void *user, const uint8_t mac[6],
                         uint8_t device_type, const char *model,
                         uint16_t fw, const struct ajp1_caps *caps)
{
    struct capture *c = user;
    c->discover_count++;
    memcpy(c->discover_mac, mac, 6);
    c->discover_type = device_type;
    snprintf(c->discover_model, sizeof(c->discover_model), "%s", model);
    c->discover_fw = fw;
    c->discover_caps = *caps;
    cap_order(c, 'V');
}

static void cap_dirty(void *user)
{
    ((struct capture *)user)->dirty_count++;
}

static void cap_done(void *user, const uint8_t node_id[6],
                     const uint8_t correlation[6], uint8_t status,
                     uint8_t error_code)
{
    struct capture *c = user;
    (void)node_id;
    if (c->done_count < 16) {
        c->done_status[c->done_count] = status;
        c->done_error[c->done_count] = error_code;
        memcpy(c->done_corr[c->done_count], correlation, 6);
    }
    c->done_count++;
    cap_order(c, 'D');
}

/* ---------------- 网关 fixture ---------------- */

struct fixture {
    struct ajp1_registry reg;
    struct ajp1_gateway gw;
    struct capture cap;
};

/* hub_boot_counter=7（与向量 V2 一致），channel=6，hub_caps=0x07，
 * hub 身份种子 0x20..0x3F（与向量 V3 一致）。 */
static void fixture_init(struct fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    ajp1_registry_init(&fx->reg);
    fx->cap.store_result = true;
    fx->cap.rand_seed = 0x40;
    struct ajp1_gateway_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.hub_node_id, HUB_NODE, 6);
    memcpy(cfg.hub_mac, HUB_MAC, 6);
    for (int i = 0; i < 32; i++)
        cfg.hub_ed_priv[i] = (uint8_t)(0x20 + i);
    cfg.hub_boot_counter = 7;
    cfg.channel = 6;
    cfg.hub_caps = 0x07;
    cfg.send = cap_send;
    cfg.rand = cap_rand;
    cfg.user = &fx->cap;
    cfg.store_event = cap_store;
    cfg.on_event = cap_event;
    cfg.on_gen_event = cap_gen;
    cfg.on_discover = cap_discover;
    cfg.on_registry_dirty = cap_dirty;
    cfg.on_command_done = cap_done;
    ajp1_gateway_init(&fx->gw, &cfg, &fx->reg);
}

/* 加入一台已配对设备（向量公共密钥/home），down_seq 可指定。 */
static struct ajp1_device_record *fixture_add_device(struct fixture *fx,
                                                     uint32_t down_seq)
{
    memcpy(fx->reg.home_id, HOME_ID, 16);
    fx->reg.home_id_set = true;
    struct ajp1_device_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.used = true;
    memcpy(rec.node_id, DEV_NODE, 6);
    memcpy(rec.mac, DEV_MAC, 6);
    fill_device_key(rec.device_key);
    rec.key_epoch = 0;
    rec.device_type = 0;
    rec.neg_schema = 1;
    rec.room = 0;
    rec.pair_level = 2;
    rec.down_seq = down_seq;
    rec.down_boot = 7;
    rec.epoch_start_hub_counter = 7;
    rec.epoch_start_available = true;
    return ajp1_registry_upsert(&fx->reg, &rec);
}

static struct ajp1_session_ctx dev_ctx(void)
{
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    fill_device_key(ctx.device_key);
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, DEV_NODE, 6);
    ctx.key_epoch = 0;
    return ctx;
}

/* 以设备身份 seal 一帧上行 Data。 */
static size_t seal_up(uint8_t *out, uint16_t boot, uint32_t seq,
                      uint8_t flags, const uint8_t *pt, size_t pt_len)
{
    struct ajp1_session_ctx ctx = dev_ctx();
    uint8_t key[16];
    if (!ajp1_session_key(&ctx, AJP1_DIR_UP, boot, key))
        return 0;
    struct ajp1_hdr h;
    memset(&h, 0, sizeof(h));
    h.type = AJP1_FT_DATA;
    h.flags = flags;
    h.ttl = 1;
    memcpy(h.peer_id, DEV_NODE, 6);
    h.boot = boot;
    h.seq = seq;
    h.len = (uint16_t)pt_len;
    return ajp1_frame_seal(key, &h, pt, pt_len, out, AJP1_MTU);
}

/* 解开捕获的下行帧（SessionKey_Down，hub_boot=7）。 */
static bool open_down(const uint8_t *frame, size_t len, uint8_t *pt,
                      struct ajp1_hdr *hdr)
{
    struct ajp1_session_ctx ctx = dev_ctx();
    uint8_t key[16];
    if (!ajp1_session_key(&ctx, AJP1_DIR_DOWN, 7, key))
        return false;
    return ajp1_frame_open(key, frame, len, pt, AJP1_MAX_PAYLOAD, hdr) ==
           AJP1_OK;
}

/* 简单事件 CBOR {0:type,1:event,3:level}（无 data） */
static size_t cbor_event(uint8_t *out, uint8_t type, uint8_t event,
                         uint8_t level)
{
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, out, 32);
    ajp1_cbor_put_map_hdr(&w, 3);
    ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, type);
    ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, event);
    ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, level);
    return ajp1_cbor_writer_finish(&w);
}

/* ---------------- 注册表测试 ---------------- */

static struct ajp1_device_record make_rec(const uint8_t node[6],
                                          const uint8_t mac[6])
{
    struct ajp1_device_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.used = true;
    memcpy(rec.node_id, node, 6);
    memcpy(rec.mac, mac, 6);
    fill_device_key(rec.device_key);
    rec.pair_level = 2;
    rec.neg_schema = 1;
    return rec;
}

static void test_registry_alloc(void)
{
    g_group = "[REG-ALLOC]";
    printf("[REG-ALLOC] node_id 分配/冲突/墓碑\n");
    struct ajp1_registry reg;
    ajp1_registry_init(&reg);
    uint8_t out[6];
    const uint8_t mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    check(ajp1_registry_allocate_node_id(&reg, HUB_NODE, mac, out) &&
              memcmp(out, mac, 6) == 0,
          "默认取 MAC");
    /* 与现有记录冲突 -> 末字节递增 */
    struct ajp1_device_record rec = make_rec(mac, mac);
    check(ajp1_registry_upsert(&reg, &rec) != NULL, "upsert 首条");
    check(ajp1_registry_allocate_node_id(&reg, HUB_NODE, mac, out) &&
              out[5] == 0x67 && memcmp(out, mac, 5) == 0,
          "冲突末字节递增");
    /* 与 hub 冲突 */
    ajp1_registry_init(&reg);
    check(ajp1_registry_allocate_node_id(&reg, mac, mac, out) &&
              out[5] == 0x67,
          "与 hub 冲突递增");
    /* 全零/广播跳过 */
    const uint8_t zero[6] = {0};
    const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    check(ajp1_registry_allocate_node_id(&reg, HUB_NODE, zero, out) &&
              out[5] == 1 && memcmp(out, zero, 5) == 0,
          "全零跳过");
    check(ajp1_registry_allocate_node_id(&reg, HUB_NODE, ff, out) &&
              out[5] == 0 && memcmp(out, ff, 5) == 0,
          "广播跳过");
    /* 末字节回绕：...FF 已占用 -> ...00 */
    const uint8_t mac_ff[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0xFF};
    rec = make_rec(mac_ff, mac_ff);
    ajp1_registry_upsert(&reg, &rec);
    check(ajp1_registry_allocate_node_id(&reg, HUB_NODE, mac_ff, out) &&
              out[5] == 0x00,
          "末字节递增回绕");
    /* 墓碑不复用：吊销后同 MAC 分配到递增地址 */
    ajp1_registry_init(&reg);
    rec = make_rec(mac, mac);
    ajp1_registry_upsert(&reg, &rec);
    check(ajp1_registry_revoke(&reg, mac), "吊销成功");
    check(ajp1_registry_find(&reg, mac) == NULL &&
              ajp1_registry_count(&reg) == 0,
          "吊销后记录消失");
    check(ajp1_registry_is_tombstoned(&reg, mac), "node_id 入墓碑");
    check(ajp1_registry_allocate_node_id(&reg, HUB_NODE, mac, out) &&
              out[5] == 0x67,
          "墓碑不复用");
    check(!ajp1_registry_revoke(&reg, mac), "重复吊销返回 false");
    /* find_mac / 覆盖 / 表满 */
    ajp1_registry_init(&reg);
    for (int i = 0; i < 16; i++) {
        uint8_t node[6] = {0x11, 0x22, 0x33, 0x44, 0x55, (uint8_t)i};
        rec = make_rec(node, node);
        check(ajp1_registry_upsert(&reg, &rec) != NULL, "填满 16 条");
    }
    const uint8_t extra[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x7F};
    rec = make_rec(extra, extra);
    check(ajp1_registry_upsert(&reg, &rec) == NULL, "表满拒绝新记录");
    const uint8_t first[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x00};
    rec = make_rec(first, extra);
    rec.key_epoch = 9;
    struct ajp1_device_record *p = ajp1_registry_upsert(&reg, &rec);
    check(p && p->key_epoch == 9 && ajp1_registry_count(&reg) == 16,
          "表满时同 node_id 覆盖");
    check(ajp1_registry_find_mac(&reg, extra) == p, "find_mac 命中");
}

static void test_registry_serialize(void)
{
    g_group = "[REG-SER]";
    printf("[REG-SER] 注册表序列化往返/严格校验\n");
    check(ajp1_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u,
          "CRC32 已知值");
    struct ajp1_registry reg;
    ajp1_registry_init(&reg);
    memcpy(reg.home_id, HOME_ID, 16);
    reg.home_id_set = true;
    struct ajp1_device_record rec = make_rec(DEV_NODE, DEV_MAC);
    rec.key_epoch = 3;
    rec.device_type = 4;
    rec.caps.ble = true;
    rec.caps.relay = true;
    rec.caps.schema_version = 1;
    rec.room = 2;
    rec.replay_up.established = true;
    rec.replay_up.boot = 5;
    rec.replay_up.highest = 12345;
    rec.replay_up.bitmap = 0xDEADBEEFCAFEF00Dull;
    rec.baseline_up.established = true;
    rec.baseline_up.guard_boot = 0xFF01;
    rec.baseline_up.last_boot = 0xFF10;
    rec.baseline_up.wrapped = true;
    rec.down_seq = 777;
    rec.down_boot = 7;
    rec.epoch_start_hub_counter = 0x00010007u;
    rec.epoch_start_available = true;
    rec.route_valid = true;
    memcpy(rec.route_relay_node, HUB_NODE, 6);
    ajp1_registry_upsert(&reg, &rec);
    const uint8_t tomb[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01};
    memcpy(reg.tombstones[0], tomb, 6);
    reg.tombstone_count = 1;

    uint8_t blob[AJP1_REGISTRY_BLOB_MAX];
    size_t n = ajp1_registry_serialize(&reg, blob, sizeof(blob));
    check(n == 24 + 208 + 6, "blob 定长（v3 记录 208B）");
    check(ajp1_registry_serialize(&reg, blob, n - 1) == 0,
          "缓冲不足返回 0");
    struct ajp1_registry reg2;
    ajp1_registry_init(&reg2);
    check(ajp1_registry_deserialize(&reg2, blob, n), "反序列化成功");
    struct ajp1_device_record *r = ajp1_registry_find(&reg2, DEV_NODE);
    check(r && r->key_epoch == 3 && r->device_type == 4 && r->room == 2 &&
              r->caps.ble && !r->caps.battery && r->caps.relay &&
              r->caps.schema_version == 1,
          "字段往返（枚举/caps）");
    check(r && r->replay_up.established && r->replay_up.boot == 5 &&
              r->replay_up.highest == 12345 &&
              r->replay_up.bitmap == 0xDEADBEEFCAFEF00Dull &&
              r->baseline_up.guard_boot == 0xFF01 &&
              r->baseline_up.last_boot == 0xFF10 && r->baseline_up.wrapped,
          "重放窗口/基线往返");
    check(r && r->down_seq == 777 && r->down_boot == 7 &&
              r->epoch_start_hub_counter == 0x00010007u &&
              r->epoch_start_available && !r->online &&
              r->last_seen_ms == 0,
          "下行计数/epoch 起始往返，运行时状态清零");
    check(reg2.home_id_set && memcmp(reg2.home_id, HOME_ID, 16) == 0 &&
              ajp1_registry_is_tombstoned(&reg2, tomb),
          "home_id/墓碑往返");
    check(r && r->route_valid &&
              memcmp(r->route_relay_node, HUB_NODE, 6) == 0,
          "中继路由往返（§11.3）");
    /* v1 blob 只读兼容：ver=1 + 84B 记录（无路由段） */
    {
        uint8_t v1[24 + 84 + 6];
        memcpy(v1, blob, 24);
        v1[4] = 1;
        memcpy(v1 + 24, blob + 24, 84);
        memcpy(v1 + 24 + 84, blob + 24 + 208, 6);
        struct ajp1_registry regv1;
        ajp1_registry_init(&regv1);
        check(ajp1_registry_deserialize(&regv1, v1, sizeof(v1)),
              "v1 blob 反序列化兼容");
        struct ajp1_device_record *rv =
            ajp1_registry_find(&regv1, DEV_NODE);
        check(rv && !rv->route_valid && rv->key_epoch == 3,
              "v1 路由清零、其余字段不丢");
    }
    /* v2 blob 只读兼容：ver=2 + 91B 记录（无 Rekey 块） */
    {
        uint8_t v2[24 + 91 + 6];
        memcpy(v2, blob, 24);
        v2[4] = 2;
        memcpy(v2 + 24, blob + 24, 91);
        memcpy(v2 + 24 + 91, blob + 24 + 208, 6);
        struct ajp1_registry regv2;
        ajp1_registry_init(&regv2);
        check(ajp1_registry_deserialize(&regv2, v2, sizeof(v2)),
              "v2 blob 反序列化兼容");
        struct ajp1_device_record *rv =
            ajp1_registry_find(&regv2, DEV_NODE);
        check(rv && rv->route_valid && !rv->rekey.pending &&
                  !rv->old_epoch_retained && rv->key_epoch == 3,
              "v2 路由保留、Rekey 块清零");
    }
    /* 严格校验负例 */
    check(!ajp1_registry_deserialize(&reg2, blob, n - 1), "截断拒绝");
    uint8_t bad[AJP1_REGISTRY_BLOB_MAX];
    memcpy(bad, blob, n);
    bad[0] = 'X';
    check(!ajp1_registry_deserialize(&reg2, bad, n), "magic 错拒绝");
    memcpy(bad, blob, n);
    bad[22] = 17;
    check(!ajp1_registry_deserialize(&reg2, bad, n), "count 超限拒绝");
    /* room 枚举越界（经序列化产生） */
    reg.devices[0].room = 9;
    n = ajp1_registry_serialize(&reg, blob, sizeof(blob));
    check(!ajp1_registry_deserialize(&reg2, blob, n), "room 越界拒绝");
    reg.devices[0].room = 2;
    /* node_id 重复 */
    reg.devices[1] = reg.devices[0];
    n = ajp1_registry_serialize(&reg, blob, sizeof(blob));
    check(!ajp1_registry_deserialize(&reg2, blob, n), "node_id 重复拒绝");
    memset(&reg.devices[1], 0, sizeof(reg.devices[1]));
    /* 墓碑与现役重叠 */
    memcpy(reg.tombstones[0], DEV_NODE, 6);
    n = ajp1_registry_serialize(&reg, blob, sizeof(blob));
    check(!ajp1_registry_deserialize(&reg2, blob, n),
          "墓碑与现役重叠拒绝");
    /* 失败不破坏现有注册表 */
    check(ajp1_registry_find(&reg2, DEV_NODE) != NULL,
          "反序列化失败保留旧表");
}

/* 内存双槽（掉电模拟：truncate_next 时只写一半） */
struct mem_slots {
    uint8_t data[2][8192];
    size_t len[2];
    bool truncate_next;
};

static bool mem_read(void *user, int slot, uint8_t *buf, size_t cap,
                     size_t *len_out)
{
    struct mem_slots *m = user;
    if (slot < 0 || slot > 1 || m->len[slot] > cap)
        return false;
    memcpy(buf, m->data[slot], m->len[slot]);
    *len_out = m->len[slot];
    return true;
}

static bool mem_write(void *user, int slot, const uint8_t *buf, size_t len)
{
    struct mem_slots *m = user;
    if (slot < 0 || slot > 1)
        return false;
    size_t n = len;
    if (m->truncate_next) {
        n = len / 2; /* 掉电写一半 */
        m->truncate_next = false;
    }
    memcpy(m->data[slot], buf, n);
    m->len[slot] = n;
    return true;
}

static void test_dual_slot(void)
{
    g_group = "[SLOT]";
    printf("[SLOT] 双槽保存/加载/坏槽回落/掉电模拟\n");
    struct mem_slots m;
    memset(&m, 0, sizeof(m));
    struct ajp1_dual_slot ds = {.read = mem_read,
                                .write = mem_write,
                                .user = &m,
                                .slot_cap = 8192,
                                .active_slot = -1,
                                .generation = 0};
    uint8_t out[256];
    size_t out_len = 0;
    check(!ajp1_dual_slot_load(&ds, out, sizeof(out), &out_len),
          "空槽 load 失败（首次启动）");
    check(ajp1_dual_slot_save(&ds, (const uint8_t *)"hello", 5),
          "首次 save");
    int first_slot = ds.active_slot;
    check(ds.generation == 1, "generation=1");
    check(ajp1_dual_slot_save(&ds, (const uint8_t *)"world!", 6),
          "第二次 save");
    check(ds.active_slot != first_slot && ds.generation == 2,
          "写另一槽 generation 递增");
    check(ajp1_dual_slot_load(&ds, out, sizeof(out), &out_len) &&
              out_len == 6 && memcmp(out, "world!", 6) == 0,
          "load 取 generation 大者");
    /* 活动槽损坏 -> 回落旧槽 */
    m.data[ds.active_slot][10] ^= 0xFF;
    check(ajp1_dual_slot_load(&ds, out, sizeof(out), &out_len) &&
              out_len == 5 && memcmp(out, "hello", 5) == 0,
          "坏槽回落旧槽");
    /* 掉电模拟：写一半截断，save 读回校验失败，load 仍旧值 */
    m.truncate_next = true;
    check(!ajp1_dual_slot_save(&ds, (const uint8_t *)"new-data", 8),
          "写一半 save 失败");
    check(ajp1_dual_slot_load(&ds, out, sizeof(out), &out_len) &&
              out_len == 5 && memcmp(out, "hello", 5) == 0,
          "掉电后回落旧槽");
    /* 未 load 直接 save：先探测存量 generation，不被旧数据盖掉 */
    struct ajp1_dual_slot ds2 = {.read = mem_read,
                                 .write = mem_write,
                                 .user = &m,
                                 .slot_cap = 8192,
                                 .active_slot = -1,
                                 .generation = 0};
    check(ajp1_dual_slot_save(&ds2, (const uint8_t *)"third", 5),
          "未 load 直接 save");
    check(ajp1_dual_slot_load(&ds2, out, sizeof(out), &out_len) &&
              out_len == 5 && memcmp(out, "third", 5) == 0,
          "新数据不被旧 generation 盖掉");
    /* 两槽皆坏 */
    m.data[0][0] = 'X';
    m.data[1][0] = 'X';
    check(!ajp1_dual_slot_load(&ds2, out, sizeof(out), &out_len),
          "两槽皆坏 load 失败");
    /* 超槽容量 */
    struct ajp1_dual_slot small = {.read = mem_read,
                                   .write = mem_write,
                                   .user = &m,
                                   .slot_cap = 32,
                                   .active_slot = -1,
                                   .generation = 0};
    uint8_t big[100] = {0};
    check(!ajp1_dual_slot_save(&small, big, sizeof(big)),
          "payload 超槽容量拒绝");
    /* 注册表 blob 经双槽往返 */
    struct ajp1_registry reg;
    ajp1_registry_init(&reg);
    struct ajp1_device_record rec = make_rec(DEV_NODE, DEV_MAC);
    ajp1_registry_upsert(&reg, &rec);
    uint8_t blob[AJP1_REGISTRY_BLOB_MAX];
    size_t bn = ajp1_registry_serialize(&reg, blob, sizeof(blob));
    memset(&m, 0, sizeof(m));
    struct ajp1_dual_slot ds3 = {.read = mem_read,
                                 .write = mem_write,
                                 .user = &m,
                                 .slot_cap = 8192,
                                 .active_slot = -1,
                                 .generation = 0};
    check(ajp1_dual_slot_save(&ds3, blob, bn), "注册表 blob 存槽");
    uint8_t blob2[AJP1_REGISTRY_BLOB_MAX];
    size_t bn2 = 0;
    struct ajp1_registry reg2;
    ajp1_registry_init(&reg2);
    check(ajp1_dual_slot_load(&ds3, blob2, sizeof(blob2), &bn2) &&
              ajp1_registry_deserialize(&reg2, blob2, bn2) &&
              ajp1_registry_find(&reg2, DEV_NODE) != NULL,
          "注册表双槽往返");
}

static void test_pairing_record(void)
{
    g_group = "[PAIR-REC]";
    printf("[PAIR-REC] 设备侧配对记录序列化/CRC\n");
    struct ajp1_pairing_record rec;
    memset(&rec, 0, sizeof(rec));
    memcpy(rec.hub_node_id, HUB_NODE, 6);
    memcpy(rec.hub_mac, HUB_MAC, 6);
    for (int i = 0; i < 32; i++)
        rec.hub_pubkey[i] = (uint8_t)(0x80 + i);
    memcpy(rec.dev_node_id, DEV_NODE, 6);
    fill_device_key(rec.device_key);
    rec.key_epoch = 0x0102;
    memcpy(rec.home_id, HOME_ID, 16);
    rec.last_channel = 6;
    rec.neg_schema = 1;
    uint8_t buf[AJP1_PAIRING_RECORD_LEN];
    size_t n = ajp1_pairing_record_serialize(&rec, buf);
    check(n == AJP1_PAIRING_RECORD_LEN && n == 108, "定长 108B");
    struct ajp1_pairing_record rec2;
    check(ajp1_pairing_record_deserialize(&rec2, buf, n) &&
              memcmp(rec2.hub_node_id, HUB_NODE, 6) == 0 &&
              memcmp(rec2.hub_pubkey, rec.hub_pubkey, 32) == 0 &&
              rec2.key_epoch == 0x0102 && rec2.last_channel == 6 &&
              rec2.neg_schema == 1 &&
              memcmp(rec2.device_key, rec.device_key, 32) == 0,
          "往返字段一致");
    buf[20] ^= 1;
    check(!ajp1_pairing_record_deserialize(&rec2, buf, n),
          "CRC 坏拒绝");
    buf[20] ^= 1;
    buf[AJP1_PAIRING_RECORD_LEN - 6] = 'X';
    check(!ajp1_pairing_record_deserialize(&rec2, buf, n),
          "slot_magic 坏拒绝");
    check(!ajp1_pairing_record_deserialize(&rec2, buf, n - 1),
          "长度错拒绝");
}

/* ---------------- 网关测试 ---------------- */

/* 向量 V1 上行跌倒帧 / V2 下行 STORED ACK（规范 §15.1/§15.2） */
static const char *V1_FRAME =
    "4A130E01246F28ABCDEF000300000080000E7C4CB93B70708C03F956F19507EE"
    "9789794164640896A2E298DB095D1363";
static const char *V2_FRAME =
    "4A141601246F28ABCDEF00070000002A000CE19FFF4A3ECE36168BAD33C3"
    "E0922828EE7BEADEF1479EC51BD45BBD";

static void test_gw_fall_ack(void)
{
    g_group = "[GW-FALL]";
    printf("[GW-FALL] 合法跌倒事件出口 + STORED ACK 逐字节\n");
    struct fixture fx;
    fixture_init(&fx);
    fixture_add_device(&fx, 42); /* down_seq=42 与向量 V2 对齐 */
    uint8_t frame[250];
    size_t n = unhex(V1_FRAME, frame);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.cap.event_count == 1 && fx.cap.store_count == 1,
          "事件出口一次");
    check(strcmp(fx.cap.order, "SE") == 0, "store 在 on_event 之前");
    check(fx.cap.last_event.event == 3 && fx.cap.last_event.level == 3 &&
              fx.cap.last_event.boot == 3 && fx.cap.last_event.seq == 128 &&
              memcmp(fx.cap.last_event.node_id, DEV_NODE, 6) == 0,
          "事件字段");
    uint8_t expect_id[14];
    memcpy(expect_id, DEV_NODE, 6);
    memset(expect_id + 6, 0, 8);
    expect_id[9] = 3;   /* boot */
    expect_id[13] = 128; /* seq */
    check(memcmp(fx.cap.last_event.event_id, expect_id, 14) == 0,
          "event_id 14B 拼装");
    check(fx.cap.sent_count == 1 &&
              hex_eq(fx.cap.sent[0].frame, fx.cap.sent[0].len, V2_FRAME),
          "ACK 与向量 V2 逐字节一致");
    check(memcmp(fx.cap.sent[0].mac, DEV_MAC, 6) == 0, "ACK 定向设备 MAC");
    check(fx.gw.stat.rx_event_ok == 1 && fx.gw.stat.tx_ack == 1,
          "计数 rx_event_ok/tx_ack");
    check(fx.cap.dirty_count >= 1, "基线/窗口推进触发 dirty");
    /* 重放同一帧：丢弃，无第二事件/ACK */
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000);
    check(fx.cap.event_count == 1 && fx.cap.sent_count == 1 &&
              fx.gw.stat.rx_replay == 1,
          "重放丢弃");
    /* store 失败 -> RECEIVED；无 ACK_REQ -> 不回 ACK */
    fixture_init(&fx);
    fixture_add_device(&fx, 42);
    fx.cap.store_result = false;
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    uint8_t pt[216];
    struct ajp1_hdr hdr;
    check(fx.cap.sent_count == 1 &&
              open_down(fx.cap.sent[0].frame, fx.cap.sent[0].len, pt,
                        &hdr) &&
              hdr.len == 12 && pt[6] == 0 && pt[7] == 0 &&
              pt[10] == 0 && pt[11] == 0,
          "store 失败回 RECEIVED");
    fixture_init(&fx);
    fixture_add_device(&fx, 0);
    uint8_t cbor[32];
    size_t clen = cbor_event(cbor, 0, 26, 0); /* heartbeat L0 */
    uint8_t f2[250];
    size_t n2 = seal_up(f2, 3, 0, 0, cbor, clen); /* flags 无 ACK_REQ */
    ajp1_gateway_rx(&fx.gw, f2, n2, DEV_MAC, 1000);
    check(fx.cap.event_count == 1 && fx.cap.sent_count == 0,
          "无 ACK_REQ 不回 ACK");
    /* WRAP 自检不可用：事件照收，ACK 不发 */
    fixture_init(&fx);
    struct ajp1_device_record *rec = fixture_add_device(&fx, 42);
    rec->epoch_start_available = false;
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.cap.event_count == 1 && fx.cap.sent_count == 0 &&
              fx.gw.stat.tx_ack == 0,
          "epoch 起始计数不可用时禁发 ACK");
}

static void test_gw_rejects(void)
{
    g_group = "[GW-REJECT]";
    printf("[GW-REJECT] 未配对/AEAD 篡改/坏帧/方向错误\n");
    struct fixture fx;
    fixture_init(&fx);
    fixture_add_device(&fx, 0);
    uint8_t frame[250];
    size_t n = unhex(V1_FRAME, frame);
    /* 未配对 peer：改 peer_id（查表先于 AES，不碰解密） */
    uint8_t f2[250];
    memcpy(f2, frame, n);
    f2[9] ^= 0xFF;
    ajp1_gateway_rx(&fx.gw, f2, n, DEV_MAC, 1000);
    check(fx.gw.stat.rx_unknown_peer == 1 && fx.cap.event_count == 0 &&
              fx.cap.sent_count == 0,
          "未配对 peer 丢弃");
    /* AEAD 篡改 */
    memcpy(f2, frame, n);
    f2[20] ^= 1;
    ajp1_gateway_rx(&fx.gw, f2, n, DEV_MAC, 1000);
    check(fx.gw.stat.rx_aead_fail == 1 && fx.cap.event_count == 0,
          "AEAD 篡改丢弃");
    /* 坏 magic */
    memcpy(f2, frame, n);
    f2[0] = 0x00;
    ajp1_gateway_rx(&fx.gw, f2, n, DEV_MAC, 1000);
    check(fx.gw.stat.rx_bad_frame == 1, "坏帧计数");
    /* 方向错误：Relay / ACK 上行 / Beacon 上行 / Data 下行 */
    struct ajp1_hdr h;
    memset(&h, 0, sizeof(h));
    h.ttl = 1;
    memcpy(h.peer_id, DEV_NODE, 6);
    uint8_t raw[250];
    h.type = AJP1_FT_RELAY;
    h.flags = 0;
    h.len = 0;
    ajp1_hdr_encode(&h, raw);
    memset(raw + 18, 0, 16);
    ajp1_gateway_rx(&fx.gw, raw, 34, DEV_MAC, 1000);
    check(fx.gw.stat.rx_relay_dropped == 1, "Relay 计数丢弃");
    h.type = AJP1_FT_ACK;
    h.flags = AJP1_FL_DOWN;
    h.len = 12;
    ajp1_hdr_encode(&h, raw);
    memset(raw + 18, 0, 28);
    ajp1_gateway_rx(&fx.gw, raw, 46, DEV_MAC, 1000);
    h.type = AJP1_FT_BEACON;
    h.flags = 0;
    h.len = 35;
    memcpy(h.peer_id, HUB_NODE, 6);
    ajp1_hdr_encode(&h, raw);
    memset(raw + 18, 0, 35 + 64);
    ajp1_gateway_rx(&fx.gw, raw, 18 + 35 + 64, DEV_MAC, 1000);
    uint8_t cbor[32];
    size_t clen = cbor_event(cbor, 0, 26, 0);
    size_t n3 = seal_up(raw, 3, 0, AJP1_FL_DOWN, cbor, clen);
    ajp1_gateway_rx(&fx.gw, raw, n3, DEV_MAC, 1000);
    check(fx.gw.stat.rx_bad_frame == 4 && fx.cap.event_count == 0,
          "ACK/Beacon/Data下行 方向错误丢弃");
}

static void test_gw_cbor_checks(void)
{
    g_group = "[GW-CBOR]";
    printf("[GW-CBOR] level 不一致/必填键/命令区上行/cap 更新\n");
    struct fixture fx;
    fixture_init(&fx);
    struct ajp1_device_record *rec = fixture_add_device(&fx, 0);
    uint8_t frame[250], cbor[64];
    /* level 不一致：flags L2，CBOR fall level=3 */
    size_t clen = unhex("A40000010302A2000001185C0303", cbor);
    size_t n = seal_up(frame, 3, 0, (2u << 1) | AJP1_FL_ACK_REQ, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.cap.event_count == 0 && fx.cap.sent_count == 0 &&
              fx.gw.stat.rx_bad_cbor == 1,
          "level 不一致丢弃");
    /* fall_confirmed 缺 conf 必填键 */
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, cbor, sizeof(cbor));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 3);
    clen = ajp1_cbor_writer_finish(&w);
    n = seal_up(frame, 3, 1, (3u << 1), cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.gw.stat.rx_bad_cbor == 2 && fx.cap.event_count == 0,
          "必填 data 键缺失丢弃");
    /* 命令区上行 0x40/0x46 / 网关事件 30 一律丢弃；
     * 0x45 是合法回复方向，畸形回复计 rekey_rejected */
    const uint8_t bad_events[3] = {0x40, 0x46, 30};
    for (int i = 0; i < 3; i++) {
        clen = cbor_event(cbor, 0, bad_events[i], 0);
        n = seal_up(frame, 3, (uint32_t)(2 + i), 0, cbor, clen);
        ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    }
    check(fx.gw.stat.rx_bad_cbor == 5 && fx.cap.event_count == 0,
          "命令区/网关事件上行丢弃");
    clen = cbor_event(cbor, 0, 0x45, 0);
    n = seal_up(frame, 3, 5, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.gw.stat.rekey_rejected == 1 && fx.cap.event_count == 0,
          "畸形 0x45 回复拒绝计数");
    /* cap map 更新记录能力 + device_type 更新 */
    ajp1_cbor_writer_init(&w, cbor, sizeof(cbor));
    ajp1_cbor_put_map_hdr(&w, 5);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 2); /* switch */
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 26);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 17); ajp1_cbor_put_uint(&w, 85);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 4);
    ajp1_cbor_put_map_hdr(&w, 5);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_bool(&w, false);
    ajp1_cbor_put_uint(&w, 2); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_bool(&w, false);
    ajp1_cbor_put_uint(&w, 4); ajp1_cbor_put_uint(&w, 1);
    clen = ajp1_cbor_writer_finish(&w);
    n = seal_up(frame, 3, 10, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.cap.event_count == 1 && rec->caps.ble && !rec->caps.battery &&
              rec->caps.relay && rec->caps.schema_version == 1 &&
              rec->device_type == 2,
          "cap map/类型更新记录");
}

static void test_gw_discover_probe(void)
{
    g_group = "[GW-DISC-PROBE]";
    printf("[GW-DISC-PROBE] Discover 回调 / Probe 应答\n");
    struct fixture fx;
    fixture_init(&fx);
    fixture_add_device(&fx, 0);
    /* Discover：规范 §6 示例 CBOR（RD-01） */
    uint8_t payload[64];
    size_t plen = unhex("A40000016552442D303102186603A500F501F502F403F50401",
                        payload);
    struct ajp1_hdr h;
    memset(&h, 0, sizeof(h));
    h.type = AJP1_FT_DISCOVER;
    h.flags = 0;
    h.ttl = 1;
    memcpy(h.peer_id, DEV_MAC, 6);
    h.len = (uint16_t)plen;
    uint8_t frame[250];
    ajp1_hdr_encode(&h, frame);
    memcpy(frame + 18, payload, plen);
    ajp1_gateway_rx(&fx.gw, frame, 18 + plen, DEV_MAC, 1000);
    check(fx.cap.discover_count == 1 && fx.cap.discover_type == 0 &&
              strcmp(fx.cap.discover_model, "RD-01") == 0 &&
              fx.cap.discover_fw == 102 && fx.cap.discover_caps.ble &&
              fx.cap.discover_caps.battery &&
              !fx.cap.discover_caps.relay &&
              fx.cap.discover_caps.local_alarm &&
              memcmp(fx.cap.discover_mac, DEV_MAC, 6) == 0,
          "Discover 回调字段");
    check(fx.gw.stat.rx_discover == 1, "rx_discover 计数");
    /* 格式错 Discover */
    h.len = 2;
    ajp1_hdr_encode(&h, frame);
    frame[18] = 0xA4;
    frame[19] = 0x00;
    ajp1_gateway_rx(&fx.gw, frame, 20, DEV_MAC, 1000);
    check(fx.gw.stat.rx_bad_cbor == 1 && fx.cap.discover_count == 1,
          "坏 Discover 丢弃计数");
    /* Probe：载荷 target_hub，ACK 带当前信道 */
    struct ajp1_session_ctx ctx = dev_ctx();
    uint8_t key[16];
    ajp1_session_key(&ctx, AJP1_DIR_UP, 3, key);
    memset(&h, 0, sizeof(h));
    h.type = AJP1_FT_PROBE;
    h.flags = AJP1_FL_ACK_REQ;
    h.ttl = 1;
    memcpy(h.peer_id, DEV_NODE, 6);
    h.boot = 3;
    h.seq = 5;
    h.len = 6;
    size_t n = ajp1_frame_seal(key, &h, HUB_NODE, 6, frame, sizeof(frame));
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    uint8_t pt[216];
    struct ajp1_hdr hdr;
    check(fx.cap.sent_count == 1 &&
              open_down(fx.cap.sent[0].frame, fx.cap.sent[0].len, pt,
                        &hdr) &&
              hdr.type == AJP1_FT_ACK && pt[6] == 0 && pt[10] == 6 &&
              pt[3] == 5 && pt[5] == 3,
          "Probe ACK new_channel=当前信道");
    check(fx.gw.stat.rx_probe == 1, "rx_probe 计数");
    /* target_hub 不符静默丢弃 */
    h.seq = 6;
    n = ajp1_frame_seal(key, &h, DEV_NODE, 6, frame, sizeof(frame));
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.cap.sent_count == 1 && fx.gw.stat.rx_bad_frame == 1,
          "Probe target 不符丢弃");
}

static size_t cbor_command_result(uint8_t *out, const uint8_t corr[6],
                                  uint8_t status, uint8_t error)
{
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, out, 64);
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 27);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 3);
    ajp1_cbor_put_uint(&w, 20); ajp1_cbor_put_bytes(&w, corr, 6);
    ajp1_cbor_put_uint(&w, 21); ajp1_cbor_put_uint(&w, status);
    ajp1_cbor_put_uint(&w, 22); ajp1_cbor_put_uint(&w, error);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    return ajp1_cbor_writer_finish(&w);
}

static void test_gw_command(void)
{
    g_group = "[GW-CMD]";
    printf("[GW-CMD] 命令下行/command_result 对账/过期\n");
    struct fixture fx;
    fixture_init(&fx);
    fixture_add_device(&fx, 0);
    /* light_set data {10:state=1, 11:bri=80} */
    uint8_t data[32];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, data, sizeof(data));
    ajp1_cbor_put_map_hdr(&w, 2);
    ajp1_cbor_put_uint(&w, 10); ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, 11); ajp1_cbor_put_uint(&w, 80);
    size_t dlen = ajp1_cbor_writer_finish(&w);
    uint8_t corr[6];
    check(ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x40, data, dlen,
                                    1, 1000, 60000, corr),
          "light_set 下发");
    check(corr[0] == 0 && corr[1] == 7 && corr[5] == 0,
          "correlation=hub_boot||seq");
    check(fx.cap.sent_count == 1 &&
              memcmp(fx.cap.sent[0].mac, DEV_MAC, 6) == 0,
          "命令定向设备 MAC");
    uint8_t pt[216];
    struct ajp1_hdr hdr;
    check(open_down(fx.cap.sent[0].frame, fx.cap.sent[0].len, pt, &hdr) &&
              hdr.type == AJP1_FT_DATA && (hdr.flags & AJP1_FL_DOWN) &&
              AJP1_FLAGS_LEVEL(hdr.flags) == 1 && hdr.boot == 7 &&
              hdr.seq == 0,
          "命令帧头");
    struct ajp1_cbor_node nodes[32];
    size_t used = 0;
    check(ajp1_cbor_decode(pt, hdr.len, nodes, 32, &used) == AJP1_OK,
          "命令 CBOR 可解");
    long ev = ajp1_cbor_map_get(nodes, 0, 1);
    long di = ajp1_cbor_map_get(nodes, 0, 2);
    long st = di >= 0 ? ajp1_cbor_map_get(nodes, (size_t)di, 10) : -1;
    long bri = di >= 0 ? ajp1_cbor_map_get(nodes, (size_t)di, 11) : -1;
    check(ev > 0 && nodes[ev].i == 0x40 && st > 0 && nodes[st].i == 1 &&
              bri > 0 && nodes[bri].i == 80,
          "命令 CBOR 字段");
    /* command_result 对账 */
    uint8_t cbor[64], frame[250];
    size_t clen = cbor_command_result(cbor, corr, 0, 0);
    size_t n = seal_up(frame, 3, 10, AJP1_FL_ACK_REQ, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000);
    check(fx.cap.done_count == 1 && fx.cap.done_status[0] == 0 &&
              memcmp(fx.cap.done_corr[0], corr, 6) == 0,
          "command_result 对账成功");
    check(fx.cap.event_count == 1 && fx.cap.last_event.event == 27,
          "command_result 仍走事件出口");
    /* 重复 result 不再对账 */
    n = seal_up(frame, 3, 11, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000);
    check(fx.cap.done_count == 1, "重复 result 不重复对账");
    /* 过期 */
    check(ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x42, NULL, 0,
                                    0, 2000, 1000, corr),
          "sos_confirm 无 data 下发");
    ajp1_gateway_tick(&fx.gw, 2999);
    check(fx.cap.done_count == 1, "未到期不收尾");
    ajp1_gateway_tick(&fx.gw, 3000);
    check(fx.cap.done_count == 2 && fx.cap.done_status[1] == 2 &&
              fx.cap.done_error[1] == 0x0D,
          "过期 on_command_done status=2");
    /* 拒绝项 */
    check(!ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x45, NULL, 0,
                                     0, 0, 1000, NULL),
          "0x45 无同步落盘回调 fail-closed 拒绝");
    const uint8_t unknown[6] = {1, 2, 3, 4, 5, 6};
    check(!ajp1_gateway_send_command(&fx.gw, unknown, 0x40, data, dlen,
                                     0, 0, 1000, NULL),
          "未知设备拒绝");
    uint8_t not_map[1] = {0x01};
    check(!ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x40, not_map, 1,
                                     0, 0, 1000, NULL),
          "data 非 map 拒绝");
    /* 队列满 */
    fixture_init(&fx);
    fixture_add_device(&fx, 0);
    bool all_ok = true;
    for (int i = 0; i < 8; i++)
        all_ok = all_ok && ajp1_gateway_send_command(
                               &fx.gw, DEV_NODE, 0x44, NULL, 0, 0,
                               0, 60000, NULL);
    check(all_ok && fx.gw.stat.tx_cmd == 8, "队列填满 8 条");
    check(!ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x44, NULL, 0,
                                     0, 0, 60000, NULL),
          "队列满拒绝");
}

static void test_gw_rollback(void)
{
    g_group = "[GW-ROLLBACK]";
    printf("[GW-ROLLBACK] 0x08 定向通知与限流\n");
    struct fixture fx;
    fixture_init(&fx);
    struct ajp1_device_record *rec = fixture_add_device(&fx, 0);
    uint8_t cbor[32], frame[250];
    size_t clen = cbor_event(cbor, 0, 26, 0);
    /* 建立基线 boot=5 */
    size_t n = seal_up(frame, 5, 0, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 1000);
    check(fx.cap.event_count == 1 && rec->baseline_up.last_boot == 5,
          "基线建立 boot=5");
    /* 已认证 boot 倒退帧 -> 0x08 通知 + 事件 32 */
    n = seal_up(frame, 3, 0, AJP1_FL_ACK_REQ, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000);
    uint8_t pt[216];
    struct ajp1_hdr hdr;
    check(fx.cap.sent_count == 1 &&
              open_down(fx.cap.sent[0].frame, fx.cap.sent[0].len, pt,
                        &hdr) &&
              pt[6] == 2 && pt[7] == 0x08 && pt[5] == 3 && pt[3] == 0,
          "定向通知 REJECTED 0x08 ack_boot=倒退值");
    check(fx.cap.gen_count == 1 && fx.cap.gens[0].event == 32 &&
              fx.cap.gens[0].observed_boot == 3 &&
              memcmp(fx.cap.gens[0].node_id, DEV_NODE, 6) == 0,
          "gen_event 32 带 observed_boot");
    check(fx.cap.event_count == 1 && rec->baseline_up.last_boot == 5 &&
              fx.gw.stat.rx_rollback == 1 && fx.gw.stat.tx_notify08 == 1,
          "不更新基线/不进事件出口");
    /* 5 分钟内第二帧：通知与 gen32 都被限流 */
    n = seal_up(frame, 3, 1, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 3000);
    check(fx.cap.sent_count == 1 && fx.cap.gen_count == 1 &&
              fx.gw.stat.rx_rollback == 2,
          "限流内静默丢弃");
    /* 5 分钟后：通知再发，gen32 仍在 1 小时限流内 */
    n = seal_up(frame, 3, 2, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000 + 300000);
    check(fx.cap.sent_count == 2 && fx.cap.gen_count == 1,
          "5 分钟后通知再发/gen32 仍限流");
    /* 1 小时后：gen32 再发 */
    n = seal_up(frame, 3, 3, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000 + 3600000);
    check(fx.cap.sent_count == 3 && fx.cap.gen_count == 2,
          "1 小时后 gen32 再发");
    /* 合法帧不受回滚影响 */
    n = seal_up(frame, 5, 1, 0, cbor, clen);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000 + 3600000);
    check(fx.cap.event_count == 2, "回滚后合法帧照常接受");
}

static void test_gw_beacon_revoke(void)
{
    g_group = "[GW-BEACON-REVOKE]";
    printf("[GW-BEACON-REVOKE] 信标可验签 / 吊销\n");
    struct fixture fx;
    fixture_init(&fx);
    fixture_add_device(&fx, 0);
    check(ajp1_gateway_send_beacon(&fx.gw), "信标发送");
    const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    check(fx.cap.sent_count == 1 &&
              memcmp(fx.cap.sent[0].mac, ff, 6) == 0 &&
              fx.cap.sent[0].len == 117,
          "信标广播 117B（L2 形态）");
    const uint8_t *bf = fx.cap.sent[0].frame;
    check(bf[18] == 6 && bf[19] == 0 && bf[20] == 0x07,
          "信标载荷 channel/pair_window/caps");
    uint8_t priv[32], pub[32];
    for (int i = 0; i < 32; i++)
        priv[i] = (uint8_t)(0x20 + i);
    ajp1_ed25519_pubkey(priv, pub);
    struct ajp1_hdr hdr;
    check(memcmp(bf + 21, pub, 32) == 0 &&
              ajp1_beacon_verify(pub, bf, fx.cap.sent[0].len, &hdr) ==
                  AJP1_OK &&
              hdr.seq == 0 && hdr.boot == 7 &&
              memcmp(hdr.peer_id, HUB_NODE, 6) == 0,
          "信标凭证=hub 公钥且可验签");
    check(ajp1_gateway_send_beacon(&fx.gw) &&
              ajp1_beacon_verify(pub, fx.cap.sent[1].frame,
                                 fx.cap.sent[1].len, &hdr) == AJP1_OK &&
              hdr.seq == 1 && fx.gw.stat.tx_beacon == 2,
          "beacon_seq 递增");
    /* 配对窗口打开后信标 pair_window=1 */
    check(ajp1_gateway_open_pair_window(&fx.gw, "1234", 1000, 60000),
          "打开配对窗口");
    check(ajp1_gateway_send_beacon(&fx.gw) &&
              fx.cap.sent[2].frame[19] == 1,
          "信标 pair_window=1");
    ajp1_gateway_close_pair_window(&fx.gw);
    check(!ajp1_gateway_open_pair_window(&fx.gw, "12a4", 1000, 60000),
          "非数字短码拒绝");
    /* 吊销：gen30 + dirty + 未决命令失败收尾 + 后续帧未知 peer */
    uint8_t corr[6];
    check(ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x44, NULL, 0,
                                    0, 1000, 60000, corr),
          "吊销前下发命令");
    int dirty_before = fx.cap.dirty_count;
    check(ajp1_gateway_revoke(&fx.gw, DEV_NODE), "吊销成功");
    check(fx.cap.gen_count == 1 && fx.cap.gens[0].event == 30 &&
              fx.cap.dirty_count > dirty_before &&
              ajp1_registry_find(&fx.reg, DEV_NODE) == NULL &&
              ajp1_registry_is_tombstoned(&fx.reg, DEV_NODE),
          "gen30/dirty/删记录/墓碑");
    check(fx.cap.done_count == 1 && fx.cap.done_status[0] == 1 &&
              fx.cap.done_error[0] == 0x07,
          "未决命令以吊销失败收尾");
    uint8_t frame[250];
    size_t n = unhex(V1_FRAME, frame);
    ajp1_gateway_rx(&fx.gw, frame, n, DEV_MAC, 2000);
    check(fx.gw.stat.rx_unknown_peer == 1 && fx.cap.event_count == 0,
          "吊销后帧按未知 peer 丢弃");
    check(!ajp1_gateway_revoke(&fx.gw, DEV_NODE), "重复吊销 false");
}

/* ---------------- 真握手对跑（集成 ajp1_pair.c） ----------------
 * 设备侧状态机 send 直达网关 rx；网关 send 进 capture，pump 把
 * 新捕获帧喂回设备侧。验证三条接线：Pair 转发、audit 转 gen31
 * （含解除）、on_paired 写注册表。 */
struct dev_side {
    struct fixture *fx;
    struct ajp1_pair_dev dev;
    int paired_count;
    int failed_count;
    uint8_t fail_code;
    struct ajp1_pair_result result;
    uint8_t rand_seed;
};

static bool dev_send(void *user, const uint8_t mac[6],
                     const uint8_t *frame, size_t len)
{
    struct dev_side *ds = user;
    (void)mac;
    ajp1_gateway_rx(&ds->fx->gw, frame, len, ds->dev.cfg.dev_mac, 5000);
    return true;
}

static bool dev_rand(void *user, uint8_t *out, size_t len)
{
    struct dev_side *ds = user;
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)(ds->rand_seed + i * 7u);
    ds->rand_seed = (uint8_t)(ds->rand_seed + len);
    return true;
}

static void dev_on_paired(void *user, const struct ajp1_pair_result *r)
{
    struct dev_side *ds = user;
    ds->paired_count++;
    ds->result = *r;
}

static void dev_on_failed(void *user, uint8_t error_code)
{
    struct dev_side *ds = user;
    ds->failed_count++;
    ds->fail_code = error_code;
}

static void dev_side_init(struct dev_side *ds, struct fixture *fx,
                          const uint8_t mac[6], uint8_t seed)
{
    memset(ds, 0, sizeof(*ds));
    ds->fx = fx;
    ds->rand_seed = seed;
    struct ajp1_pair_dev_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.dev_mac, mac, 6);
    cfg.dev_boot = 3;
    cfg.send = dev_send;
    cfg.rand = dev_rand;
    cfg.user = ds;
    cfg.on_paired = dev_on_paired;
    cfg.on_failed = dev_on_failed;
    ajp1_pair_dev_init(&ds->dev, &cfg);
}

/* 把网关新捕获的帧逐个喂回设备侧，直到无新帧。 */
static void pump_to_dev(struct dev_side *ds, int *delivered)
{
    while (*delivered < ds->fx->cap.sent_count) {
        int i = (*delivered)++;
        ajp1_pair_dev_rx(&ds->dev, ds->fx->cap.sent[i].frame,
                         ds->fx->cap.sent[i].len, 5000);
    }
}

static void test_gw_pair_wiring(void)
{
    g_group = "[GW-PAIR]";
    printf("[GW-PAIR] 真握手对跑/audit 转 gen31/on_paired 写注册表\n");
    struct fixture fx;
    fixture_init(&fx);
    const uint8_t mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    check(!fx.reg.home_id_set, "配对前 home_id 未设置");
    check(ajp1_gateway_open_pair_window(&fx.gw, "1234", 1000, 300000),
          "打开配对窗口");
    struct dev_side ds;
    dev_side_init(&ds, &fx, mac, 0x30);
    int delivered = 0;
    check(ajp1_pair_dev_start(&ds.dev, HUB_NODE, "1234", 5000),
          "设备发 M1");
    pump_to_dev(&ds, &delivered);
    check(ds.paired_count == 1, "设备侧配对完成");
    struct ajp1_device_record *rec = ajp1_registry_find(&fx.reg, mac);
    check(rec != NULL, "on_paired 写注册表（node_id=MAC）");
    check(rec && rec->key_epoch == 0 && rec->pair_level == 2 &&
              rec->neg_schema == 1 && rec->epoch_start_available &&
              rec->epoch_start_hub_counter == 7 && rec->down_seq == 0 &&
              !rec->replay_up.established &&
              !rec->baseline_up.established,
          "记录字段/epoch 起始/状态重置");
    check(rec && memcmp(rec->device_key, ds.result.device_key, 32) == 0,
          "双端 DeviceKey 一致入表");
    check(fx.reg.home_id_set &&
              memcmp(fx.reg.home_id, ds.result.home_id, 16) == 0,
          "home_id 生成且双端一致");
    check(fx.cap.dirty_count >= 1, "配对触发 dirty");
    uint8_t home_copy[16];
    memcpy(home_copy, fx.reg.home_id, 16);
    /* 错码一台（§7.4 连续失败 3 次锁定）：前 2 次只计数、
     * 无 gen31；第 3 次锁定 -> audit 转 gen31（locked=true） */
    const uint8_t mac_bad[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x99};
    struct dev_side ds_bad;
    dev_side_init(&ds_bad, &fx, mac_bad, 0x50);
    int gen_before = fx.cap.gen_count;
    for (int attempt = 1; attempt <= 3; attempt++) {
        ajp1_pair_dev_start(&ds_bad.dev, HUB_NODE, "9999", 5000);
        pump_to_dev(&ds_bad, &delivered);
        check(ds_bad.failed_count == attempt, "错码设备收到失败");
        if (attempt < 3)
            check(fx.cap.gen_count == gen_before,
                  "前 2 次失败不锁定、无 gen31");
    }
    check(fx.cap.gen_count == gen_before + 1 &&
              fx.cap.gens[gen_before].event == 31 &&
              fx.cap.gens[gen_before].locked &&
              memcmp(fx.cap.gens[gen_before].node_id, mac_bad, 6) == 0,
          "第 3 次失败 audit 锁定转 gen_event 31");
    /* 重配对同 MAC：node_id 不变，epoch+1，状态重置，home 不变 */
    rec->replay_up.established = true;
    rec->replay_up.highest = 99;
    rec->down_seq = 55;
    rec->room = 1;
    struct dev_side ds2;
    dev_side_init(&ds2, &fx, mac, 0x70);
    ajp1_pair_dev_start(&ds2.dev, HUB_NODE, "1234", 5000);
    pump_to_dev(&ds2, &delivered);
    rec = ajp1_registry_find(&fx.reg, mac);
    check(ds2.paired_count == 1 && rec && rec->key_epoch == 1 &&
              !rec->replay_up.established && rec->down_seq == 0 &&
              rec->room == 1 && ajp1_registry_count(&fx.reg) == 1,
          "重配对 epoch+1/node 不变/保留房间");
    check(memcmp(fx.reg.home_id, home_copy, 16) == 0, "home_id 不变");
    /* 第二台设备：allocate 用同一 home */
    const uint8_t mac2[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x77};
    struct dev_side ds3;
    dev_side_init(&ds3, &fx, mac2, 0x90);
    ajp1_pair_dev_start(&ds3.dev, HUB_NODE, "1234", 5000);
    pump_to_dev(&ds3, &delivered);
    check(ds3.paired_count == 1 &&
              ajp1_registry_find(&fx.reg, mac2) != NULL &&
              memcmp(fx.reg.home_id, home_copy, 16) == 0,
          "第二台配对复用 home_id");
    ajp1_gateway_close_pair_window(&fx.gw);
}

int main(void)
{
    test_registry_alloc();
    test_registry_serialize();
    test_dual_slot();
    test_pairing_record();
    test_gw_fall_ack();
    test_gw_rejects();
    test_gw_cbor_checks();
    test_gw_discover_probe();
    test_gw_command();
    test_gw_rollback();
    test_gw_beacon_revoke();
    test_gw_pair_wiring();
    printf("AJP1 registry/gateway host test: 通过 %d 项，失败 %d 项\n",
           g_pass, g_fail);
    return g_fail ? 1 : 0;
}
