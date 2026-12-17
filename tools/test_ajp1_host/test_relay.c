/*
 * AJP1 §11 中继拆封/封装主机测试：默认关门控、合法中继
 * 事件出口、篡改/重放外层丢弃、下行命令经中继封装、
 * V5/V10 向量经网关逐字节。CRL 见 test_crl.c。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_frame.h"
#include "ajp1_gateway.h"
#include "ajp1_keys.h"
#include "ajp1_registry.h"

static int g_pass, g_fail;
static const char *g_group;
static void check(bool ok, const char *name)
{
    if (ok) g_pass++;
    else { g_fail++; printf("  [FAIL] %s %s\n", g_group, name); }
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

static const uint8_t HUB_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xF0};
static const uint8_t HUB_MAC[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xF1};
static const uint8_t DEV_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEF};
static const uint8_t DEV_MAC[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEE};
static const uint8_t RELAY_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0x01};
static const uint8_t RELAY_MAC[6] = {0x24,0x6F,0x28,0xAB,0xCD,0x02};
static const uint8_t HOME_ID[16] = {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,
                                    0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF};
static const char *V5_FRAME =
    "4A160601246F28ABCD0100050000004D003087FD7F9D4862F37CED97E7892354"
    "50A962623649837402C70C8190ED0C7AF3D5C702B05E495E14F547E814EE779E"
    "B84AE852EE8FE1B0D8DE136F79779A1800DE";
static const char *V10_FRAME =
    "4A161601246F28ABCD01000700000067002EE30D57CD2057BEDC44BEBC8352B1"
    "E9E308CCFE2203B96277D231D568C70F5670B1A3037C6EF4A6D97E5489E0920A"
    "EF4CB9E4859299B3512F492168033321";

struct capture {
    struct { uint8_t mac[6]; uint8_t frame[AJP1_MTU]; size_t len; }
        sent[16];
    int sent_count, event_count, gen_count, done_count;
    struct ajp1_gateway_event last_event;
    uint8_t done_status;
    uint8_t rand_seed;
};
static bool cap_send(void *user, const uint8_t mac[6],
                     const uint8_t *frame, size_t len)
{
    struct capture *c = user;
    if (c->sent_count < 16) {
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
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(c->rand_seed + i);
    c->rand_seed = (uint8_t)(c->rand_seed + len);
    return true;
}
static bool cap_store(void *user, const struct ajp1_gateway_event *ev)
{ (void)user; (void)ev; return true; } /* STORED */
static void cap_event(void *user, const struct ajp1_gateway_event *ev)
{ struct capture *c = user; c->event_count++; c->last_event = *ev; }
static void cap_gen(void *user, const struct ajp1_gateway_gen_event *ev)
{ (void)ev; ((struct capture *)user)->gen_count++; }
static void cap_done(void *user, const uint8_t node[6],
                     const uint8_t corr[6], uint8_t status, uint8_t err)
{
    struct capture *c = user;
    (void)node; (void)corr; (void)err;
    c->done_count++; c->done_status = status;
}

struct fixture {
    struct ajp1_registry reg;
    struct ajp1_gateway gw;
    struct capture cap;
};

static void add_device(struct fixture *fx, const uint8_t node[6],
                       const uint8_t mac[6], uint8_t key_fill,
                       bool relay_cap, uint32_t down_seq)
{
    struct ajp1_device_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.used = true;
    memcpy(rec.node_id, node, 6);
    memcpy(rec.mac, mac, 6);
    for (int i = 0; i < 32; i++)
        rec.device_key[i] = key_fill == 0xFF ? (uint8_t)i : key_fill;
    rec.caps.relay = relay_cap;
    rec.neg_schema = 1;
    rec.pair_level = 2;
    rec.down_seq = down_seq;
    rec.down_boot = 7;
    rec.epoch_start_hub_counter = 7;
    rec.epoch_start_available = true;
    ajp1_registry_upsert(&fx->reg, &rec);
}

static void fixture_init(struct fixture *fx, bool relay_enabled)
{
    memset(fx, 0, sizeof(*fx));
    ajp1_registry_init(&fx->reg);
    memcpy(fx->reg.home_id, HOME_ID, 16);
    fx->reg.home_id_set = true;
    fx->cap.rand_seed = 0x40;
    struct ajp1_gateway_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.hub_node_id, HUB_NODE, 6);
    memcpy(cfg.hub_mac, HUB_MAC, 6);
    for (int i = 0; i < 32; i++) cfg.hub_ed_priv[i] = (uint8_t)(0x20 + i);
    cfg.hub_boot_counter = 7;
    cfg.channel = 6;
    cfg.relay_enabled = relay_enabled;
    cfg.send = cap_send;
    cfg.rand = cap_rand;
    cfg.user = &fx->cap;
    cfg.store_event = cap_store;
    cfg.on_event = cap_event;
    cfg.on_gen_event = cap_gen;
    cfg.on_command_done = cap_done;
    ajp1_gateway_init(&fx->gw, &cfg, &fx->reg);
    add_device(fx, DEV_NODE, DEV_MAC, 0xFF, false, 43);
    add_device(fx, RELAY_NODE, RELAY_MAC, 0x33, true, 103);
}

static struct ajp1_session_ctx ctx_for(const uint8_t node[6],
                                       uint8_t key_fill)
{
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 32; i++)
        ctx.device_key[i] = key_fill == 0xFF ? (uint8_t)i : key_fill;
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, node, 6);
    return ctx;
}

/* 设备上行 Data 内层帧 */
static size_t seal_inner(uint8_t *out, uint16_t boot, uint32_t seq,
                         uint8_t flags, const uint8_t *pt, size_t pt_len)
{
    struct ajp1_session_ctx ctx = ctx_for(DEV_NODE, 0xFF);
    uint8_t key[16];
    ajp1_session_key(&ctx, AJP1_DIR_UP, boot, key);
    struct ajp1_hdr h;
    memset(&h, 0, sizeof(h));
    h.type = AJP1_FT_DATA; h.flags = flags; h.ttl = 1;
    memcpy(h.peer_id, DEV_NODE, 6);
    h.boot = boot; h.seq = seq; h.len = (uint16_t)pt_len;
    return ajp1_frame_seal(key, &h, pt, pt_len, out, AJP1_MTU);
}

/* 中继外层封装（peer 可指定，模拟未知中继） */
static size_t seal_outer(uint8_t *out, const uint8_t peer[6],
                         uint16_t boot, uint32_t seq, uint8_t flags,
                         const uint8_t *inner, size_t inner_len)
{
    struct ajp1_session_ctx ctx = ctx_for(RELAY_NODE, 0x33);
    uint8_t key[16];
    ajp1_session_key(&ctx, AJP1_DIR_UP, boot, key);
    struct ajp1_hdr h;
    memset(&h, 0, sizeof(h));
    h.type = AJP1_FT_RELAY; h.flags = flags; h.ttl = 1;
    memcpy(h.peer_id, peer, 6);
    h.boot = boot; h.seq = seq; h.len = (uint16_t)inner_len;
    return ajp1_frame_seal(key, &h, inner, inner_len, out, AJP1_MTU);
}

static bool open_down(const uint8_t *frame, size_t len,
                      const uint8_t node[6], uint8_t key_fill,
                      uint8_t *pt, struct ajp1_hdr *hdr)
{
    struct ajp1_session_ctx ctx = ctx_for(node, key_fill);
    uint8_t key[16];
    ajp1_session_key(&ctx, AJP1_DIR_DOWN, 7, key);
    return ajp1_frame_open(key, frame, len, pt, AJP1_MAX_PAYLOAD,
                           hdr) == AJP1_OK;
}
#define open_outer_down(f, l, pt, h) \
    open_down(f, l, RELAY_NODE, 0x33, pt, h)
#define open_inner_down(f, l, pt, h) \
    open_down(f, l, DEV_NODE, 0xFF, pt, h)

static size_t cbor_fall(uint8_t *out)
{
    /* {0:0,1:3,2:{0:0,1:92},3:3} 与向量 1 同 */
    return unhex("A40000010302A2000001185C0303", out);
}
static size_t cbor_heartbeat(uint8_t *out)
{
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, out, 32);
    ajp1_cbor_put_map_hdr(&w, 3);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 26);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    return ajp1_cbor_writer_finish(&w);
}

/* ---------------- 中继组 ---------------- */

static void test_relay_gate(void)
{
    g_group = "[RELAY-GATE]";
    printf("[RELAY-GATE] 默认关门控丢弃/开门控后可达\n");
    struct fixture fx;
    fixture_init(&fx, false); /* 默认关 */
    uint8_t frame[AJP1_MTU];
    size_t n = unhex(V5_FRAME, frame);
    ajp1_gateway_rx(&fx.gw, frame, n, RELAY_MAC, 1000);
    check(fx.cap.event_count == 0 && fx.gw.stat.rx_relay_dropped == 1 &&
            fx.cap.sent_count == 0, "门控关合法中继帧计数静默丢弃");
    /* 预置路由时下行命令仍直连（门控关忽略路由） */
    struct ajp1_device_record *dev =
        ajp1_registry_find(&fx.reg, DEV_NODE);
    dev->route_valid = true;
    memcpy(dev->route_relay_node, RELAY_NODE, 6);
    uint8_t data[8];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, data, sizeof(data));
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 1);
    size_t dlen = ajp1_cbor_writer_finish(&w);
    check(ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x40, data, dlen, 0, 2000, 60000, NULL), "门控关命令下发");
    check(fx.cap.sent_count == 1 &&
            (fx.cap.sent[0].frame[1] & 0x0F) == AJP1_FT_DATA &&
            memcmp(fx.cap.sent[0].mac, DEV_MAC, 6) == 0, "门控关下行直连不封装");
    /* 开门控后同一 V5 帧可达（关时未消费外层重放状态） */
    fx.gw.cfg.relay_enabled = true;
    ajp1_gateway_rx(&fx.gw, frame, n, RELAY_MAC, 3000);
    check(fx.cap.event_count == 1 && fx.cap.last_event.event == 3,
            "开门控后中继事件到达出口");
}

static void test_relay_up(void)
{
    g_group = "[RELAY-UP]";
    printf("[RELAY-UP] 合法中继事件/ACK回程/篡改重放丢弃\n");
    struct fixture fx;
    fixture_init(&fx, true);
    uint8_t pt[32], inner[AJP1_MTU], outer[AJP1_MTU];
    size_t pt_len = cbor_fall(pt);
    size_t inner_len = seal_inner(inner, 5, 10, 0x0E, pt, pt_len);
    size_t outer_len = seal_outer(outer, RELAY_NODE, 5, 77, 0x06,
                                  inner, inner_len);
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 1000);
    check(fx.cap.event_count == 1 && fx.cap.last_event.event == 3 &&
            fx.cap.last_event.level == 3 &&
            memcmp(fx.cap.last_event.node_id, DEV_NODE, 6) == 0,
            "合法中继跌倒事件到达出口");
    check(fx.gw.stat.rx_relay_ok == 1 && fx.gw.stat.tx_relay == 1, "中继计数 ok/tx");
    /* ACK 经中继回程：外层 type6 peer=中继，内层 ACK bit6 */
    check(fx.cap.sent_count == 1 &&
            (fx.cap.sent[0].frame[1] & 0x0F) == AJP1_FT_RELAY &&
            memcmp(fx.cap.sent[0].mac, RELAY_MAC, 6) == 0, "ACK 外层封装发往中继");
    uint8_t inner2[AJP1_MAX_PAYLOAD], ack_pt[AJP1_MAX_PAYLOAD];
    struct ajp1_hdr ohdr, ihdr;
    check(open_outer_down(fx.cap.sent[0].frame, fx.cap.sent[0].len, inner2, &ohdr) && ohdr.type == AJP1_FT_RELAY && memcmp(ohdr.peer_id, RELAY_NODE, 6) == 0, "外层可用中继下行钥拆封");
    check(open_inner_down(inner2, ohdr.len, ack_pt, &ihdr) &&
            ihdr.type == AJP1_FT_ACK && (ihdr.flags & AJP1_FL_RELAYED) &&
            ack_pt[3] == 10 && ack_pt[6] == 1, "内层 ACK bit6/ack_seq/STORED");
    struct ajp1_device_record *dev =
        ajp1_registry_find(&fx.reg, DEV_NODE);
    check(dev->route_valid && memcmp(dev->route_relay_node, RELAY_NODE, 6) == 0,
            "路由学习 route=中继");

    /* 篡改外层密文：丢弃且不消费重放槽，正确帧随后可达 */
    inner_len = seal_inner(inner, 5, 11, 0x0E, pt, pt_len);
    outer_len = seal_outer(outer, RELAY_NODE, 5, 78, 0x06,
                           inner, inner_len);
    uint8_t tampered[AJP1_MTU];
    memcpy(tampered, outer, outer_len);
    tampered[AJP1_HDR_LEN + 2] ^= 0x01;
    ajp1_gateway_rx(&fx.gw, tampered, outer_len, RELAY_MAC, 2000);
    check(fx.cap.event_count == 1 && fx.gw.stat.rx_relay_aead_fail == 1,
            "篡改外层丢弃");
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 2000);
    check(fx.cap.event_count == 2, "篡改未消费重放槽、原帧可达");
    /* 重放外层原帧 */
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 3000);
    check(fx.cap.event_count == 2 && fx.gw.stat.rx_relay_replay == 1, "重放外层丢弃");
    /* 同内层帧换新外层 seq（多中继副本）：内层窗口去重 */
    outer_len = seal_outer(outer, RELAY_NODE, 5, 79, 0x06,
                           inner, inner_len);
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 4000);
    check(fx.cap.event_count == 2 && fx.gw.stat.rx_replay == 1,
            "内层副本被重放窗口去重");
    /* 内层 Relay 二次中继拒绝 */
    uint8_t inner_relay[AJP1_MTU];
    struct ajp1_hdr rh;
    memset(&rh, 0, sizeof(rh));
    rh.type = AJP1_FT_RELAY; rh.ttl = 1;
    memcpy(rh.peer_id, DEV_NODE, 6);
    rh.boot = 5; rh.seq = 1; rh.len = 0;
    ajp1_hdr_encode(&rh, inner_relay);
    memset(inner_relay + AJP1_HDR_LEN, 0, AJP1_TAG_LEN);
    outer_len = seal_outer(outer, RELAY_NODE, 5, 80, 0x00,
                           inner_relay, AJP1_HDR_LEN + AJP1_TAG_LEN);
    uint32_t dropped_before = fx.gw.stat.rx_relay_dropped;
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 5000);
    check(fx.gw.stat.rx_relay_dropped == dropped_before + 1 &&
            fx.cap.event_count == 2, "内层Relay禁止二次中继");
    /* 未声明中继能力：拒绝转发 */
    struct ajp1_device_record *relay =
        ajp1_registry_find(&fx.reg, RELAY_NODE);
    relay->caps.relay = false;
    inner_len = seal_inner(inner, 5, 12, 0x0E, pt, pt_len);
    outer_len = seal_outer(outer, RELAY_NODE, 5, 81, 0x06,
                           inner, inner_len);
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 6000);
    check(fx.cap.event_count == 2, "未声明relay能力拒绝");
    relay->caps.relay = true;
    /* 未知中继 peer：查不到不碰 AES */
    static const uint8_t UNKNOWN[6] = {0x24,0x6F,0x28,0xAB,0xCD,0x99};
    outer_len = seal_outer(outer, UNKNOWN, 5, 82, 0x06,
                           inner, inner_len);
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 7000);
    check(fx.cap.event_count == 2 && fx.gw.stat.rx_unknown_peer == 1, "未知中继丢弃");
}

static void test_relay_down(void)
{
    g_group = "[RELAY-DOWN]";
    printf("[RELAY-DOWN] 下行命令经中继封装/直连清路由/吊销清路由\n");
    struct fixture fx;
    fixture_init(&fx, true);
    uint8_t pt[32], inner[AJP1_MTU], outer[AJP1_MTU];
    /* 先经中继听到心跳，学习路由 */
    size_t pt_len = cbor_heartbeat(pt);
    size_t inner_len = seal_inner(inner, 5, 20, 0x00, pt, pt_len);
    size_t outer_len = seal_outer(outer, RELAY_NODE, 5, 90, 0x00,
                                  inner, inner_len);
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 1000);
    check(fx.cap.event_count == 1, "中继心跳到达");
    /* 命令下行经中继封装 */
    uint8_t data[8], corr[6];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, data, sizeof(data));
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 1);
    size_t dlen = ajp1_cbor_writer_finish(&w);
    check(ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x40, data, dlen, 0, 2000, 60000, corr), "命令下发成功");
    check(fx.cap.sent_count == 1 &&
            (fx.cap.sent[0].frame[1] & 0x0F) == AJP1_FT_RELAY &&
            memcmp(fx.cap.sent[0].mac, RELAY_MAC, 6) == 0, "命令外层封装发往中继");
    uint8_t inner2[AJP1_MAX_PAYLOAD], cmd_pt[AJP1_MAX_PAYLOAD];
    struct ajp1_hdr ohdr, ihdr;
    check(open_outer_down(fx.cap.sent[0].frame, fx.cap.sent[0].len, inner2, &ohdr) && open_inner_down(inner2, ohdr.len, cmd_pt, &ihdr) && ihdr.type == AJP1_FT_DATA && (ihdr.flags & AJP1_FL_DOWN) && (ihdr.flags & AJP1_FL_RELAYED), "内层命令 Data 下行+bit6");
    struct ajp1_cbor_node nodes[48];
    size_t used = 0;
    check(ajp1_cbor_decode(cmd_pt, ihdr.len, nodes, 48, &used) == AJP1_OK &&
            nodes[ajp1_cbor_map_get(nodes, 0, 1)].i == 0x40, "内层命令事件0x40");
    /* command_result 经中继回程对账 */
    uint8_t rpt[64];
    ajp1_cbor_writer_init(&w, rpt, sizeof(rpt));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 27);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 2);
    ajp1_cbor_put_uint(&w, 20);
    ajp1_cbor_put_bytes(&w, corr, 6);
    ajp1_cbor_put_uint(&w, 21); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    size_t rlen = ajp1_cbor_writer_finish(&w);
    inner_len = seal_inner(inner, 5, 21, 0x00, rpt, rlen);
    outer_len = seal_outer(outer, RELAY_NODE, 5, 91, 0x00,
                           inner, inner_len);
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 3000);
    check(fx.cap.done_count == 1 && fx.cap.done_status == 0,
            "经中继command_result对账成功");
    /* 直连听到后清除路由，命令回直连 */
    inner_len = seal_inner(inner, 5, 22, 0x00, pt, pt_len);
    ajp1_gateway_rx(&fx.gw, inner, inner_len, DEV_MAC, 4000);
    struct ajp1_device_record *dev =
        ajp1_registry_find(&fx.reg, DEV_NODE);
    check(!dev->route_valid, "直连听到清除中继路由");
    int sent_before = fx.cap.sent_count;
    check(ajp1_gateway_send_command(&fx.gw, DEV_NODE, 0x40, data, dlen, 0, 5000, 60000, NULL) && fx.cap.sent_count == sent_before + 1 && (fx.cap.sent[sent_before].frame[1] & 0x0F) == AJP1_FT_DATA && memcmp(fx.cap.sent[sent_before].mac, DEV_MAC, 6) == 0, "清路由后命令直连");
    /* 吊销中继清路由 */
    inner_len = seal_inner(inner, 5, 23, 0x00, pt, pt_len);
    outer_len = seal_outer(outer, RELAY_NODE, 5, 92, 0x00,
                           inner, inner_len);
    ajp1_gateway_rx(&fx.gw, outer, outer_len, RELAY_MAC, 6000);
    check(dev->route_valid, "路由重新学习");
    check(ajp1_gateway_revoke(&fx.gw, RELAY_NODE) && fx.cap.gen_count == 1 &&
            !dev->route_valid, "吊销中继清路由+事件30");
}

/* V5 入、V10 出逐字节（down_seq 预置 43/103 与向量一致） */
static void test_relay_vector(void)
{
    g_group = "[RELAY-VECTOR]";
    printf("[RELAY-VECTOR] V5拆封/V10封装逐字节\n");
    struct fixture fx;
    fixture_init(&fx, true);
    uint8_t frame[AJP1_MTU];
    size_t n = unhex(V5_FRAME, frame);
    ajp1_gateway_rx(&fx.gw, frame, n, RELAY_MAC, 1000);
    check(fx.cap.event_count == 1 && fx.cap.last_event.event == 3 &&
            fx.cap.last_event.seq == 128, "V5内层跌倒事件出口");
    check(fx.cap.sent_count == 1 &&
            hex_eq(fx.cap.sent[0].frame, fx.cap.sent[0].len, V10_FRAME),
            "ACK经中继封装与V10逐字节一致");
}


int main(void)
{
    test_relay_gate();
    test_relay_up();
    test_relay_down();
    test_relay_vector();
    printf("AJP1 relay host test: 通过 %d 项，失败 %d 项\n",
           g_pass, g_fail);
    return g_fail ? 1 : 0;
}
