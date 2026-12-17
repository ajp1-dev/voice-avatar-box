/*
 * AJP1 Rekey 网关侧主机测试（线级 v0.4 §8.6/§15.7-15.12）：
 * 网关状态机与设备状态机对跑（正常/回复丢失/旧 epoch 保留
 * 窗口/预防性触发/双槽掉电/MQTT 命令 69 对账）。
 * --dump-vectors 输出 V7/V8/V9/V11 帧供 cross_check.py 与
 * Python 参考逐字节比对。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_frame.h"
#include "ajp1_gateway.h"
#include "ajp1_keys.h"
#include "ajp1_mqtt.h"
#include "ajp1_registry.h"
#include "ajp1_rekey.h"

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
        unsigned v; sscanf(hex + 2 * i, "%2x", &v); out[i] = (uint8_t)v;
    }
    return n;
}
static bool hex_eq(const uint8_t *buf, size_t len, const char *hex)
{
    uint8_t e[512]; size_t n = unhex(hex, e);
    return n == len && memcmp(buf, e, len) == 0;
}
static const uint8_t HUB_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xF0};
static const uint8_t HUB_MAC[6]  = {0x24,0x6F,0x28,0xAB,0xCD,0xF1};
static const uint8_t DEV_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEF};
static const uint8_t DEV_MAC[6]  = {0x24,0x6F,0x28,0xAB,0xCD,0xEE};
static const uint8_t HOME_ID[16] = {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,
                                    0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF};
static const char *V7_REQ =
    "4A131001246F28ABCDEF0007000000640033BE08F1AEE0107AE14FCE7C3D4A2E3F2506E4D72C20B74886590A6D731620B960F7CFFD4DD7D28947AF3C4FB0AEDAFA641985FEA7DDC91545405CEF6E45ABDA7F9C46D8";
static const char *V7_REP =
    "4A130001246F28ABCDEF0003000000000020A4D2103460B1838664EF0ED62395A1CDED4259CE1008740CBFFC870853211A9011B4724A26F728798AD2BCC5B955820B";

/* ---------------- 对跑环境（空中帧手动投递，可丢包） ---------------- */
struct env {
    struct ajp1_registry reg;
    struct ajp1_gateway gw;
    struct ajp1_rekey_dev dev;
    struct { uint8_t frame[AJP1_MTU]; size_t len; } gw_sent[24], dev_sent[24];
    int gw_count, dev_count;
    int event_count, done_count, cmd_count;
    uint8_t last_event_id[14];
    uint8_t done_corr[6];
    uint8_t done_status;
    uint8_t rand_next;
    bool gw_persist_fail, dev_persist_fail;
    int gw_persist_count, dev_persist_count;
    /* 注册表双槽（掉电模拟） */
    uint8_t slot_data[2][AJP1_REGISTRY_BLOB_MAX + AJP1_SLOT_OVERHEAD];
    size_t slot_len[2];
    struct ajp1_dual_slot slots;
    uint8_t persist_snapshot[AJP1_REGISTRY_BLOB_MAX];
    size_t persist_snapshot_len;
};
static bool env_gw_send(void *u, const uint8_t mac[6],
                        const uint8_t *f, size_t n)
{
    struct env *e = u; (void)mac;
    if (e->gw_count < 24) {
        memcpy(e->gw_sent[e->gw_count].frame, f, n);
        e->gw_sent[e->gw_count].len = n;
        e->gw_count++;
    }
    return true;
}
static bool env_dev_send(void *u, const uint8_t mac[6],
                         const uint8_t *f, size_t n)
{
    struct env *e = u; (void)mac;
    if (e->dev_count < 24) {
        memcpy(e->dev_sent[e->dev_count].frame, f, n);
        e->dev_sent[e->dev_count].len = n;
        e->dev_count++;
    }
    return true;
}
static bool env_rand(void *u, uint8_t *out, size_t n)
{
    struct env *e = u;
    for (size_t i = 0; i < n; i++) out[i] = e->rand_next++;
    return true;
}
static bool slot_read(void *u, int slot, uint8_t *buf, size_t cap,
                      size_t *len)
{
    struct env *e = u;
    if (e->slot_len[slot] == 0 || e->slot_len[slot] > cap) return false;
    memcpy(buf, e->slot_data[slot], e->slot_len[slot]);
    *len = e->slot_len[slot];
    return true;
}
static bool slot_write(void *u, int slot, const uint8_t *buf, size_t n)
{
    struct env *e = u;
    memcpy(e->slot_data[slot], buf, n);
    e->slot_len[slot] = n;
    return true;
}
static bool env_gw_persist(void *u)
{
    struct env *e = u;
    if (e->gw_persist_fail) return false;
    uint8_t blob[AJP1_REGISTRY_BLOB_MAX];
    size_t n = ajp1_registry_serialize(&e->reg, blob, sizeof(blob));
    if (n == 0 || !ajp1_dual_slot_save(&e->slots, blob, n)) return false;
    memcpy(e->persist_snapshot, blob, n);
    e->persist_snapshot_len = n;
    e->gw_persist_count++;
    return true;
}
static bool env_dev_persist(void *u)
{
    struct env *e = u;
    if (e->dev_persist_fail) return false;
    uint8_t blob[AJP1_REKEY_DEV_BLOB_MAX];
    size_t n = ajp1_rekey_dev_serialize(&e->dev, blob, sizeof(blob));
    if (n == 0) return false;
    e->dev_persist_count++;
    return true;
}
static bool env_store(void *u, const struct ajp1_gateway_event *ev)
{ (void)u; (void)ev; return true; }
static void env_event(void *u, const struct ajp1_gateway_event *ev)
{
    struct env *e = u;
    e->event_count++;
    memcpy(e->last_event_id, ev->event_id, 14);
}
static void env_done(void *u, const uint8_t node[6],
                     const uint8_t corr[6], uint8_t status, uint8_t err)
{
    struct env *e = u; (void)node; (void)err;
    e->done_count++;
    e->done_status = status;
    memcpy(e->done_corr, corr, 6);
}
static bool env_cmd(void *u, uint8_t cmd, const uint8_t *d, size_t n,
                    const uint8_t corr[6], uint8_t level)
{
    struct env *e = u; (void)cmd; (void)d; (void)n; (void)corr;
    (void)level;
    e->cmd_count++;
    return true;
}
/* 向量 7 前置：hub_boot=7 down_seq=100，设备 boot=3 旧 seq 至 100 */
static void env_init(struct env *e)
{
    memset(e, 0, sizeof(*e));
    ajp1_registry_init(&e->reg);
    memcpy(e->reg.home_id, HOME_ID, 16);
    e->reg.home_id_set = true;
    struct ajp1_device_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.used = true;
    memcpy(rec.node_id, DEV_NODE, 6);
    memcpy(rec.mac, DEV_MAC, 6);
    for (int i = 0; i < 32; i++) rec.device_key[i] = (uint8_t)i;
    rec.caps.schema_version = 1;
    rec.room = 4;
    rec.replay_up.established = true;
    rec.replay_up.boot = 3;
    rec.replay_up.highest = 100;
    rec.replay_up.bitmap = 1;
    rec.baseline_up.established = true;
    rec.baseline_up.guard_boot = 3;
    rec.baseline_up.last_boot = 3;
    rec.down_seq = 100;
    rec.down_boot = 7;
    rec.epoch_start_hub_counter = 7;
    rec.epoch_start_available = true;
    ajp1_registry_upsert(&e->reg, &rec);
    e->slots.read = slot_read;
    e->slots.write = slot_write;
    e->slots.user = e;
    e->slots.slot_cap = sizeof(e->slot_data[0]);
    e->slots.active_slot = -1;
    struct ajp1_gateway_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.hub_node_id, HUB_NODE, 6);
    memcpy(cfg.hub_mac, HUB_MAC, 6);
    for (int i = 0; i < 32; i++) cfg.hub_ed_priv[i] = (uint8_t)(0x20 + i);
    cfg.hub_boot_counter = 7;
    cfg.channel = 6;
    cfg.hub_caps = 0x07;
    cfg.send = env_gw_send;
    cfg.rand = env_rand;
    cfg.user = e;
    cfg.store_event = env_store;
    cfg.on_event = env_event;
    cfg.persist_registry_now = env_gw_persist;
    cfg.on_command_done = env_done;
    ajp1_gateway_init(&e->gw, &cfg, &e->reg);
    struct ajp1_pairing_record pr;
    memset(&pr, 0, sizeof(pr));
    memcpy(pr.hub_node_id, HUB_NODE, 6);
    memcpy(pr.hub_mac, HUB_MAC, 6);
    memcpy(pr.dev_node_id, DEV_NODE, 6);
    for (int i = 0; i < 32; i++) pr.device_key[i] = (uint8_t)i;
    memcpy(pr.home_id, HOME_ID, 16);
    pr.last_channel = 6;
    pr.neg_schema = 1;
    struct ajp1_rekey_dev_cfg dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.send = env_dev_send;
    dcfg.persist = env_dev_persist;
    dcfg.on_command = env_cmd;
    dcfg.user = e;
    ajp1_rekey_dev_init(&e->dev, &dcfg, &pr, 3);
    e->dev.up_seq = 101;
    e->dev.replay_down.established = true;
    e->dev.replay_down.boot = 7;
    e->dev.replay_down.highest = 99;
    e->dev.replay_down.bitmap = 1;
    e->dev.baseline_down.established = true;
    e->dev.baseline_down.guard_boot = 7;
    e->dev.baseline_down.last_boot = 7;
}
static struct ajp1_device_record *env_rec(struct env *e)
{ return ajp1_registry_find(&e->reg, DEV_NODE); }
static void to_dev(struct env *e, int i, uint64_t now)
{ ajp1_rekey_dev_rx(&e->dev, e->gw_sent[i].frame, e->gw_sent[i].len, now); }
static void to_gw(struct env *e, int i, uint64_t now)
{ ajp1_gateway_rx(&e->gw, e->dev_sent[i].frame, e->dev_sent[i].len,
                  DEV_MAC, now); }
static bool dev_heartbeat(struct env *e, uint64_t now)
{
    uint8_t data[8];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, data, sizeof(data));
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 17);
    ajp1_cbor_put_uint(&w, 85);
    size_t n = ajp1_cbor_writer_finish(&w);
    return ajp1_rekey_dev_send_event(&e->dev, 26, data, n, 0, true,
                                     now, NULL);
}
/* 完整一轮换钥（手动发起->回复->确认 ACK），返回是否收敛 */
static bool run_rekey(struct env *e, uint64_t now)
{
    int g0 = e->gw_count, d0 = e->dev_count;
    if (!ajp1_gateway_rekey_start(&e->gw, DEV_NODE, now, NULL))
        return false;
    to_dev(e, g0, now);
    if (e->dev_count != d0 + 1) return false;
    to_gw(e, d0, now);
    if (e->gw_count != g0 + 2) return false;
    to_dev(e, g0 + 1, now);
    return e->dev.state == AJP1_RK_NEW_COMMITTED;
}

static void test_v7_flow(void)
{
    g_group = "[REKEY-V7]";
    printf("[REKEY-V7] 正常全流程双端对跑/epoch+1/新钥往返\n");
    struct env e; env_init(&e); /* rand_next=0 -> nonce 00..0F */
    uint8_t corr[6];
    check(ajp1_gateway_send_command(&e.gw, DEV_NODE, 0x45, NULL, 0, 0,
                                    1000, 3600000, corr),
          "0x45 下行发起");
    check(e.gw_count == 1 && hex_eq(e.gw_sent[0].frame, e.gw_sent[0].len,
                                    V7_REQ),
          "请求帧逐字节=向量7");
    check(corr[0] == 0 && corr[1] == 7 && corr[5] == 100,
          "correlation=hub_boot7/seq100");
    check(e.gw_persist_count == 1, "事务先落盘后发请求");
    to_dev(&e, 0, 1000);
    check(e.dev.pairing.key_epoch == 1 &&
              e.dev.state == AJP1_RK_PENDING && e.dev.old_retained,
          "设备提交 epoch=1 旧保留");
    check(e.dev_count == 1 &&
              hex_eq(e.dev_sent[0].frame, e.dev_sent[0].len, V7_REP),
          "回复帧逐字节=向量7（新空间 seq0）");
    to_gw(&e, 0, 1000);
    check(env_rec(&e)->key_epoch == 1 && !env_rec(&e)->rekey.pending &&
              env_rec(&e)->old_epoch_retained,
          "网关确认 epoch=1 旧窗口保留");
    check(e.done_count == 1 && e.done_status == 0 &&
              memcmp(e.done_corr, corr, 6) == 0,
          "command_result 对账 status=0");
    check(e.gw_count == 2, "确认 ACK 已发（新 epoch）");
    to_dev(&e, 1, 1000);
    check(e.dev.state == AJP1_RK_NEW_COMMITTED && !e.dev.old_retained,
          "设备收确认删旧钥");
    /* 新钥事件往返：心跳 seq1，event_id epoch=1 */
    check(dev_heartbeat(&e, 2000), "新 epoch 心跳发送");
    to_gw(&e, 1, 2000);
    check(e.event_count == 1 && e.last_event_id[6] == 0 &&
              e.last_event_id[7] == 1,
          "网关收新 epoch 事件 event_id epoch=1");
    to_dev(&e, 2, 2000);
    /* 下行 seq 跨 Rekey 不重置：ACK 已用 101/102，命令取 103 */
    uint8_t data[8];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, data, sizeof(data));
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 10);
    ajp1_cbor_put_uint(&w, 1);
    size_t dn = ajp1_cbor_writer_finish(&w);
    check(ajp1_gateway_send_command(&e.gw, DEV_NODE, 0x40, data, dn, 0,
                                    3000, 60000, corr) && corr[5] == 103,
          "下行 seq 跨 Rekey 不重置（correlation 唯一）");
    to_dev(&e, 3, 3000);
    check(e.cmd_count == 1, "新 epoch 命令执行");
    to_gw(&e, 2, 3000); /* command_result */
    check(e.done_count == 2 && e.done_status == 0, "命令对账完成");
}

static void test_loss(void)
{
    g_group = "[REKEY-LOSS]";
    printf("[REKEY-LOSS] 回复丢失退避重发/逐字节重传收敛\n");
    struct env e; env_init(&e); e.rand_next = 0x40;
    check(ajp1_gateway_rekey_start(&e.gw, DEV_NODE, 1000, NULL),
          "发起换钥");
    to_dev(&e, 0, 1000);
    check(e.dev_count == 1, "设备已回复（模拟丢失不投递）");
    ajp1_gateway_tick(&e.gw, 1000 + 59999);
    check(e.gw_count == 1, "退避 1 分钟内不重发");
    ajp1_gateway_tick(&e.gw, 1000 + 60000);
    check(e.gw_count == 2 && env_rec(&e)->rekey.attempts == 2,
          "1 分钟退避到期重发同一 nonce");
    to_dev(&e, 1, 61000);
    check(e.dev_count == 2 &&
              e.dev_sent[1].len == e.dev_sent[0].len &&
              memcmp(e.dev_sent[1].frame, e.dev_sent[0].frame,
                     e.dev_sent[0].len) == 0,
          "同 boot 重复请求逐字节重传首回复");
    to_gw(&e, 1, 61000);
    check(env_rec(&e)->key_epoch == 1 &&
              e.gw.stat.rekey_confirmed == 1, "重发后收敛");
    to_dev(&e, 2, 61000);
    check(e.dev.state == AJP1_RK_NEW_COMMITTED, "设备确认闭环");
    /* 退避表档位 */
    check(ajp1_rekey_backoff_ms(1) == 60000 &&
              ajp1_rekey_backoff_ms(2) == 300000 &&
              ajp1_rekey_backoff_ms(3) == 900000 &&
              ajp1_rekey_backoff_ms(4) == 1800000 &&
              ajp1_rekey_backoff_ms(9) == 3600000,
          "退避 1/5/15/30/60 分钟封顶");
}

static void test_old_window(void)
{
    g_group = "[REKEY-OLD]";
    printf("[REKEY-OLD] 旧 epoch 保留窗口内处理/窗口外拒绝\n");
    struct env e; env_init(&e); e.rand_next = 0x40;
    /* 在途旧 epoch 心跳 seq101，先扣下不投递 */
    check(dev_heartbeat(&e, 500), "旧 epoch 心跳已发（扣留）");
    check(run_rekey(&e, 1000), "换钥收敛");
    int ev0 = e.event_count;
    to_gw(&e, 0, 2000); /* 在途旧帧 */
    check(e.event_count == ev0 + 1 && e.last_event_id[7] == 0,
          "保留窗口内旧 epoch 帧接受");
    to_gw(&e, 0, 2000); /* 重放同一帧 */
    check(e.event_count == ev0 + 1 && e.gw.stat.rx_replay >= 1,
          "保留窗口重放拒绝");
    /* 新 epoch 业务帧关闭保留窗口 */
    int d0 = e.dev_count;
    check(dev_heartbeat(&e, 3000), "新 epoch 心跳");
    to_gw(&e, d0, 3000);
    check(!env_rec(&e)->old_epoch_retained, "首条新业务帧关旧窗口");
    /* 窗口外旧 epoch 帧（手工 seal seq102）拒绝 */
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 32; i++) ctx.device_key[i] = (uint8_t)i;
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, DEV_NODE, 6);
    ctx.key_epoch = 0;
    uint8_t key[16];
    ajp1_session_key(&ctx, AJP1_DIR_UP, 3, key);
    uint8_t cbor[16];
    size_t clen = unhex("A4000001181A02A1110F0300", cbor);
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_DATA; hdr.ttl = 1;
    memcpy(hdr.peer_id, DEV_NODE, 6);
    hdr.boot = 3; hdr.seq = 102; hdr.len = (uint16_t)clen;
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_frame_seal(key, &hdr, cbor, clen, frame, sizeof(frame));
    uint32_t aead0 = e.gw.stat.rx_aead_fail;
    ajp1_gateway_rx(&e.gw, frame, n, DEV_MAC, 4000);
    check(e.gw.stat.rx_aead_fail == aead0 + 1 &&
              e.event_count == ev0 + 2,
          "窗口外旧 epoch 帧拒绝");
}

static void test_trigger(void)
{
    g_group = "[REKEY-TRIG]";
    printf("[REKEY-TRIG] boot/seq/hub_boot 预防性触发\n");
    /* 设备 boot 阈值：guard=3，观测 boot=0xFF05 */
    struct env e; env_init(&e); e.rand_next = 0x40;
    e.dev.boot_counter = 0xFF05;
    e.dev.up_seq = 0;
    env_rec(&e)->baseline_up.guard_boot = 3;
    env_rec(&e)->baseline_up.last_boot = 0xFF04;
    env_rec(&e)->replay_up.boot = 0xFF04;
    env_rec(&e)->replay_up.highest = 0;
    check(dev_heartbeat(&e, 1000), "boot FF05 心跳");
    to_gw(&e, 0, 1000);
    check(env_rec(&e)->rekey.pending &&
              e.gw.stat.rekey_triggered == 1,
          "boot>=FF00 且无回绕资格自动发起");
    to_dev(&e, 1, 1000); /* ACK */
    to_dev(&e, 2, 1000); /* 请求 */
    to_gw(&e, 1, 1000);  /* 回复 */
    to_dev(&e, 2, 1000); /* 确认 ACK */
    check(env_rec(&e)->key_epoch == 1 &&
              e.dev.state == AJP1_RK_NEW_COMMITTED, "预防性换钥收敛");
    ajp1_gateway_tick(&e.gw, 2000);
    check(!env_rec(&e)->rekey.pending,
          "新 epoch guard=FF05 不重复触发");
    /* hub_boot 阈值 */
    struct env e2; env_init(&e2); e2.rand_next = 0x40;
    e2.gw.cfg.hub_boot_counter = 0xFF00;
    ajp1_gateway_tick(&e2.gw, 1000);
    check(env_rec(&e2)->rekey.pending &&
              e2.gw.stat.rekey_triggered == 1,
          "hub_boot>=FF00 自动发起");
    /* 设备 seq 阈值 */
    struct env e3; env_init(&e3); e3.rand_next = 0x40;
    e3.dev.up_seq = AJP1_SEQ_REKEY_TRIGGER;
    check(dev_heartbeat(&e3, 1000), "seq 触发线心跳");
    to_gw(&e3, 0, 1000);
    check(env_rec(&e3)->rekey.pending &&
              e3.gw.stat.rekey_triggered == 1,
          "seq>=FF000000 自动发起");
    /* 触发判定纯函数：已回绕资格不触发/下行 seq 触发 */
    struct ajp1_rekey_trigger_in in;
    memset(&in, 0, sizeof(in));
    in.baseline_established = true;
    in.guard_boot = 0xFF05; in.last_boot = 0xFF10;
    in.epoch_start_available = true;
    in.epoch_start_hub_counter = 7; in.hub_boot_counter = 7;
    check(!ajp1_rekey_trigger_needed(&in), "guard>=FF00 不触发");
    in.down_seq = AJP1_SEQ_REKEY_TRIGGER;
    check(ajp1_rekey_trigger_needed(&in), "下行 seq 阈值触发");
}

static void test_persist(void)
{
    g_group = "[REKEY-PERSIST]";
    printf("[REKEY-PERSIST] 双槽事务掉电模拟/落盘失败回滚\n");
    /* 阶段1：事务落盘后、发送前掉电 -> 重启按事务重发同 nonce */
    struct env e; env_init(&e); e.rand_next = 0x40;
    check(ajp1_gateway_rekey_start(&e.gw, DEV_NODE, 1000, NULL),
          "发起（事务已落盘）");
    uint8_t nonce[16];
    memcpy(nonce, env_rec(&e)->rekey.nonce, 16);
    struct env e2; env_init(&e2);
    check(ajp1_registry_deserialize(&e2.reg, e.persist_snapshot,
                                    e.persist_snapshot_len),
          "掉电后注册表恢复");
    /* e2 网关指向恢复的注册表（env_init 已绑 e2.reg） */
    ajp1_gateway_tick(&e2.gw, 1000);
    check(e2.gw_count == 1 && env_rec(&e2)->rekey.pending &&
              memcmp(env_rec(&e2)->rekey.nonce, nonce, 16) == 0,
          "重启按持久化事务重发同一 nonce");
    /* 阶段2：确认落盘失败不确认，恢复后重发收敛 */
    struct env e3; env_init(&e3); e3.rand_next = 0x40;
    ajp1_gateway_rekey_start(&e3.gw, DEV_NODE, 1000, NULL);
    to_dev(&e3, 0, 1000);
    e3.gw_persist_fail = true;
    to_gw(&e3, 0, 1000);
    check(env_rec(&e3)->key_epoch == 0 && env_rec(&e3)->rekey.pending &&
              e3.gw_count == 1,
          "确认落盘失败不推进不 ACK");
    e3.gw_persist_fail = false;
    ajp1_gateway_tick(&e3.gw, 1000 + 60000);
    to_dev(&e3, 1, 61000);
    to_gw(&e3, 1, 61000);
    check(env_rec(&e3)->key_epoch == 1, "落盘恢复后重发收敛");
    /* 阶段3：设备提交落盘失败不提交不回复 */
    struct env e4; env_init(&e4); e4.rand_next = 0x40;
    ajp1_gateway_rekey_start(&e4.gw, DEV_NODE, 1000, NULL);
    e4.dev_persist_fail = true;
    to_dev(&e4, 0, 1000);
    check(e4.dev.pairing.key_epoch == 0 && e4.dev_count == 0,
          "设备落盘失败不提交不回复");
    e4.dev_persist_fail = false;
    ajp1_gateway_tick(&e4.gw, 1000 + 60000);
    to_dev(&e4, 1, 61000);
    check(e4.dev.pairing.key_epoch == 1 && e4.dev_count == 1,
          "设备落盘恢复后提交回复");
    /* 阶段4：无落盘回调发起 fail-closed（见 GW-CMD 组）；
     * 事务序列化往返含 pend 窗口 */
    struct env e5; env_init(&e5); e5.rand_next = 0x40;
    ajp1_gateway_rekey_start(&e5.gw, DEV_NODE, 1000, NULL);
    uint8_t blob[AJP1_REGISTRY_BLOB_MAX];
    size_t bn = ajp1_registry_serialize(&e5.reg, blob, sizeof(blob));
    struct ajp1_registry reg2;
    ajp1_registry_init(&reg2);
    check(bn > 0 && ajp1_registry_deserialize(&reg2, blob, bn) &&
              reg2.devices[0].rekey.pending &&
              reg2.devices[0].rekey.epoch_new == 1 &&
              memcmp(reg2.devices[0].rekey.nonce,
                     env_rec(&e5)->rekey.nonce, 16) == 0,
          "待换钥事务序列化往返");
}

static void test_mqtt69(void)
{
    g_group = "[REKEY-MQTT]";
    printf("[REKEY-MQTT] MQTT 命令69 下行与对账口径\n");
    struct env e; env_init(&e); e.rand_next = 0x40;
    struct ajp1_mqtt_cmd_out out;
    const char *json = "{\"v\":1,\"command_id\":900,\"command\":69,"
                       "\"name\":\"rekey\",\"data\":null,"
                       "\"expires_at\":null}";
    check(ajp1_mqtt_command_translate(json, strlen(json), 0, &out) ==
                  AJP1_MQTT_CMD_EXECUTE &&
              out.cmd_event == 0x45,
          "命令69 翻译 EXECUTE");
    uint8_t corr[6];
    check(ajp1_gateway_send_command(&e.gw, DEV_NODE, out.cmd_event,
                                    NULL, 0, out.level, 1000,
                                    out.ttl_ms, corr),
          "命令69 下行发起");
    to_dev(&e, 0, 1000);
    to_gw(&e, 0, 1000);
    check(e.done_count == 1 && e.done_status == 0,
          "收敛对账 status=0（合成27口径）");
    /* 过期口径：ttl 内未收敛先过期，事务继续，收敛不重复对账 */
    struct env e2; env_init(&e2); e2.rand_next = 0x40;
    ajp1_gateway_send_command(&e2.gw, DEV_NODE, 0x45, NULL, 0, 0,
                              1000, 5000, corr);
    ajp1_gateway_tick(&e2.gw, 6000);
    check(e2.done_count == 1 && e2.done_status == 2 &&
              env_rec(&e2)->rekey.pending,
          "对账过期 status=2 事务继续");
    to_dev(&e2, 0, 6000);
    to_gw(&e2, 0, 6000);
    check(env_rec(&e2)->key_epoch == 1 && e2.done_count == 1,
          "过期后收敛不重复对账");
}

/* ---------------- 向量 dump（cross_check） ---------------- */
static void dump_hex(const char *name, const uint8_t *b, size_t n)
{
    printf("%s ", name);
    for (size_t i = 0; i < n; i++) printf("%02X", b[i]);
    printf("\n");
}
static struct ajp1_session_ctx vec_ctx(uint16_t epoch)
{
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 32; i++) ctx.device_key[i] = (uint8_t)i;
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, DEV_NODE, 6);
    ctx.key_epoch = epoch;
    return ctx;
}
static size_t vec_seal(uint16_t epoch, uint8_t dir, uint8_t type,
                       uint8_t flags, uint16_t boot, uint32_t seq,
                       const uint8_t *pt, size_t pt_len, uint8_t *out)
{
    struct ajp1_session_ctx ctx = vec_ctx(epoch);
    uint8_t key[16];
    ajp1_session_key(&ctx, dir, boot, key);
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = type; hdr.flags = flags; hdr.ttl = 1;
    memcpy(hdr.peer_id, DEV_NODE, 6);
    hdr.boot = boot; hdr.seq = seq; hdr.len = (uint16_t)pt_len;
    return ajp1_frame_seal(key, &hdr, pt, pt_len, out, AJP1_MTU);
}
static int dump_vectors(void)
{
    uint8_t nonce[16];
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)i;
    struct ajp1_session_ctx ctx0 = vec_ctx(0), ctx1 = vec_ctx(1);
    uint8_t req[AJP1_REKEY_REQ_CBOR_LEN], rep[AJP1_REKEY_REP_CBOR_LEN];
    size_t req_len = ajp1_rekey_build_request(&ctx0, 7, 0, 1, nonce, req);
    size_t rep_len = ajp1_rekey_build_reply(&ctx1, 3, 0, 1, nonce, rep);
    uint8_t frame[AJP1_MTU];
    dump_hex("V7_REQ_CBOR", req, req_len);
    dump_hex("V7_REP_CBOR", rep, rep_len);
    dump_hex("V7_REQ_FRAME", frame,
             vec_seal(0, AJP1_DIR_DOWN, AJP1_FT_DATA, 0x10, 7, 100,
                      req, req_len, frame));
    dump_hex("V7_REP_FRAME", frame,
             vec_seal(1, AJP1_DIR_UP, AJP1_FT_DATA, 0x00, 3, 0,
                      rep, rep_len, frame));
    uint8_t ack8[12] = {0,0,0,100, 0,3, 0,0, 0,0, 0,0};
    dump_hex("V8_ACK_FRAME", frame,
             vec_seal(0, AJP1_DIR_DOWN, AJP1_FT_ACK, 0x10, 7, 101,
                      ack8, 12, frame));
    dump_hex("V8_RESEND_FRAME", frame,
             vec_seal(0, AJP1_DIR_UP, AJP1_FT_DATA, 0x08, 3, 101,
                      rep, rep_len, frame));
    uint8_t ack9[12 + AJP1_REKEY_REQ_CBOR_LEN];
    memcpy(ack9, ack8, 11);
    ack9[11] = (uint8_t)req_len;
    memcpy(ack9 + 12, req, req_len);
    dump_hex("V9_FRAME", frame,
             vec_seal(0, AJP1_DIR_DOWN, AJP1_FT_ACK, 0x10, 7, 102,
                      ack9, 12 + req_len, frame));
    uint8_t hb[21];
    size_t hb_len = unhex("A4000001181A02A410001118551238401318660300", hb);
    dump_hex("V11_BUS_FRAME", frame,
             vec_seal(1, AJP1_DIR_UP, AJP1_FT_DATA, 0x00, 4, 0,
                      hb, hb_len, frame));
    uint8_t rep11[AJP1_REKEY_REP_CBOR_LEN];
    size_t rep11_len = ajp1_rekey_build_reply(&ctx1, 4, 0, 1, nonce, rep11);
    dump_hex("V11_RESEND_FRAME", frame,
             vec_seal(1, AJP1_DIR_UP, AJP1_FT_DATA, 0x08, 4, 1,
                      rep11, rep11_len, frame));
    uint8_t ack11[12] = {0,0,0,1, 0,4, 0,0, 0,1, 0,0};
    dump_hex("V11_ACK_FRAME", frame,
             vec_seal(1, AJP1_DIR_DOWN, AJP1_FT_ACK, 0x10, 7, 104,
                      ack11, 12, frame));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--dump-vectors") == 0)
        return dump_vectors();
    test_v7_flow();
    test_loss();
    test_old_window();
    test_trigger();
    test_persist();
    test_mqtt69();
    printf("AJP1 rekey-gateway host test: 通过 %d 项，失败 %d 项\n",
           g_pass, g_fail);
    printf("结论：%s\n", g_fail ? "**红**" : "**绿**");
    return g_fail ? 1 : 0;
}
