/*
 * AJP1 Rekey 设备侧主机测试（线级 v0.4 §8.6/§4.2/§4.3）：
 * 向量 8 旧空间自愈、向量 9 pending_cmd 捎带、向量 11 冷
 * 启动重算、冻结线停发与 24 小时安全故障、旧 epoch 下行
 * 保留窗口、peer_epoch REPAIRING、状态序列化/双槽掉电。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_frame.h"
#include "ajp1_keys.h"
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
static const uint8_t HOME_ID[16] = {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,
                                    0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF};

struct fixture {
    struct ajp1_rekey_dev dev;
    struct { uint8_t frame[AJP1_MTU]; size_t len; } sent[24];
    int sent_count, cmd_count, ack_count, persist_count;
    bool persist_fail;
    char order[64]; /* P=persist S=send */
    int order_len;
    uint8_t slot_data[2][AJP1_REKEY_DEV_BLOB_MAX + AJP1_SLOT_OVERHEAD];
    size_t slot_len[2];
    struct ajp1_dual_slot slots;
};
static void order_add(struct fixture *f, char c)
{
    if (f->order_len < 63) {
        f->order[f->order_len++] = c;
        f->order[f->order_len] = '\0';
    }
}
static bool fx_send(void *u, const uint8_t mac[6], const uint8_t *fr,
                    size_t n)
{
    struct fixture *f = u; (void)mac;
    order_add(f, 'S');
    if (f->sent_count < 24) {
        memcpy(f->sent[f->sent_count].frame, fr, n);
        f->sent[f->sent_count].len = n;
        f->sent_count++;
    }
    return true;
}
static bool fx_persist(void *u)
{
    struct fixture *f = u;
    if (f->persist_fail) return false;
    order_add(f, 'P');
    uint8_t blob[AJP1_REKEY_DEV_BLOB_MAX];
    size_t n = ajp1_rekey_dev_serialize(&f->dev, blob, sizeof(blob));
    if (n == 0 || !ajp1_dual_slot_save(&f->slots, blob, n))
        return false;
    f->persist_count++;
    return true;
}
static bool slot_read(void *u, int slot, uint8_t *buf, size_t cap,
                      size_t *len)
{
    struct fixture *f = u;
    if (f->slot_len[slot] == 0 || f->slot_len[slot] > cap) return false;
    memcpy(buf, f->slot_data[slot], f->slot_len[slot]);
    *len = f->slot_len[slot];
    return true;
}
static bool slot_write(void *u, int slot, const uint8_t *buf, size_t n)
{
    struct fixture *f = u;
    memcpy(f->slot_data[slot], buf, n);
    f->slot_len[slot] = n;
    return true;
}
static bool fx_cmd(void *u, uint8_t cmd, const uint8_t *d, size_t n,
                   const uint8_t corr[6], uint8_t level)
{
    struct fixture *f = u;
    (void)cmd; (void)d; (void)n; (void)corr; (void)level;
    f->cmd_count++;
    return true;
}
static void fx_ack(void *u, uint32_t s, uint16_t b, uint8_t st,
                   uint8_t err, uint16_t peer, uint8_t ch)
{
    struct fixture *f = u;
    (void)s; (void)b; (void)st; (void)err; (void)peer; (void)ch;
    f->ack_count++;
}
static void fx_init(struct fixture *f, uint16_t epoch, uint32_t boot)
{
    memset(f, 0, sizeof(*f));
    f->slots.read = slot_read;
    f->slots.write = slot_write;
    f->slots.user = f;
    f->slots.slot_cap = sizeof(f->slot_data[0]);
    f->slots.active_slot = -1;
    struct ajp1_pairing_record pr;
    memset(&pr, 0, sizeof(pr));
    memcpy(pr.hub_node_id, HUB_NODE, 6);
    memcpy(pr.hub_mac, HUB_MAC, 6);
    memcpy(pr.dev_node_id, DEV_NODE, 6);
    for (int i = 0; i < 32; i++) pr.device_key[i] = (uint8_t)i;
    pr.key_epoch = epoch;
    memcpy(pr.home_id, HOME_ID, 16);
    pr.last_channel = 6;
    pr.neg_schema = 1;
    struct ajp1_rekey_dev_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.send = fx_send;
    cfg.persist = fx_persist;
    cfg.on_command = fx_cmd;
    cfg.on_ack = fx_ack;
    cfg.user = f;
    ajp1_rekey_dev_init(&f->dev, &cfg, &pr, boot);
    f->dev.replay_down.established = true;
    f->dev.replay_down.boot = 7;
    f->dev.replay_down.highest = 99;
    f->dev.replay_down.bitmap = 1;
    f->dev.baseline_down.established = true;
    f->dev.baseline_down.guard_boot = 7;
    f->dev.baseline_down.last_boot = 7;
}
/* 已提交 epoch=1 待确认态（向量 7 回复已发、旧保留） */
static void fx_pending(struct fixture *f)
{
    fx_init(f, 1, 3);
    f->dev.state = AJP1_RK_PENDING;
    f->dev.old_retained = true;
    f->dev.old_epoch = 0;
    f->dev.old_replay_down = f->dev.replay_down;
    f->dev.old_baseline_down = f->dev.baseline_down;
    f->dev.old_up_seq = 101;
    f->dev.old_epoch_start_counter = 3;
    f->dev.old_epoch_start_available = true;
    f->dev.epoch_start_counter = 3;
    f->dev.up_seq = 1;
    f->dev.tuple_valid = true;
    f->dev.tuple_epoch_new = 1;
    for (int i = 0; i < 16; i++) f->dev.tuple_nonce[i] = (uint8_t)i;
    f->dev.tuple_reply_seq = 0;
    f->dev.tuple_boot_at_reply = 3;
    ajp1_replay_reset(&f->dev.replay_down, 0);
    memset(&f->dev.baseline_down, 0, sizeof(f->dev.baseline_down));
}
static size_t seal_down(uint16_t epoch, uint8_t type, uint8_t flags,
                        uint16_t hub_boot, uint32_t seq,
                        const uint8_t *pt, size_t pt_len, uint8_t *out)
{
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 32; i++) ctx.device_key[i] = (uint8_t)i;
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, DEV_NODE, 6);
    ctx.key_epoch = epoch;
    uint8_t key[16];
    ajp1_session_key(&ctx, AJP1_DIR_DOWN, hub_boot, key);
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = type; hdr.flags = flags; hdr.ttl = 1;
    memcpy(hdr.peer_id, DEV_NODE, 6);
    hdr.boot = hub_boot; hdr.seq = seq; hdr.len = (uint16_t)pt_len;
    return ajp1_frame_seal(key, &hdr, pt, pt_len, out, AJP1_MTU);
}
static size_t seal_ack(uint16_t epoch, uint32_t seq, uint16_t peer_epoch,
                       uint8_t *out)
{
    uint8_t pt[12] = {0,0,0,100, 0,3, 0,0,
                      (uint8_t)(peer_epoch >> 8), (uint8_t)peer_epoch,
                      0,0};
    return seal_down(epoch, AJP1_FT_ACK, 0x10, 7, seq, pt, 12, out);
}
static bool heartbeat(struct fixture *f, uint64_t now)
{
    uint8_t data[8];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, data, sizeof(data));
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 17);
    ajp1_cbor_put_uint(&w, 85);
    size_t n = ajp1_cbor_writer_finish(&w);
    return ajp1_rekey_dev_send_event(&f->dev, 26, data, n, 0, true,
                                     now, NULL);
}

static void test_v8(void)
{
    g_group = "[REKEY-DEV-V8]";
    printf("[REKEY-DEV-V8] peer_epoch 自愈旧空间重发（向量8）\n");
    struct fixture f; fx_pending(&f);
    uint8_t frame[AJP1_MTU];
    size_t n = unhex(
        "4A141001246F28ABCDEF000700000065000C0B24F3A8E028A5CC3A35615E4F78AF5897CAC43ECCB0C0AF12B80B93",
        frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, 1000);
    check(f.sent_count == 1 &&
              hex_eq(f.sent[0].frame, f.sent[0].len,
                     "4A130801246F28ABCDEF00030000006500209AB4C4C1C9AE0697519358E17CCFDDEE1B63451C56A4810D067140C2D7582C2B7B736E3A450AF4D850E7307D61CC7B48"),
          "旧空间重发帧逐字节=向量8（seq101 flags bit3）");
    check(f.dev.old_up_seq == 102, "旧空间 seq 继续递增不复用");
    /* 冻结线后旧空间重发停止，改新空间重算（§4.2） */
    struct fixture f2; fx_pending(&f2);
    f2.dev.old_up_seq = AJP1_SEQ_FREEZE;
    n = seal_ack(0, 101, 0, frame);
    ajp1_rekey_dev_rx(&f2.dev, frame, n, 1000);
    check(f2.sent_count == 1 &&
              hex_eq(f2.sent[0].frame, f2.sent[0].len,
                     "4A130001246F28ABCDEF0003000000000020A4D2103460B1838664EF0ED62395A1CDED4259CE1008740CBFFC870853211A9011B4724A26F728798AD2BCC5B955820B"),
          "冻结线后新空间重发回复（向量7回复帧）");
}

static void test_v9(void)
{
    g_group = "[REKEY-DEV-V9]";
    printf("[REKEY-DEV-V9] pending_cmd 捎带0x45/敏感帧先落盘\n");
    struct fixture f; fx_init(&f, 0, 3);
    f.dev.up_seq = 101;
    f.dev.replay_down.highest = 101;
    uint8_t frame[AJP1_MTU];
    size_t n = unhex(
        "4A141001246F28ABCDEF000700000066003FEA4EDC3A45B09A24EDF2815C2388FE9E76BB32EF47177FF199B8ED2EDB185E41C6A7D8CE2743491AE3E49F111ADED79851E48BF4BE53CE2324142A0ABEE084241F7A3A1E39FA31E270F698E30105D3",
        frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, 1000);
    check(f.dev.pairing.key_epoch == 1 &&
              f.dev.state == AJP1_RK_PENDING,
          "pending_cmd 请求提交 epoch=1");
    check(f.order[0] == 'P' && strchr(f.order, 'S') &&
              strchr(f.order, 'P') < strchr(f.order, 'S'),
          "敏感帧先落盘后回复（§4.3）");
    struct ajp1_hdr hdr;
    check(f.sent_count == 1 &&
              ajp1_frame_parse(f.sent[0].frame, f.sent[0].len, &hdr) ==
                  AJP1_OK &&
              (hdr.flags & AJP1_FL_ACK_REQ) && hdr.seq == 0,
          "Class B 回复置 bit3 请求 ACK（§8.6 第5条）");
    /* 重放同一 pending ACK：窗口拒绝，不重复提交 */
    int sent0 = f.sent_count;
    ajp1_rekey_dev_rx(&f.dev, frame, n, 2000);
    check(f.sent_count == sent0 && f.dev.stat.rx_replay >= 1,
          "pending_cmd 重放被窗口拒绝");
}

static void test_v11(void)
{
    g_group = "[REKEY-DEV-V11]";
    printf("[REKEY-DEV-V11] 冷启动重算回复（向量11）\n");
    struct fixture f; fx_pending(&f);
    ajp1_rekey_dev_cold_boot(&f.dev, 4);
    /* 业务帧先占 seq0（心跳 CBOR 与向量11一致） */
    uint8_t data[32];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, data, sizeof(data));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 16); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 17); ajp1_cbor_put_uint(&w, 85);
    ajp1_cbor_put_uint(&w, 18); ajp1_cbor_put_int(&w, -65);
    ajp1_cbor_put_uint(&w, 19); ajp1_cbor_put_uint(&w, 102);
    size_t dn = ajp1_cbor_writer_finish(&w);
    check(ajp1_rekey_dev_send_event(&f.dev, 26, data, dn, 0, false,
                                    1000, NULL) &&
              hex_eq(f.sent[0].frame, f.sent[0].len,
                     "4A130001246F28ABCDEF0004000000000015AF2D8EF2C91BF89B591143CE68FD479FEA0B9350FA7436A1498ED1269FF76B7497104BD38B"),
          "冷启动业务帧逐字节=向量11（seq0）");
    /* 网关重发请求（旧 epoch，hub_seq103）-> 回复取 seq1 重算 */
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 32; i++) ctx.device_key[i] = (uint8_t)i;
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, DEV_NODE, 6);
    ctx.key_epoch = 0;
    uint8_t nonce[16];
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)i;
    uint8_t req[AJP1_REKEY_REQ_CBOR_LEN];
    size_t rn = ajp1_rekey_build_request(&ctx, 7, 0, 1, nonce, req);
    uint8_t frame[AJP1_MTU];
    size_t n = seal_down(0, AJP1_FT_DATA, 0x10, 7, 103, req, rn, frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, 2000);
    check(f.sent_count == 2 &&
              hex_eq(f.sent[1].frame, f.sent[1].len,
                     "4A130801246F28ABCDEF00040000000100203CB5CD4AA1811599E786174E94FDCED508F38C542F29E42EA05FFCB73C54DCB0B912530D158760C0401C163A9F3798F3"),
          "冷启动回复逐字节=向量11（seq1 HMAC重算）");
    check(f.dev.tuple_reply_seq == 1 && f.dev.tuple_boot_at_reply == 4,
          "四元组更新并落盘");
}

static void test_freeze24(void)
{
    g_group = "[REKEY-DEV-FREEZE]";
    printf("[REKEY-DEV-FREEZE] 冻结线停发/24小时安全故障\n");
    struct fixture f; fx_init(&f, 0, 3);
    f.dev.up_seq = AJP1_SEQ_FREEZE;
    check(!heartbeat(&f, 1000) && !ajp1_rekey_dev_send_probe(&f.dev, 1000),
          "冻结线停发业务与 Probe");
    ajp1_rekey_dev_tick(&f.dev, 1000 + 48ull * 3600000ull);
    check(!f.dev.safety_fault, "纯静默不进安全故障");
    /* 收到已认证请求：提交新空间回复，24h 时钟起算 */
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 32; i++) ctx.device_key[i] = (uint8_t)i;
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, DEV_NODE, 6);
    uint8_t nonce[16];
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)(0x40 + i);
    uint8_t req[AJP1_REKEY_REQ_CBOR_LEN];
    size_t rn = ajp1_rekey_build_request(&ctx, 7, 0, 1, nonce, req);
    uint8_t frame[AJP1_MTU];
    size_t n = seal_down(0, AJP1_FT_DATA, 0x10, 7, 100, req, rn, frame);
    uint64_t t0 = 100000;
    ajp1_rekey_dev_rx(&f.dev, frame, n, t0);
    check(f.dev.pairing.key_epoch == 1 && f.sent_count == 1,
          "冻结后请求提交新空间回复");
    ajp1_rekey_dev_tick(&f.dev, t0 + AJP1_REKEY_FAULT_MS - 1);
    check(!f.dev.safety_fault, "24h 未满不故障");
    ajp1_rekey_dev_tick(&f.dev, t0 + AJP1_REKEY_FAULT_MS);
    check(f.dev.safety_fault && !heartbeat(&f, t0 + AJP1_REKEY_FAULT_MS),
          "满24h未收敛进安全故障停发业务");
    /* 确认 ACK 收敛解除故障 */
    n = seal_ack(1, 101, 1, frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, t0 + AJP1_REKEY_FAULT_MS);
    check(!f.dev.safety_fault &&
              f.dev.state == AJP1_RK_NEW_COMMITTED &&
              heartbeat(&f, t0 + AJP1_REKEY_FAULT_MS),
          "收敛解除安全故障");
}

static void test_old_down(void)
{
    g_group = "[REKEY-DEV-OLD]";
    printf("[REKEY-DEV-OLD] 旧epoch下行保留/确认后拒绝/REPAIRING\n");
    struct fixture f; fx_pending(&f);
    uint8_t cbor[32];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, cbor, sizeof(cbor));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 0x40);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 1);
    ajp1_cbor_put_uint(&w, 10); ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    size_t cn = ajp1_cbor_writer_finish(&w);
    uint8_t frame[AJP1_MTU];
    size_t n = seal_down(0, AJP1_FT_DATA, 0x10, 7, 200, cbor, cn, frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, 1000);
    check(f.cmd_count == 1, "保留期内旧 epoch 命令执行");
    n = seal_down(1, AJP1_FT_DATA, 0x10, 7, 201, cbor, cn, frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, 2000);
    check(f.cmd_count == 2 &&
              f.dev.state == AJP1_RK_NEW_COMMITTED && !f.dev.old_retained,
          "首条新 epoch 下行确认删旧钥");
    n = seal_down(0, AJP1_FT_DATA, 0x10, 7, 202, cbor, cn, frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, 3000);
    check(f.cmd_count == 2 && f.dev.stat.rx_aead_fail >= 1,
          "确认后旧 epoch 命令拒绝");
    /* peer_epoch > 本地 -> REPAIRING */
    n = seal_ack(1, 203, 5, frame);
    ajp1_rekey_dev_rx(&f.dev, frame, n, 4000);
    check(f.dev.repairing && !heartbeat(&f, 4000),
          "peer_epoch>本地进 REPAIRING 停发");
}

static void test_ser(void)
{
    g_group = "[REKEY-DEV-SER]";
    printf("[REKEY-DEV-SER] 状态序列化/双槽掉电恢复\n");
    struct fixture f; fx_pending(&f);
    uint8_t blob[AJP1_REKEY_DEV_BLOB_MAX];
    size_t n = ajp1_rekey_dev_serialize(&f.dev, blob, sizeof(blob));
    check(n > 0 && n <= AJP1_REKEY_DEV_BLOB_MAX, "序列化定长");
    struct fixture f2; fx_init(&f2, 0, 3);
    check(ajp1_rekey_dev_deserialize(&f2.dev, blob, n) &&
              f2.dev.pairing.key_epoch == 1 &&
              f2.dev.state == AJP1_RK_PENDING && f2.dev.old_retained &&
              f2.dev.tuple_valid && f2.dev.tuple_reply_seq == 0 &&
              f2.dev.old_up_seq == 101,
          "PENDING 状态往返（四元组/旧保留）");
    blob[100] ^= 0xFF;
    check(!ajp1_rekey_dev_deserialize(&f2.dev, blob, n),
          "CRC 篡改拒绝");
    /* 双槽：提交落盘后掉电，冷启动恢复仍可自愈 */
    struct fixture f3; fx_init(&f3, 0, 3);
    f3.dev.up_seq = 101;
    struct ajp1_session_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 32; i++) ctx.device_key[i] = (uint8_t)i;
    memcpy(ctx.home_id, HOME_ID, 16);
    memcpy(ctx.hub_node, HUB_NODE, 6);
    memcpy(ctx.dev_node, DEV_NODE, 6);
    uint8_t nonce[16];
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)i;
    uint8_t req[AJP1_REKEY_REQ_CBOR_LEN];
    size_t rn = ajp1_rekey_build_request(&ctx, 7, 0, 1, nonce, req);
    uint8_t frame[AJP1_MTU];
    size_t fn = seal_down(0, AJP1_FT_DATA, 0x10, 7, 100, req, rn, frame);
    ajp1_rekey_dev_rx(&f3.dev, frame, fn, 1000);
    check(f3.dev.pairing.key_epoch == 1 && f3.persist_count >= 1,
          "提交已落盘双槽");
    /* 模拟掉电：新 fixture 共用同一双槽存储载回 */
    struct fixture f4; fx_init(&f4, 0, 3);
    memcpy(f4.slot_data, f3.slot_data, sizeof(f4.slot_data));
    memcpy(f4.slot_len, f3.slot_len, sizeof(f4.slot_len));
    uint8_t payload[AJP1_REKEY_DEV_BLOB_MAX];
    size_t plen = 0;
    check(ajp1_dual_slot_load(&f4.slots, payload, sizeof(payload),
                              &plen) &&
              ajp1_rekey_dev_deserialize(&f4.dev, payload, plen),
          "掉电后双槽恢复设备状态");
    ajp1_rekey_dev_cold_boot(&f4.dev, 4);
    check(f4.dev.pairing.key_epoch == 1 &&
              f4.dev.state == AJP1_RK_PENDING && f4.dev.up_seq == 0,
          "恢复后 epoch/状态保留 seq 归零");
    /* peer_epoch 自愈仍可达（旧空间 seq 冷启动从 0） */
    fn = seal_ack(0, 101, 0, frame);
    ajp1_rekey_dev_rx(&f4.dev, frame, fn, 2000);
    check(f4.sent_count == 1, "恢复后 peer_epoch 自愈重发");
}

int main(void)
{
    test_v8();
    test_v9();
    test_v11();
    test_freeze24();
    test_old_down();
    test_ser();
    printf("AJP1 rekey-device host test: 通过 %d 项，失败 %d 项\n",
           g_pass, g_fail);
    printf("结论：%s\n", g_fail ? "**红**" : "**绿**");
    return g_fail ? 1 : 0;
}
