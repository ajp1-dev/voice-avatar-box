/*
 * AJP1 配对状态机主机测试（第③b期）：向量 V6 全流程逐字节、
 * V4 纯函数面、PBKDF2 w0/w1、退避/级别拒绝/窗口/未认证
 * Pair_Error/超时等行为用例。
 *
 * 向量字面值抄自协议仓 tools/verify_vectors.py 的字面断言
 * （V4/V6 全中间值）；w0/w1 与 V4 共享秘密 S 由同一参考
 * 实现的输入独立复算（PBKDF2 / X25519，2026-12-13）。
 * --dump-vectors：输出 "NAME HEX" 行供集成方与 Python
 * 参考实现逐字节比对。
 *
 * 独立编译（不依赖 Makefile）：
 *   gcc -std=c11 -Wall -Wextra -Werror -O2 -Wno-deprecated-declarations \
 *     -I firmware/components/ajp1/include \
 *     tools/test_ajp1_host/test_pair.c \
 *     firmware/components/ajp1/src/ajp1_pair.c \
 *     firmware/components/ajp1/src/ajp1_pair_dev.c \
 *     firmware/components/ajp1/src/ajp1_pair_backoff.c \
 *     firmware/components/ajp1/src/ajp1_pair_crypto.c \
 *     firmware/components/ajp1/src/ajp1_frame.c \
 *     firmware/components/ajp1/src/ajp1_keys.c \
 *     firmware/components/ajp1/src/ajp1_crypto_util.c \
 *     firmware/components/ajp1/port/host/ajp1_crypto_openssl.c \
 *     -lcrypto -o /tmp/test_pair
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_crypto.h"
#include "ajp1_frame.h"
#include "ajp1_keys.h"
#include "ajp1_pair.h"

static int g_pass, g_fail;
static const char *g_group;
static bool g_dump;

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

static void dump_hex(const char *name, const uint8_t *buf, size_t len)
{
    if (!g_dump)
        return;
    printf("%s ", name);
    for (size_t i = 0; i < len; i++)
        printf("%02X", buf[i]);
    printf("\n");
}

/* ---- 向量公共输入（§15 前言 / verify_vectors.py） ---- */
static const uint8_t DEV_MAC[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEF};
static const uint8_t HUB_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xF0};
static const uint8_t HOME_ID[16] = {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,
                                    0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF};
static uint8_t HUB_ED_PRIV[32];   /* 0x20..0x3F */
static uint8_t SCALAR_X[32];      /* 0x11 * 32（设备） */
static uint8_t SCALAR_Y[32];      /* 0x22 * 32（网关） */
static uint8_t RAND_AA[16], RAND_BB[16];

/* ---- V6 字面值 ---- */
static const char *V6_W0 = "CFEBE7786E1E2E6F61A0F6DB5EA01904E653FE946F6EE3FC7ABE22439BE25977";
static const char *V6_W1 = "C29F7E1B858034C36C6533B6875A316659578B7AAED46374A58C3B47A78EB836";
static const char *V6_M1 = "4A120001246F28ABCDEF0003000000000053000485583A85AE014AE6D11FE7B8A3FE61587A9729FDB28F18ADA61B7EBEDCE6F2A32C6488CF675072E98AC9B949D1DC5B2EA67DFB137DC80C6AD063D21D81DB6F9DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA02";
static const char *V6_M2 = "4A121001246F28ABCDEF00070000000000B402040750C414F101E36EEAD9B43083AF2764D49D87084FC05E65456E7D4D0A72D00580DEB99109D6CC6293C94B1019E3044A0B8CB46457C30DABC52DB2F5E4AD981ABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB29ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70102F8A5C8ACA37A013DAEDE28E541D4E48EBC8C54E7F1AFCF90220456276D989C07057947FC950EADBE9CB54D7474261A537C879A8261B4511D999E26C41E5D420C";
static const char *V6_M3 = "4A120001246F28ABCDEF0000000000000011045290F7C46AEF935427AB9357F6846E81E7BFE13C5C22F23CF8AC68EDFC361179";
static const char *V6_M4 = "4A121001246F28ABCDEF000000000001002905387CA72A320A9B64622BA943CDCDB191D9A400BBECDD8040CA4BE7BCBBEFA15C86475915417DACB590EC10CC5BD2491B499E52771678A7AF";
static const char *V6_TH = "F5AE4FFA06E81F59C22492FC028599B088F0A2F0C34638C5065003D7887B2B65";
static const char *V6_DK = "630B2881F24EEEDE43A4B3BCA72FB5CB4E0B1DC791C1121CF922BD4C00CDC951";

/* ---- V4 字面值 ---- */
static const char *V4_S = "9E004098EFC091D4EC2663B4E9F5CFD4D7064571690B4BEA97AB146AB9F35056";
static const char *V4_M1 = "4A120001246F28ABCDEF0003000000000032007B4E909BBE7FFE44C465A220037D608EE35897D31EF972F07F74892CB0F73F13AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA01";
static const char *V4_M1B = "4A120001246F28ABCDEF000300000001007901434301C6822637C7D310EC57627BE00BA259D253749F4AAF644470CFFBE53A35F732420000000001000000000000000170000000000000006671C4CC635D908E8F34F8C48282446E7AD26C273A452D2A1F4DCE93FA1FF3A287AAF2C918AD5F3A5BE4B5C14CDFCF7C2F5E7DF90B45E627A8CD59C4DF4F160F";
static const char *V4_M2SEG = "4A121001246F28ABCDEF0007000000000093020FAA684ED28867B97F4A6A2DEE5DF8CE974E76B7018E3F22A1C4CF2678570F20BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB29ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70101";
static const char *V4_M2B = "4A121001246F28ABCDEF00070000000100790343430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70600000001000000000000000170000000000000000EFB73AF0F773EF552F0916C78C469408D9C2B9F756DF0781E4B63AE43A722FDD760310EEE27209C077BE98EEBCC98278B741F7517C82C9F445B561E6C36F105";
static const char *V4_TH = "732D03BEF84E51212E8DB6CCB9367519928D6AA24FACEA6E63D893BA86E256D2";
static const char *V4_KHS = "4B224A0D2FB3DEF788C4090EB5238359";
static const char *V4_FKD = "3736250D2AAD19B98ED739ECDDCD2791";
static const char *V4_FKH = "7E99D4E71AA9D4B5755F5E2D466CA336";
static const char *V4_FIND = "B2E37F403A9A071EE0B280D38AEF0520";
static const char *V4_FINH = "391073E92DBA01BE11096ABF99F4D034";
static const char *V4_DK = "CDBDB3B40D3E61DBE6A33D77B3813B0874892EFA7751ED6D21A009DC37541D9E";
static const char *V4_M3 = "4A120001246F28ABCDEF000000000000005104FF9B51E92FDEC27DDE14D26BA18238EFC498D31534A9D46324A44F28262F13F1DAC361D803DA1CAC4D6E2951F7E198C20C5DB81B78E6B4ECB9C324175DAEF87F47BB6AF2AFF916CBC7211F9871638968C6D83676BE5A5262114C4144E365E345";
static const char *V4_M4 = "4A121001246F28ABCDEF0000000000010029052216CAB3EBC80D911F2888941E23FD7B783C183DAD8022DBC0C2E3ADD1BF6C5864043CD093A7FB79707EAA559E67519C2DDDB5FB6334E94C";

/* ---- 测试端点：发件箱 + 回调记录 ---- */
struct side {
    uint8_t frames[32][AJP1_MTU];
    size_t lens[32];
    int count;
    struct ajp1_pair_result result;
    int paired_count;
    int failed_count;
    uint8_t last_error;
    int audit_lock_count, audit_unlock_count;
    uint32_t last_lock_ms;
    uint16_t epoch_to_allocate;
};

static bool side_send(void *user, const uint8_t peer_mac[6],
                      const uint8_t *frame, size_t len)
{
    struct side *s = user;
    (void)peer_mac;
    if (s->count >= 32 || len > AJP1_MTU)
        return false;
    memcpy(s->frames[s->count], frame, len);
    s->lens[s->count] = len;
    s->count++;
    return true;
}

static bool side_rand(void *user, uint8_t *out, size_t len)
{
    (void)user;
    return ajp1_random(out, len);
}

static bool side_allocate(void *user, const uint8_t dev_mac[6],
                          uint8_t dev_node_id[6], uint16_t *key_epoch,
                          uint8_t home_id[AJP1_HOME_ID_LEN])
{
    struct side *s = user;
    memcpy(dev_node_id, dev_mac, 6); /* 首次配对 node_id = 链路 MAC */
    *key_epoch = s->epoch_to_allocate;
    memcpy(home_id, HOME_ID, AJP1_HOME_ID_LEN);
    return true;
}

static void side_audit(void *user, const uint8_t dev_mac[6], uint8_t level,
                       bool locked, uint32_t lock_ms)
{
    struct side *s = user;
    (void)dev_mac; (void)level;
    if (locked) {
        s->audit_lock_count++;
        s->last_lock_ms = lock_ms;
    } else {
        s->audit_unlock_count++;
    }
}

static void side_paired(void *user, const struct ajp1_pair_result *result)
{
    struct side *s = user;
    s->result = *result;
    s->paired_count++;
}

static void side_failed(void *user, uint8_t error_code)
{
    struct side *s = user;
    s->failed_count++;
    s->last_error = error_code;
}

static void make_hub(struct ajp1_pair_hub *hub, struct side *s,
                     bool fixed_hooks)
{
    memset(s, 0, sizeof(*s));
    struct ajp1_pair_hub_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.hub_node_id, HUB_NODE, 6);
    memcpy(cfg.hub_mac, HUB_NODE, 6);
    memcpy(cfg.hub_ed_priv, HUB_ED_PRIV, 32);
    cfg.hub_boot = 7;
    cfg.allowed_levels = AJP1_PAIR_ALLOW_DEFAULT;
    cfg.send = side_send;
    cfg.rand = side_rand;
    cfg.user = s;
    cfg.allocate = side_allocate;
    cfg.audit = side_audit;
    cfg.on_paired = side_paired;
    if (fixed_hooks) {
        cfg.fixed_scalar = SCALAR_Y;
        cfg.fixed_rand = RAND_BB;
    }
    ajp1_pair_hub_init(hub, &cfg);
}

static void make_dev(struct ajp1_pair_dev *dev, struct side *s,
                     const uint8_t mac[6], bool fixed_hooks)
{
    memset(s, 0, sizeof(*s));
    struct ajp1_pair_dev_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.dev_mac, mac, 6);
    cfg.dev_boot = 3;
    cfg.sleep_flag = 0;
    cfg.send = side_send;
    cfg.rand = side_rand;
    cfg.user = s;
    cfg.on_paired = side_paired;
    cfg.on_failed = side_failed;
    if (fixed_hooks) {
        cfg.fixed_scalar = SCALAR_X;
        cfg.fixed_rand = RAND_AA;
    }
    ajp1_pair_dev_init(dev, &cfg);
}

/* 取发件箱最后一帧并清空（手动泵送） */
static size_t take_last(struct side *s, uint8_t *out)
{
    if (s->count == 0)
        return 0;
    s->count--;
    memcpy(out, s->frames[s->count], s->lens[s->count]);
    return s->lens[s->count];
}

static bool is_pair_error(const uint8_t *frame, size_t len, uint8_t code)
{
    return len == AJP1_HDR_LEN + 6 && frame[AJP1_HDR_LEN] == AJP1_PAIR_ERROR &&
           frame[AJP1_HDR_LEN + 1] == code;
}

/* 完整跑一轮握手（假定窗口已开），返回是否双端配对成功。
 * 中间帧不留存，供行为用例复用。 */
static bool run_handshake(struct ajp1_pair_hub *hub, struct side *hs,
                          struct ajp1_pair_dev *dev, struct side *ds,
                          const char *code, uint64_t now)
{
    uint8_t frame[AJP1_MTU];
    size_t n;
    if (!ajp1_pair_dev_start(dev, HUB_NODE, code, now))
        return false;
    n = take_last(ds, frame);
    if (ajp1_pair_hub_rx(hub, frame, n, now) != AJP1_OK)
        return false;
    n = take_last(hs, frame);
    if (n == 0 || ajp1_pair_dev_rx(dev, frame, n, now) != AJP1_OK)
        return false;
    n = take_last(ds, frame);
    if (n == 0 || ajp1_pair_hub_rx(hub, frame, n, now) != AJP1_OK)
        return false;
    n = take_last(hs, frame);
    if (n == 0 || ajp1_pair_dev_rx(dev, frame, n, now) != AJP1_OK)
        return false;
    return hs->paired_count > 0 && ds->paired_count > 0;
}

/* ---------------- 向量组 ---------------- */

static void test_pbkdf2_spake(void)
{
    g_group = "[PBKDF2]";
    printf("[PBKDF2/SPAKE2+] w0/w1 派生与单侧计算\n");
    uint8_t w0[32], w1[32];
    check(ajp1_spake2p_w0w1("1234", DEV_MAC, HUB_NODE, w0, w1),
          "w0w1 派生成功");
    check(hex_eq(w0, 32, V6_W0), "w0 与 V6 字面值一致");
    check(hex_eq(w1, 32, V6_W1), "w1 与 V6 字面值一致");

    struct ajp1_spake2p_ctx prover, verifier;
    check(ajp1_spake2p_start(&prover, true, w0, w1, SCALAR_X),
          "prover start");
    check(ajp1_spake2p_start(&verifier, false, w0, w1, SCALAR_Y),
          "verifier start");
    uint8_t m1[AJP1_MTU], m2[AJP1_MTU];
    unhex(V6_M1, m1);
    unhex(V6_M2, m2);
    check(memcmp(prover.share, m1 + AJP1_HDR_LEN + 1, 65) == 0,
          "pA 与 V6 M1 内一致");
    check(memcmp(verifier.share, m2 + AJP1_HDR_LEN + 1, 65) == 0,
          "pB 与 V6 M2 内一致");
    uint8_t ks_p[32], ks_v[32];
    check(ajp1_spake2p_finish(&prover, verifier.share, DEV_MAC, HUB_NODE,
                              ks_p),
          "prover finish");
    check(ajp1_spake2p_finish(&verifier, prover.share, DEV_MAC, HUB_NODE,
                              ks_v),
          "verifier finish");
    check(memcmp(ks_p, ks_v, 32) == 0, "双方 K_shared 一致");
    /* 对端 share 点校验：篡改 Y 坐标必须拒绝 */
    struct ajp1_spake2p_ctx bad;
    ajp1_spake2p_start(&bad, true, w0, w1, SCALAR_X);
    uint8_t bad_share[65];
    memcpy(bad_share, m2 + AJP1_HDR_LEN + 1, 65);
    bad_share[64] ^= 0x01;
    uint8_t dummy[32];
    check(!ajp1_spake2p_finish(&bad, bad_share, DEV_MAC, HUB_NODE, dummy),
          "非曲线点 share 被拒绝");
}

static void test_v6(void)
{
    g_group = "[V6]";
    printf("[V6] L2 SPAKE2+ 四步握手逐字节（状态机对跑）\n");
    struct ajp1_pair_hub hub;
    struct ajp1_pair_dev dev;
    struct side hs, ds;
    make_hub(&hub, &hs, true);
    make_dev(&dev, &ds, DEV_MAC, true);
    check(ajp1_pair_hub_open_window(&hub, "1234", 1000, 300000),
          "开窗口+短码");

    uint8_t frame[AJP1_MTU];
    size_t n;
    check(ajp1_pair_dev_start(&dev, HUB_NODE, "1234", 1000), "设备发 M1");
    n = take_last(&ds, frame);
    check(hex_eq(frame, n, V6_M1), "M1 帧字节与 V6 一致");
    dump_hex("V6_M1_FRAME", frame, n);
    check(ajp1_pair_hub_rx(&hub, frame, n, 1000) == AJP1_OK, "网关收 M1");
    n = take_last(&hs, frame);
    check(hex_eq(frame, n, V6_M2), "M2 帧字节与 V6 一致");
    dump_hex("V6_M2_FRAME", frame, n);
    check(hex_eq(hub.transcript_hash, 32, V6_TH), "TH 与 V6 一致");
    check(ajp1_pair_dev_rx(&dev, frame, n, 1000) == AJP1_OK, "设备收 M2");
    n = take_last(&ds, frame);
    check(hex_eq(frame, n, V6_M3), "M3 帧字节与 V6 一致");
    dump_hex("V6_M3_FRAME", frame, n);
    check(ajp1_pair_hub_rx(&hub, frame, n, 1000) == AJP1_OK, "网关收 M3");
    n = take_last(&hs, frame);
    check(hex_eq(frame, n, V6_M4), "M4 帧字节与 V6 一致");
    dump_hex("V6_M4_FRAME", frame, n);
    check(ajp1_pair_dev_rx(&dev, frame, n, 1000) == AJP1_OK, "设备收 M4");
    check(hs.paired_count == 1 && ds.paired_count == 1, "双端 on_paired");
    check(hex_eq(hs.result.device_key, 32, V6_DK), "网关 DeviceKey 一致");
    check(hex_eq(ds.result.device_key, 32, V6_DK), "设备 DeviceKey 一致");
    dump_hex("V6_DEVICE_KEY", ds.result.device_key, 32);
    check(memcmp(ds.result.dev_node_id, DEV_MAC, 6) == 0 &&
          memcmp(ds.result.home_id, HOME_ID, 16) == 0 &&
          ds.result.key_epoch == 0 && ds.result.level == 2 &&
          ds.result.neg_schema == 1 &&
          memcmp(ds.result.hub_node_id, HUB_NODE, 6) == 0,
          "M4 下发字段正确");
    check(hub.state == AJP1_PH_IDLE && dev.state == AJP1_PD_DONE,
          "终态正确");
}

static void test_v4(void)
{
    g_group = "[V4]";
    printf("[V4] L1 transcript 拼装与派生纯函数面\n");
    uint8_t m1[256], m1b[256], m2seg[256], m2b[256];
    size_t m1_len = unhex(V4_M1, m1);
    size_t m1b_len = unhex(V4_M1B, m1b);
    size_t m2seg_len = unhex(V4_M2SEG, m2seg);
    size_t m2b_len = unhex(V4_M2B, m2b);
    uint8_t transcript[AJP1_TRANSCRIPT_MAX];
    size_t tlen = ajp1_pair_transcript(1, DEV_MAC, HUB_NODE,
                                       m1, m1_len, m1b, m1b_len,
                                       m2seg, m2seg_len, m2b, m2b_len,
                                       transcript, sizeof(transcript));
    check(tlen == 474, "transcript 长 474B");
    uint8_t th[32];
    ajp1_sha256(transcript, tlen, th);
    check(hex_eq(th, 32, V4_TH), "TH 与 V4 一致");
    dump_hex("V4_TRANSCRIPT_HASH", th, 32);

    uint8_t s[32];
    unhex(V4_S, s);
    uint8_t khs[16], fkd[16], fkh[16];
    check(ajp1_pair_derive_keys(s, th, khs, fkd, fkh), "派生握手密钥");
    check(hex_eq(khs, 16, V4_KHS), "K_handshake 一致");
    check(hex_eq(fkd, 16, V4_FKD), "FK_dev 一致");
    check(hex_eq(fkh, 16, V4_FKH), "FK_hub 一致");
    uint8_t fin_d[16], fin_h[16];
    check(ajp1_pair_finished(fkd, th, fin_d) && hex_eq(fin_d, 16, V4_FIND),
          "Finished_dev 一致");
    check(ajp1_pair_finished(fkh, th, fin_h) && hex_eq(fin_h, 16, V4_FINH),
          "Finished_hub 一致");
    uint8_t dk[32];
    check(ajp1_pair_device_key(s, th, DEV_MAC, HOME_ID, dk) &&
          hex_eq(dk, 32, V4_DK), "DeviceKey 一致");

    /* M3/M4 用派生密钥经 ajp1_pair_finish_seal 复现 */
    uint8_t dev_ed_priv[32];
    memset(dev_ed_priv, 0x55, 32);
    uint8_t dev_sig[64];
    check(ajp1_ed25519_sign(dev_ed_priv, th, 32, dev_sig),
          "Device_Auth 签名");
    uint8_t m3_pt[80];
    memcpy(m3_pt, fin_d, 16);
    memcpy(m3_pt + 16, dev_sig, 64);
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_PAIR;
    hdr.flags = 0;
    hdr.ttl = 1;
    memcpy(hdr.peer_id, DEV_MAC, 6);
    hdr.boot = 0; hdr.seq = 0; hdr.len = 1 + 80;
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_pair_finish_seal(khs, &hdr, AJP1_PAIR_FINISH_DEV,
                                     m3_pt, sizeof(m3_pt),
                                     frame, sizeof(frame));
    check(hex_eq(frame, n, V4_M3), "M3 帧字节与 V4 一致");
    dump_hex("V4_M3_FRAME", frame, n);

    uint8_t m4_pt[40];
    memcpy(m4_pt, HOME_ID, 16);
    memcpy(m4_pt + 16, DEV_MAC, 6);
    m4_pt[22] = 0; m4_pt[23] = 0;
    memcpy(m4_pt + 24, fin_h, 16);
    hdr.flags = AJP1_FL_DOWN;
    hdr.seq = 1;
    hdr.len = 1 + 40;
    n = ajp1_pair_finish_seal(khs, &hdr, AJP1_PAIR_FINISH_HUB,
                              m4_pt, sizeof(m4_pt), frame, sizeof(frame));
    check(hex_eq(frame, n, V4_M4), "M4 帧字节与 V4 一致");
    dump_hex("V4_M4_FRAME", frame, n);
}

/* ---------------- 行为组 ---------------- */

/* 一轮错码尝试（窗口须已以错码打开）：设备用 "1234"、网关
 * 短码不同，M3 验证失败回 0x02。返回是否收到 0x02。 */
static bool wrong_code_attempt(struct ajp1_pair_hub *hub, struct side *hs,
                               struct ajp1_pair_dev *dev, struct side *ds,
                               uint64_t now)
{
    uint8_t frame[AJP1_MTU];
    size_t n;
    if (!ajp1_pair_dev_start(dev, HUB_NODE, "1234", now))
        return false;
    n = take_last(ds, frame);
    ajp1_pair_hub_rx(hub, frame, n, now);
    n = take_last(hs, frame);
    ajp1_pair_dev_rx(dev, frame, n, now);
    n = take_last(ds, frame);
    ajp1_pair_hub_rx(hub, frame, n, now);
    n = take_last(hs, frame);
    bool is_spake_fail = is_pair_error(frame, n, AJP1_PE_SPAKE_FAIL);
    ajp1_pair_dev_rx(dev, frame, n, now);
    return is_spake_fail;
}

static void test_wrong_code_backoff(void)
{
    g_group = "[BEHAVIOR-错码退避]";
    printf("[BEHAVIOR] 错码连续失败3次锁定、指数退避、到期释放\n");
    struct ajp1_pair_hub hub;
    struct ajp1_pair_dev dev;
    struct side hs, ds;
    make_hub(&hub, &hs, true);
    make_dev(&dev, &ds, DEV_MAC, true);

    /* §7.4「连续失败 3 次锁定」：前 2 次错码只计数、不锁定、
     * 不发审计；第 3 次首次锁定 1 分钟（§7.2 退避表首档）。 */
    ajp1_pair_hub_open_window(&hub, "9999", 0, 300000);
    check(wrong_code_attempt(&hub, &hs, &dev, &ds, 0),
          "第 1 次错码回 Pair_Error 0x02");
    check(hs.audit_lock_count == 0 && hub.stat_fail_crypto == 1,
          "第 1 次失败不锁定、无审计");
    check(ds.failed_count == 1 && ds.last_error == AJP1_PE_SPAKE_FAIL,
          "设备 on_failed(0x02)");
    ajp1_pair_hub_open_window(&hub, "9999", 1000, 300000);
    check(wrong_code_attempt(&hub, &hs, &dev, &ds, 1000),
          "第 2 次错码回 0x02");
    check(hs.audit_lock_count == 0 && hub.stat_fail_crypto == 2,
          "第 2 次失败仍不锁定、无审计");
    ajp1_pair_hub_open_window(&hub, "9999", 2000, 300000);
    check(wrong_code_attempt(&hub, &hs, &dev, &ds, 2000),
          "第 3 次错码回 0x02");
    check(hs.audit_lock_count == 1 && hs.last_lock_ms == 60000,
          "第 3 次失败锁定 1 分钟 + 审计事件 31");
    check(hub.stat_fail_crypto == 3, "密码学失败计数 3");

    /* 锁定期间即使改对短码也被限流 0x05，且不计数（档位不
     * 被锁定期内的尝试推进）。 */
    ajp1_pair_hub_open_window(&hub, "1234", 3000, 300000);
    uint8_t frame[AJP1_MTU];
    size_t n;
    ajp1_pair_dev_start(&dev, HUB_NODE, "1234", 3000);
    n = take_last(&ds, frame);
    ajp1_pair_hub_rx(&hub, frame, n, 3000);
    n = take_last(&hs, frame);
    check(is_pair_error(frame, n, AJP1_PE_RATE_LIMITED),
          "锁定期间回 0x05");
    check(hub.stat_fail_crypto == 3 && hs.audit_lock_count == 1,
          "锁定期内尝试不计数、不重复审计");
    ajp1_pair_dev_rx(&dev, frame, n, 3000);

    /* 到期后每次再失败立即进下一档：5/15/30/60 分钟，封顶
     * 60 分钟（§7.2 第 3 条，上限 1 小时）。 */
    static const uint32_t tiers_ms[] = {300000, 900000, 1800000,
                                        3600000, 3600000};
    uint64_t now = 2000 + 61000; /* 首档 1 分钟到期后 */
    for (size_t i = 0; i < sizeof(tiers_ms) / sizeof(tiers_ms[0]); i++) {
        ajp1_pair_hub_open_window(&hub, "9999", now, 300000);
        check(wrong_code_attempt(&hub, &hs, &dev, &ds, now),
              "到期后再错码回 0x02");
        check(hs.audit_lock_count == 2 + (int)i &&
                  hs.last_lock_ms == tiers_ms[i],
              "退避档位递增/封顶正确");
        now += tiers_ms[i] + 1000;
    }
    check(hub.stat_fail_crypto == 8, "密码学失败计数 8");

    /* 退避到期后正确短码配对成功：审计解除 + 连续计数清零。 */
    ajp1_pair_hub_open_window(&hub, "1234", now, 300000);
    check(run_handshake(&hub, &hs, &dev, &ds, "1234", now),
          "退避到期后配对成功");
    check(hs.audit_unlock_count == 1, "审计解除事件");
    check(memcmp(hs.result.device_key, ds.result.device_key, 32) == 0,
          "双端 DeviceKey 一致");

    /* 成功清零的证明：再错 1 次不锁定（计数从 1 重新起），
     * 随后成功也不发解除审计（从未锁定）。 */
    now += 1000;
    ajp1_pair_hub_open_window(&hub, "9999", now, 300000);
    check(wrong_code_attempt(&hub, &hs, &dev, &ds, now),
          "清零后再错码回 0x02");
    check(hs.audit_lock_count == 6, "清零后第 1 次失败不锁定");
    now += 1000;
    ajp1_pair_hub_open_window(&hub, "1234", now, 300000);
    int paired_before = hs.paired_count;
    check(run_handshake(&hub, &hs, &dev, &ds, "1234", now) &&
              hs.paired_count == paired_before + 1,
          "再次配对成功");
    check(hs.audit_unlock_count == 1, "未锁定过不发解除审计");
}

static void test_level_reject(void)
{
    g_group = "[BEHAVIOR-级别拒绝]";
    printf("[BEHAVIOR] L3 默认拒 0x0F、L1 拒 0x01 均不计退避\n");
    struct ajp1_pair_hub hub;
    struct side hs;
    make_hub(&hub, &hs, true);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);

    /* 手工构造 L1/L3 形态 M1：0x00 || 32B 公钥 || rand || level */
    for (int i = 0; i < 2; i++) {
        uint8_t level = i == 0 ? 3 : 1;
        uint8_t frame[AJP1_HDR_LEN + 50];
        struct ajp1_hdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.type = AJP1_FT_PAIR;
        hdr.ttl = 1;
        memcpy(hdr.peer_id, DEV_MAC, 6);
        hdr.boot = 3; hdr.seq = 0; hdr.len = 50;
        ajp1_hdr_encode(&hdr, frame);
        memset(frame + AJP1_HDR_LEN, 0x42, 50);
        frame[AJP1_HDR_LEN] = AJP1_PAIR_M1;
        frame[AJP1_HDR_LEN + 49] = level;
        check(ajp1_pair_hub_rx(&hub, frame, sizeof(frame), 0) == AJP1_OK,
              level == 3 ? "L3 M1 已处理" : "L1 M1 已处理");
        uint8_t resp[AJP1_MTU];
        size_t n = take_last(&hs, resp);
        check(is_pair_error(resp, n,
                            level == 3 ? AJP1_PE_LEVEL_REJECTED
                                       : AJP1_PE_CERT_INVALID),
              level == 3 ? "L3 回 0x0F" : "L1 回 0x01");
    }
    check(hs.audit_lock_count == 0 && hub.stat_fail_crypto == 0,
          "级别拒绝不计退避、无审计");
    bool any_fail = false;
    for (size_t i = 0; i < AJP1_PAIR_BACKOFF_SLOTS; i++)
        if (hub.backoff[i].used && hub.backoff[i].fail_count > 0)
            any_fail = true;
    check(!any_fail, "退避表无失败记录");
}

static void test_window_closed(void)
{
    g_group = "[BEHAVIOR-窗口未开]";
    printf("[BEHAVIOR] 窗口未开拒 0x03，错误哈希为 SHA256(M1 payload)[:4]\n");
    struct ajp1_pair_hub hub;
    struct ajp1_pair_dev dev;
    struct side hs, ds;
    make_hub(&hub, &hs, true);
    make_dev(&dev, &ds, DEV_MAC, true);
    /* 不开窗口 */
    ajp1_pair_dev_start(&dev, HUB_NODE, "1234", 0);
    uint8_t frame[AJP1_MTU];
    size_t n = take_last(&ds, frame);
    uint8_t hash[32];
    ajp1_sha256(frame + AJP1_HDR_LEN, n - AJP1_HDR_LEN, hash);
    ajp1_pair_hub_rx(&hub, frame, n, 0);
    n = take_last(&hs, frame);
    check(is_pair_error(frame, n, AJP1_PE_WINDOW_CLOSED), "回 0x03");
    check(memcmp(frame + AJP1_HDR_LEN + 2, hash, 4) == 0,
          "错误载荷哈希口径正确");
    ajp1_pair_dev_rx(&dev, frame, n, 0);
    check(ds.failed_count == 1 && ds.last_error == AJP1_PE_WINDOW_CLOSED,
          "设备 on_failed(0x03)");
    check(hub.stat_fail_crypto == 0 && hs.audit_lock_count == 0,
          "窗口拒绝不计数");
}

static void craft_pair_error(uint8_t *frame, size_t *len, uint8_t flags)
{
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_PAIR;
    hdr.flags = flags;
    hdr.ttl = 1;
    memcpy(hdr.peer_id, DEV_MAC, 6);
    hdr.boot = 3; hdr.seq = 0; hdr.len = 6;
    ajp1_hdr_encode(&hdr, frame);
    frame[AJP1_HDR_LEN] = AJP1_PAIR_ERROR;
    frame[AJP1_HDR_LEN + 1] = AJP1_PE_SPAKE_FAIL;
    memset(frame + AJP1_HDR_LEN + 2, 0, 4);
    *len = AJP1_HDR_LEN + 6;
}

static void test_unauth_error(void)
{
    g_group = "[BEHAVIOR-未认证错误]";
    printf("[BEHAVIOR] 未认证 Pair_Error 不计数；超 5 次延迟响应 60 秒\n");
    struct ajp1_pair_hub hub;
    struct ajp1_pair_dev dev;
    struct side hs, ds;
    make_hub(&hub, &hs, true);
    make_dev(&dev, &ds, DEV_MAC, true);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);

    /* 固定 M1 字节反复喂网关，每轮用伪造 Pair_Error 中止 */
    uint8_t m1[AJP1_MTU];
    size_t m1_len = unhex(V6_M1, m1);
    uint8_t frame[AJP1_MTU];
    size_t n;
    for (int round = 0; round < 6; round++) {
        ajp1_pair_hub_rx(&hub, m1, m1_len, 0);
        n = take_last(&hs, frame);
        check(n > 0 && frame[AJP1_HDR_LEN] == AJP1_PAIR_M2,
              "每轮 M1 得 M2");
        craft_pair_error(frame, &n, 0);
        ajp1_pair_hub_rx(&hub, frame, n, 0);
        check(hub.state == AJP1_PH_IDLE, "伪造错误终止当次握手");
    }
    check(hub.stat_fail_crypto == 0 && hs.audit_lock_count == 0,
          "未认证中止不计退避、无审计");
    /* 第 6 次中止后进入延迟期：新 M1 静默丢弃（无响应） */
    ajp1_pair_hub_rx(&hub, m1, m1_len, 1000);
    check(hs.count == 0, "延迟期内 M1 无响应");
    /* 延迟到期后正常处理，合法配对可完成 */
    check(run_handshake(&hub, &hs, &dev, &ds, "1234", 61000),
          "延迟到期后合法配对成功");
}

static void test_timeout(void)
{
    g_group = "[BEHAVIOR-超时]";
    printf("[BEHAVIOR] 握手超时中止并清零\n");
    struct ajp1_pair_hub hub;
    struct ajp1_pair_dev dev;
    struct side hs, ds;
    make_hub(&hub, &hs, true);
    make_dev(&dev, &ds, DEV_MAC, true);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);

    ajp1_pair_dev_start(&dev, HUB_NODE, "1234", 0);
    uint8_t frame[AJP1_MTU];
    size_t n = take_last(&ds, frame);
    ajp1_pair_hub_rx(&hub, frame, n, 0);
    check(hub.state == AJP1_PH_WAIT_M3, "网关等 M3");
    ajp1_pair_hub_tick(&hub, AJP1_PAIR_TIMEOUT_MS + 1);
    check(hub.state == AJP1_PH_IDLE, "网关超时回 IDLE");
    bool zeroed = true;
    for (size_t i = 0; i < 32; i++)
        if (hub.shared[i] != 0)
            zeroed = false;
    check(zeroed, "超时后共享秘密已清零");
    ajp1_pair_dev_tick(&dev, AJP1_PAIR_TIMEOUT_MS + 1);
    check(dev.state == AJP1_PD_IDLE && ds.failed_count == 1,
          "设备超时 on_failed 并回 IDLE");
}

static void test_second_device_and_tamper(void)
{
    g_group = "[BEHAVIOR-同窗口第二台]";
    printf("[BEHAVIOR] 同窗口连续配两台（生产随机路径）；M2 篡改被拒\n");
    struct ajp1_pair_hub hub;
    struct side hs;
    make_hub(&hub, &hs, false); /* 无 fixed 钩子，走 rand 回调 */
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);

    struct ajp1_pair_dev dev1, dev2;
    struct side ds1, ds2;
    make_dev(&dev1, &ds1, DEV_MAC, false);
    static const uint8_t MAC2[6] = {0x24,0x6F,0x28,0xAB,0xCD,0x01};
    make_dev(&dev2, &ds2, MAC2, false);
    check(run_handshake(&hub, &hs, &dev1, &ds1, "1234", 0),
          "第一台配对成功");
    check(hub.window_open, "成功后窗口保持打开");
    check(run_handshake(&hub, &hs, &dev2, &ds2, "1234", 1000),
          "同窗口第二台配对成功");
    check(memcmp(ds2.result.dev_node_id, MAC2, 6) == 0,
          "第二台 node_id 分配正确");
    check(memcmp(ds1.result.device_key, ds2.result.device_key, 32) != 0,
          "两台 DeviceKey 独立");

    /* M2 签名篡改：设备验签失败中止 */
    struct ajp1_pair_dev dev3;
    struct side ds3;
    make_dev(&dev3, &ds3, DEV_MAC, true);
    ajp1_pair_dev_start(&dev3, HUB_NODE, "1234", 2000);
    uint8_t frame[AJP1_MTU];
    size_t n = take_last(&ds3, frame);
    /* 网关侧 fixed 钩子未开，用同一 hub 继续：M1 合法即可 */
    ajp1_pair_hub_rx(&hub, frame, n, 2000);
    n = take_last(&hs, frame);
    frame[n - 1] ^= 0x01; /* 篡改签名尾字节 */
    ajp1_pair_dev_rx(&dev3, frame, n, 2000);
    check(ds3.failed_count == 1 && ds3.last_error == 0x0B,
          "M2 验签失败 on_failed(0x0B)");
    check(dev3.state == AJP1_PD_IDLE, "篡改后设备回 IDLE");
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--dump-vectors") == 0)
            g_dump = true;
    for (int i = 0; i < 32; i++) {
        HUB_ED_PRIV[i] = (uint8_t)(0x20 + i);
        SCALAR_X[i] = 0x11;
        SCALAR_Y[i] = 0x22;
    }
    memset(RAND_AA, 0xAA, 16);
    memset(RAND_BB, 0xBB, 16);

    test_pbkdf2_spake();
    test_v6();
    test_v4();
    test_wrong_code_backoff();
    test_level_reject();
    test_window_closed();
    test_unauth_error();
    test_timeout();
    test_second_device_and_tamper();

    printf("================================================\n");
    printf("AJP1 pair host test: 通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    printf(g_fail ? "结论：**红**\n" : "结论：**绿**\n");
    return g_fail ? 1 : 0;
}
