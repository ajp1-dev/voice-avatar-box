/*
 * AJP1 核心层主机测试（第③a期）：向量逐字节复现 + 负例 + 重放/回绕判定表。
 *
 * 向量输入输出取自线级规范 v0.4 §15 与协议仓 tools/verify_vectors.py
 * 实跑（2026-12-13 本机复跑全绿，143 个发布值与规范文本一致）。
 * --dump-vectors：输出 "NAME HEX" 行供 cross_check.py 与 Python
 * 参考实现逐字节比对（交叉实现验收）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_frame.h"
#include "ajp1_keys.h"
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

static void dump_hex(const char *name, const uint8_t *buf, size_t len)
{
    printf("%s ", name);
    for (size_t i = 0; i < len; i++)
        printf("%02X", buf[i]);
    printf("\n");
}

/* 公共输入（§15 前言） */
static struct ajp1_session_ctx ctx_dev = {
    .device_key = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
                   16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31},
    .home_id = {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,
                0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF},
    .hub_node = {0x24,0x6F,0x28,0xAB,0xCD,0xF0},
    .dev_node = {0x24,0x6F,0x28,0xAB,0xCD,0xEF},
    .key_epoch = 0,
};
static const uint8_t DEV_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEF};
static const uint8_t HUB_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xF0};
static const uint8_t RELAY_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0x01};

/* V1 跌倒 CBOR（§8.4） */
static const char *CBOR_FALL = "A40000010302A2000001185C0303";

static size_t build_v1(uint8_t *out, size_t cap)
{
    uint8_t key[16], pt[32];
    size_t pt_len = unhex(CBOR_FALL, pt);
    if (!ajp1_session_key(&ctx_dev, AJP1_DIR_UP, 3, key))
        return 0;
    struct ajp1_hdr h = { .type = AJP1_FT_DATA, .flags = 0x0E, .ttl = 1,
                          .boot = 3, .seq = 128, .len = (uint16_t)pt_len };
    memcpy(h.peer_id, DEV_NODE, 6);
    return ajp1_frame_seal(key, &h, pt, pt_len, out, cap);
}

static void test_v1(bool dump)
{
    g_group = "[V1]";
    printf("[V1] 上行 Data 跌倒确认\n");
    uint8_t key[16];
    check(ajp1_session_key(&ctx_dev, AJP1_DIR_UP, 3, key), "session key 派生");
    check(hex_eq(key, 16, "C2952470AE9852ECD94057131AFB9448"), "Key_Up 逐字节");
    uint8_t frame[250];
    size_t n = build_v1(frame, sizeof(frame));
    check(n == 48, "整帧 48B");
    check(hex_eq(frame, n,
          "4A130E01246F28ABCDEF000300000080000E7C4CB93B70708C03F956F19507EE9789794164640896A2E298DB095D1363"),
          "整帧逐字节");
    /* open 往返 + CBOR 解码 */
    uint8_t pt[216];
    struct ajp1_hdr hdr;
    check(ajp1_frame_open(key, frame, n, pt, sizeof(pt), &hdr) == AJP1_OK,
          "open 往返");
    check(hex_eq(pt, hdr.len, CBOR_FALL), "明文 CBOR 逐字节");
    struct ajp1_cbor_node nodes[16];
    size_t used = 0;
    check(ajp1_cbor_decode(pt, hdr.len, nodes, 16, &used) == AJP1_OK,
          "CBOR 解码");
    long ev = ajp1_cbor_map_get(nodes, 0, 1);
    long lv = ajp1_cbor_map_get(nodes, 0, 3);
    check(ev > 0 && nodes[ev].i == 3, "event=3 fall_confirmed");
    check(lv > 0 && nodes[lv].i == 3, "level=3 与 flags 一致");
    /* 篡改一位密文必须验签失败 */
    frame[20] ^= 1;
    check(ajp1_frame_open(key, frame, n, pt, sizeof(pt), &hdr) ==
          AJP1_ERR_CRYPTO, "篡改密文拒绝");
    if (dump) {
        uint8_t f2[250];
        dump_hex("V1_FRAME", f2, build_v1(f2, sizeof(f2)));
        dump_hex("V1_KEY_UP", key, 16);
    }
}

static void test_v2(bool dump)
{
    g_group = "[V2]";
    printf("[V2] 下行 ACK（peer_epoch，固定部 12B）\n");
    uint8_t key[16], ack[12];
    unhex("000000800003010000000000", ack);
    check(ajp1_session_key(&ctx_dev, AJP1_DIR_DOWN, 7, key), "Key_Down 派生");
    struct ajp1_hdr h = { .type = AJP1_FT_ACK, .flags = 0x16, .ttl = 1,
                          .boot = 7, .seq = 42, .len = 12 };
    memcpy(h.peer_id, DEV_NODE, 6);
    uint8_t frame[250];
    size_t n = ajp1_frame_seal(key, &h, ack, 12, frame, sizeof(frame));
    check(n == 46, "整帧 46B");
    check(hex_eq(frame, n,
          "4A141601246F28ABCDEF00070000002A000CE19FFF4A3ECE36168BAD33C3E0922828EE7BEADEF1479EC51BD45BBD"),
          "整帧逐字节");
    if (dump)
        dump_hex("V2_FRAME", frame, n);
}

static void test_v3(bool dump)
{
    g_group = "[V3]";
    printf("[V3] 信标 Ed25519（L1 证书 120B，整帧 205B）\n");
    /* 证书字节取自向量（CA 私钥 0x44*32 签发）；本层只验信标签名，
     * 证书构造/链验证属配对期。 */
    uint8_t cert[120], hub_priv[32], hub_pub[32];
    unhex("43430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70600000001000000000000000170000000000000000EFB73AF0F773EF552F0916C78C469408D9C2B9F756DF0781E4B63AE43A722FDD760310EEE27209C077BE98EEBCC98278B741F7517C82C9F445B561E6C36F105",
          cert);
    for (int i = 0; i < 32; i++)
        hub_priv[i] = (uint8_t)(0x20 + i);
    check(ajp1_ed25519_pubkey(hub_priv, hub_pub), "hub 公钥派生");
    check(memcmp(hub_pub, cert + 3, 32) == 0, "公钥与证书 [3:35] 一致");
    struct ajp1_hdr h = { .type = AJP1_FT_BEACON, .flags = 0x00, .ttl = 1,
                          .boot = 7, .seq = 1000, .len = 123 };
    memcpy(h.peer_id, HUB_NODE, 6);
    const uint8_t payload3[3] = {0x06, 0x00, 0x07};
    uint8_t frame[250];
    size_t n = ajp1_beacon_sign(hub_priv, &h, payload3, cert, 120,
                                frame, sizeof(frame));
    check(n == 205, "整帧 205B");
    check(hex_eq(frame, n,
          "4A100001246F28ABCDF00007000003E8007B06000743430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70600000001000000000000000170000000000000000EFB73AF0F773EF552F0916C78C469408D9C2B9F756DF0781E4B63AE43A722FDD760310EEE27209C077BE98EEBCC98278B741F7517C82C9F445B561E6C36F1050CB8EB6E08A3FD881881D115EDB014F7D824F3843DF6A4B2A59B77E9992B6FE630BB269A83566A6B1758AAA16FF50B4550FE85DCCECDEE6E0FA385507519940A"),
          "整帧逐字节（含签名）");
    struct ajp1_hdr hdr;
    check(ajp1_beacon_verify(hub_pub, frame, n, &hdr) == AJP1_OK, "验签通过");
    frame[30] ^= 1;
    check(ajp1_beacon_verify(hub_pub, frame, n, &hdr) == AJP1_ERR_CRYPTO,
          "篡改凭证拒绝");
    if (dump) {
        uint8_t f2[250];
        size_t m = ajp1_beacon_sign(hub_priv, &h, payload3, cert, 120,
                                    f2, sizeof(f2));
        dump_hex("V3_FRAME", f2, m);
    }
}

static struct ajp1_session_ctx ctx_relay(void)
{
    struct ajp1_session_ctx c = ctx_dev;
    memset(c.device_key, 0x33, 32);
    memcpy(c.dev_node, RELAY_NODE, 6);
    return c;
}

static void test_v5(bool dump)
{
    g_group = "[V5]";
    printf("[V5] 上行 Relay 封装（外层 flags 0x06）\n");
    uint8_t inner[250];
    size_t inner_len = build_v1(inner, sizeof(inner));
    struct ajp1_session_ctx rc = ctx_relay();
    uint8_t key[16];
    check(ajp1_session_key(&rc, AJP1_DIR_UP, 5, key), "relay Key_Up 派生");
    struct ajp1_hdr h = { .type = AJP1_FT_RELAY, .flags = 0x06, .ttl = 1,
                          .boot = 5, .seq = 77, .len = (uint16_t)inner_len };
    memcpy(h.peer_id, RELAY_NODE, 6);
    uint8_t frame[250];
    size_t n = ajp1_frame_seal(key, &h, inner, inner_len, frame, sizeof(frame));
    check(hex_eq(frame, n,
          "4A160601246F28ABCD0100050000004D003087FD7F9D4862F37CED97E789235450A962623649837402C70C8190ED0C7AF3D5C702B05E495E14F547E814EE779EB84AE852EE8FE1B0D8DE136F79779A1800DE"),
          "外层整帧逐字节");
    /* 拆封后内层原样 */
    uint8_t pt[216];
    struct ajp1_hdr hdr;
    check(ajp1_frame_open(key, frame, n, pt, sizeof(pt), &hdr) == AJP1_OK &&
          hdr.len == inner_len && memcmp(pt, inner, inner_len) == 0,
          "拆封内层原样");
    if (dump)
        dump_hex("V5_FRAME", frame, n);
}

static void test_v10(bool dump)
{
    g_group = "[V10]";
    printf("[V10] 下行 Relay（内层 ACK bit6=1，hub_seq=43）\n");
    uint8_t ack[12], k_down[16];
    unhex("000000800003010000000000", ack);
    ajp1_session_key(&ctx_dev, AJP1_DIR_DOWN, 7, k_down);
    struct ajp1_hdr ih = { .type = AJP1_FT_ACK, .flags = 0x56, .ttl = 1,
                           .boot = 7, .seq = 43, .len = 12 };
    memcpy(ih.peer_id, DEV_NODE, 6);
    uint8_t inner[250];
    size_t inner_len = ajp1_frame_seal(k_down, &ih, ack, 12,
                                       inner, sizeof(inner));
    check(hex_eq(inner, inner_len,
          "4A145601246F28ABCDEF00070000002B000C1C9A401BD908C13787AE53054F4AF3062C738E03DCC5A788E2708A2D"),
          "内层整帧逐字节");
    struct ajp1_session_ctx rc = ctx_relay();
    uint8_t rk[16];
    ajp1_session_key(&rc, AJP1_DIR_DOWN, 7, rk);
    struct ajp1_hdr oh = { .type = AJP1_FT_RELAY, .flags = 0x16, .ttl = 1,
                           .boot = 7, .seq = 103, .len = (uint16_t)inner_len };
    memcpy(oh.peer_id, RELAY_NODE, 6);
    uint8_t frame[250];
    size_t n = ajp1_frame_seal(rk, &oh, inner, inner_len, frame, sizeof(frame));
    check(n == 80, "外层整帧 80B");
    check(hex_eq(frame, n,
          "4A161601246F28ABCD01000700000067002EE30D57CD2057BEDC44BEBC8352B1E9E308CCFE2203B96277D231D568C70F5670B1A3037C6EF4A6D97E5489E0920AEF4CB9E4859299B3512F492168033321"),
          "外层整帧逐字节");
    if (dump) {
        dump_hex("V10_INNER", inner, inner_len);
        dump_hex("V10_FRAME", frame, n);
    }
}

static void test_v13(bool dump)
{
    g_group = "[V13]";
    printf("[V13] 回绕后首帧（epoch=1，WRAP 位绑 Tag）\n");
    struct ajp1_session_ctx c = ctx_dev;
    c.key_epoch = 1;
    uint8_t k_pre[16], k_post[16];
    ajp1_session_key(&c, AJP1_DIR_UP, 0xFF05, k_pre);
    ajp1_session_key(&c, AJP1_DIR_UP, 0x0100, k_post);
    /* 回绕前：Rekey 回复 CBOR {0:0,1:0x45,2:{26:1,28:hmac},3:0} */
    uint8_t rk_nonce[16];
    unhex("000102030405060708090A0B0C0D0E0F", rk_nonce);
    uint8_t hmac_out[32];
    uint8_t msg[5 + 2 + 16];
    memcpy(msg, "rk-ok", 5);
    msg[5] = 0; msg[6] = 1;
    memcpy(msg + 7, rk_nonce, 16);
    ajp1_hmac_sha256(k_pre, 16, msg, sizeof(msg), hmac_out);
    uint8_t cbor[64];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, cbor, sizeof(cbor));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_uint(&w, 0x45);
    ajp1_cbor_put_uint(&w, 2); ajp1_cbor_put_map_hdr(&w, 2);
    ajp1_cbor_put_uint(&w, 26); ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, 28); ajp1_cbor_put_bytes(&w, hmac_out, 16);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_uint(&w, 0);
    size_t cbor_len = ajp1_cbor_writer_finish(&w);
    check(cbor_len == 32, "回复 CBOR 32B");
    struct ajp1_hdr h = { .type = AJP1_FT_DATA, .flags = 0x00, .ttl = 1,
                          .boot = 0xFF05, .seq = 0, .len = (uint16_t)cbor_len };
    memcpy(h.peer_id, DEV_NODE, 6);
    uint8_t frame[250];
    size_t n = ajp1_frame_seal(k_pre, &h, cbor, cbor_len, frame, sizeof(frame));
    check(hex_eq(frame, n,
          "4A130001246F28ABCDEFFF05000000000020B3821DF525CF7806DB923FBB20D0B6E2A8106125C20E453EBB1E459EE716234C5B727902AE34B547A130E03371235F6A"),
          "回绕前帧逐字节");
    if (dump)
        dump_hex("V13_PRE_FRAME", frame, n);
    /* 回绕后：跌倒 Data，flags 0x2E（WRAP=1） */
    uint8_t pt[32];
    size_t pt_len = unhex(CBOR_FALL, pt);
    struct ajp1_hdr h2 = { .type = AJP1_FT_DATA, .flags = 0x2E, .ttl = 1,
                           .boot = 0x0100, .seq = 0, .len = (uint16_t)pt_len };
    memcpy(h2.peer_id, DEV_NODE, 6);
    n = ajp1_frame_seal(k_post, &h2, pt, pt_len, frame, sizeof(frame));
    check(hex_eq(frame, n,
          "4A132E01246F28ABCDEF010000000000000ECC21E7F3E90688F62FB8743548F7FB1019A4D5011FCF607769CD65890084"),
          "回绕后帧逐字节");
    if (dump)
        dump_hex("V13_POST_FRAME", frame, n);
}

/* V4/V6 密钥派生部分（配对状态机属③b，本期验原语与派生链） */
static void test_v4_derivation(bool dump)
{
    g_group = "[V4]";
    printf("[V4] L1 配对密钥派生（X25519+HKDF+Pair_Finish）\n");
    uint8_t dev_priv[32], hub_priv[32], hub_pub[32], s[32];
    memset(dev_priv, 0x11, 32);
    memset(hub_priv, 0x22, 32);
    check(ajp1_x25519_pubkey(hub_priv, hub_pub), "hub X25519 公钥");
    check(ajp1_x25519(dev_priv, hub_pub, s), "X25519 共享秘密");
    uint8_t th[32];
    unhex("732D03BEF84E51212E8DB6CCB9367519928D6AA24FACEA6E63D893BA86E256D2", th);
    uint8_t info[2 + 32], k_hs[16], fk_dev[16], fk_hub[16];
    memcpy(info, "hs", 2); memcpy(info + 2, th, 32);
    ajp1_hkdf_sha256(s, 32, (const uint8_t *)"AJP1-HS-V1", 10,
                     info, 34, k_hs, 16);
    check(hex_eq(k_hs, 16, "4B224A0D2FB3DEF788C4090EB5238359"), "K_handshake");
    uint8_t info2[6 + 32];
    memcpy(info2, "fk-dev", 6); memcpy(info2 + 6, th, 32);
    ajp1_hkdf_sha256(s, 32, (const uint8_t *)"AJP1-HS-V1", 10,
                     info2, 38, fk_dev, 16);
    check(hex_eq(fk_dev, 16, "3736250D2AAD19B98ED739ECDDCD2791"), "FK_dev");
    memcpy(info2, "fk-hub", 6);
    ajp1_hkdf_sha256(s, 32, (const uint8_t *)"AJP1-HS-V1", 10,
                     info2, 38, fk_hub, 16);
    check(hex_eq(fk_hub, 16, "7E99D4E71AA9D4B5755F5E2D466CA336"), "FK_hub");
    uint8_t fin[32];
    ajp1_hmac_sha256(fk_dev, 16, th, 32, fin);
    check(hex_eq(fin, 16, "B2E37F403A9A071EE0B280D38AEF0520"), "Finished_dev");
    /* DeviceKey */
    uint8_t dk_info[2 + 32 + 6 + 16], dk[32];
    memcpy(dk_info, "dk", 2);
    memcpy(dk_info + 2, th, 32);
    memcpy(dk_info + 34, DEV_NODE, 6);
    memcpy(dk_info + 40, ctx_dev.home_id, 16);
    ajp1_hkdf_sha256(s, 32, (const uint8_t *)"AJP1-DK-V1", 10,
                     dk_info, sizeof(dk_info), dk, 32);
    check(hex_eq(dk, 32,
          "CDBDB3B40D3E61DBE6A33D77B3813B0874892EFA7751ED6D21A009DC37541D9E"),
          "DeviceKey");
    /* M3 Pair_Finish seal：Finished_dev || 设备 Ed25519 签名(TH) */
    uint8_t dev_ed[32], dev_sig[64], m3_pt[16 + 64];
    memset(dev_ed, 0x55, 32);
    ajp1_ed25519_sign(dev_ed, th, 32, dev_sig);
    memcpy(m3_pt, fin, 16);
    memcpy(m3_pt + 16, dev_sig, 64);
    struct ajp1_hdr h = { .type = AJP1_FT_PAIR, .flags = 0x00, .ttl = 1,
                          .boot = 0, .seq = 0, .len = 1 + 80 };
    memcpy(h.peer_id, DEV_NODE, 6);
    uint8_t frame[250];
    size_t n = ajp1_pair_finish_seal(k_hs, &h, AJP1_PAIR_FINISH_DEV,
                                     m3_pt, 80, frame, sizeof(frame));
    check(n == 115, "M3 整帧 115B");
    check(hex_eq(frame, n,
          "4A120001246F28ABCDEF000000000000005104FF9B51E92FDEC27DDE14D26BA18238EFC498D31534A9D46324A44F28262F13F1DAC361D803DA1CAC4D6E2951F7E198C20C5DB81B78E6B4ECB9C324175DAEF87F47BB6AF2AFF916CBC7211F9871638968C6D83676BE5A5262114C4144E365E345"),
          "M3 整帧逐字节");
    uint8_t pt[216], subtype;
    struct ajp1_hdr hdr;
    check(ajp1_pair_finish_open(k_hs, frame, n, &subtype, pt, sizeof(pt),
                                &hdr) == AJP1_OK && subtype == 0x04 &&
          memcmp(pt, m3_pt, 80) == 0, "M3 open 往返");
    if (dump)
        dump_hex("V4_M3_FRAME", frame, n);
}

/* 标量取负 mod n（测试辅助，非核心层） */
static void scalar_neg(const uint8_t in[32], uint8_t out[32])
{
    static const uint8_t n[32] = {
        0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xBC,0xE6,0xFA,0xAD,0xA7,0x17,0x9E,0x84,
        0xF3,0xB9,0xCA,0xC2,0xFC,0x63,0x25,0x51 };
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int v = n[i] - in[i] - borrow;
        borrow = v < 0;
        out[i] = (uint8_t)(v + (borrow ? 256 : 0));
    }
}

static void test_v6_derivation(bool dump)
{
    g_group = "[V6]";
    printf("[V6] L2 SPAKE2+ 派生（P-256 群运算+TT+K_shared）\n");
    uint8_t w0[32], w1[32], m_pt[65], n_pt[65];
    unhex("CFEBE7786E1E2E6F61A0F6DB5EA01904E653FE946F6EE3FC7ABE22439BE25977", w0);
    unhex("C29F7E1B858034C36C6533B6875A316659578B7AAED46374A58C3B47A78EB836", w1);
    unhex("04886E2F97ACE46E55BA9DD7242579F2993B64E16EF3DCAB95AFD497333D8FA12F5FF355163E43CE224E0B0E65FF02AC8E5C7BE09419C785E0CA547D55A12E2D20", m_pt);
    unhex("04D8BBD6C639C62937B04D997F38C3770719C629D7014D49A24B4F98BAA1292B4907D60AA6BFADE45008A636337F5168C64D9BD36034808CD564490B1E656EDBE7", n_pt);
    check(ajp1_p256_point_valid(m_pt) && ajp1_p256_point_valid(n_pt),
          "M/N 点在曲线上");
    uint8_t x[32], y[32];
    memset(x, 0x11, 32);
    memset(y, 0x22, 32);
    uint8_t neg_w0[32], l_pt[65], x_pt[65], y_pt[65], tmp[65], tmp2[65];
    scalar_neg(w0, neg_w0);
    check(ajp1_p256_base_mul(w1, l_pt), "L = w1*G");
    /* X = x*G + w0*M；Y = y*G + w0*N */
    ajp1_p256_base_mul(x, tmp);
    ajp1_p256_mul(w0, m_pt, tmp2);
    ajp1_p256_add(tmp, tmp2, x_pt);
    ajp1_p256_base_mul(y, tmp);
    ajp1_p256_mul(w0, n_pt, tmp2);
    ajp1_p256_add(tmp, tmp2, y_pt);
    /* Z = x*(Y - w0*N)，V = w1*(Y - w0*N) */
    uint8_t ym[65], z_pt[65], v_pt[65];
    ajp1_p256_mul(neg_w0, n_pt, tmp);
    ajp1_p256_add(y_pt, tmp, ym);
    ajp1_p256_mul(x, ym, z_pt);
    ajp1_p256_mul(w1, ym, v_pt);
    /* TT 拼接（RFC 9383，len8le 前缀） */
    uint8_t tt[1024];
    size_t o = 0;
    const struct { const uint8_t *p; size_t n; } parts[] = {
        { (const uint8_t *)"AJP1-SPAKE2-V1", 14 },
        { DEV_NODE, 6 }, { HUB_NODE, 6 },
        { m_pt, 65 }, { n_pt, 65 }, { x_pt, 65 }, { y_pt, 65 },
        { z_pt, 65 }, { v_pt, 65 }, { w0, 32 },
    };
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        for (int j = 0; j < 8; j++)
            tt[o++] = (uint8_t)(parts[i].n >> (8 * j));
        memcpy(tt + o, parts[i].p, parts[i].n);
        o += parts[i].n;
    }
    uint8_t k_main[32], conf[64], k_shared[32];
    ajp1_sha256(tt, o, k_main);
    ajp1_hkdf_sha256(k_main, 32, NULL, 0,
                     (const uint8_t *)"ConfirmationKeys", 16, conf, 64);
    ajp1_hkdf_sha256(k_main, 32, NULL, 0,
                     (const uint8_t *)"SharedKey", 9, k_shared, 32);
    check(hex_eq(k_shared, 32,
          "1EA4F9D1E0E3C74DD11EA31A9D0966EC6886BF7AC317FE8C56FC70C3C904C76D"),
          "K_shared 逐字节");
    uint8_t confirm[32];
    ajp1_hmac_sha256(conf, 32, y_pt, 65, confirm);
    check(hex_eq(confirm, 32,
          "28163372FB009632F2A980A0F2DF8BE4C47715EF5EEC3B32C3A9163BB6A89CD8"),
          "confirmP 逐字节");
    ajp1_hmac_sha256(conf + 32, 32, x_pt, 65, confirm);
    check(hex_eq(confirm, 32,
          "9133CF800B22A28576DF623452F8866607B769D24106D06CF4766B68ADC992EB"),
          "confirmV 逐字节");
    if (dump) {
        dump_hex("V6_K_SHARED", k_shared, 32);
        dump_hex("V6_X", x_pt, 65);
        dump_hex("V6_Y", y_pt, 65);
    }
}

static void test_negative(void)
{
    g_group = "[NEG]";
    printf("[NEG] 帧校验负例\n");
    uint8_t frame[250];
    size_t n = build_v1(frame, sizeof(frame));
    struct ajp1_hdr hdr;
    uint8_t bad[250];

    memcpy(bad, frame, n); bad[0] = 0x4B;
    check(ajp1_frame_parse(bad, n, &hdr) == AJP1_ERR_MAGIC, "magic 错拒绝");
    memcpy(bad, frame, n); bad[1] = 0x23;
    check(ajp1_frame_parse(bad, n, &hdr) == AJP1_ERR_VERSION, "ver=2 拒绝");
    memcpy(bad, frame, n); bad[1] = 0x17;
    check(ajp1_frame_parse(bad, n, &hdr) == AJP1_ERR_TYPE, "type=7 预留拒绝");
    memcpy(bad, frame, n); bad[3] = 2;
    check(ajp1_frame_parse(bad, n, &hdr) == AJP1_ERR_TTL, "ttl=2 拒绝");
    memcpy(bad, frame, n); bad[2] |= 0x80;
    check(ajp1_frame_parse(bad, n, &hdr) == AJP1_ERR_FLAGS, "bit7 非零拒绝");
    check(ajp1_frame_parse(frame, n - 1, &hdr) == AJP1_ERR_LEN, "截断拒绝");
    check(ajp1_frame_parse(frame, n + 1, &hdr) == AJP1_ERR_LEN, "尾随垃圾拒绝");
    check(ajp1_frame_parse(frame, 10, &hdr) == AJP1_ERR_TRUNCATED,
          "不足帧头拒绝");

    /* len 白名单 */
    check(!ajp1_len_allowed(AJP1_FT_BEACON, 0, 36), "Beacon len=36 拒绝");
    check(ajp1_len_allowed(AJP1_FT_BEACON, 0, 35), "Beacon len=35 允许");
    check(ajp1_len_allowed(AJP1_FT_BEACON, 0, 123), "Beacon len=123 允许");
    check(!ajp1_len_allowed(AJP1_FT_DISCOVER, 0, 0), "Discover len=0 拒绝");
    check(!ajp1_len_allowed(AJP1_FT_DATA, 0, 217), "Data len=217 拒绝");
    check(!ajp1_len_allowed(AJP1_FT_PAIR, 0x07, 10), "Pair 未知子类型拒绝");
    check(!ajp1_len_allowed(AJP1_FT_PAIR, AJP1_PAIR_FINISH_DEV, 217),
          "Pair_Finish len=217 拒绝");

    /* flags 逐帧规则 */
    check(!ajp1_flags_allowed(AJP1_FT_BEACON, 0x01), "Beacon flags 非零拒绝");
    check(!ajp1_flags_allowed(AJP1_FT_ACK, 0x06), "ACK dir=0 拒绝");
    check(!ajp1_flags_allowed(AJP1_FT_ACK, 0x1E), "ACK bit3=1 拒绝");
    check(!ajp1_flags_allowed(AJP1_FT_DATA, 0x46), "Data 上行 bit6 拒绝");
    check(ajp1_flags_allowed(AJP1_FT_DATA, 0x56), "Data 下行 bit6 允许");
    check(!ajp1_flags_allowed(AJP1_FT_PROBE, 0x00), "Probe bit3=0 拒绝");
    check(!ajp1_flags_allowed(AJP1_FT_RELAY, 0x4E), "Relay 外层 bit6 拒绝");
    check(!ajp1_flags_allowed(AJP1_FT_DISCOVER, 0x10), "Discover dir=1 拒绝");
    check(!ajp1_flags_allowed(AJP1_FT_PAIR, 0x20), "Pair WRAP=1 拒绝");
}

static void test_cbor(void)
{
    g_group = "[CBOR]";
    printf("[CBOR] 编解码正负例\n");
    /* Discover 示例（§6）编码逐字节 */
    uint8_t buf[64];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_text(&w, "RD-01", 5);
    ajp1_cbor_put_uint(&w, 2); ajp1_cbor_put_uint(&w, 102);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_map_hdr(&w, 5);
    ajp1_cbor_put_uint(&w, 0); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 1); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 2); ajp1_cbor_put_bool(&w, false);
    ajp1_cbor_put_uint(&w, 3); ajp1_cbor_put_bool(&w, true);
    ajp1_cbor_put_uint(&w, 4); ajp1_cbor_put_uint(&w, 1);
    size_t n = ajp1_cbor_writer_finish(&w);
    check(hex_eq(buf, n,
          "A40000016552442D303102186603A500F501F502F403F50401"),
          "Discover 编码逐字节");
    struct ajp1_cbor_node nodes[32];
    size_t used = 0;
    check(ajp1_cbor_decode(buf, n, nodes, 32, &used) == AJP1_OK,
          "Discover 解码");
    long model = ajp1_cbor_map_get(nodes, 0, 1);
    check(model > 0 && nodes[model].type == AJP1_CBOR_TEXT &&
          nodes[model].len == 5 &&
          memcmp(nodes[model].bytes, "RD-01", 5) == 0, "model 文本");
    /* 负整数（heartbeat rssi -65） */
    ajp1_cbor_writer_init(&w, buf, sizeof(buf));
    ajp1_cbor_put_int(&w, -65);
    n = ajp1_cbor_writer_finish(&w);
    check(hex_eq(buf, n, "3840"), "-65 编码最短形式");

    /* 负例 */
    static const struct { const char *hex; const char *name; } neg[] = {
        { "1800", "非最短 uint（24 后跟 0）" },
        { "1900FF", "非最短 uint（25 后跟 255）" },
        { "5F4100FF", "不定长 bytes" },
        { "9FFF", "不定长 array" },
        { "BF00F4FF", "不定长 map" },
        { "A200010002", "重复键" },
        { "A202000100", "键非升序" },
        { "A100A100A10000", "嵌套深度 3" },
        { "F93C00", "浮点" },
        { "C000", "标签" },
        { "F7", "undefined simple" },
        { "00FF", "尾随字节" },
        { "A1616100", "文本键" },
        { "5820", "bytes 截断" },
    };
    for (size_t i = 0; i < sizeof(neg) / sizeof(neg[0]); i++) {
        uint8_t b[64];
        size_t m = unhex(neg[i].hex, b);
        check(ajp1_cbor_decode(b, m, nodes, 32, &used) == AJP1_ERR_CBOR,
              neg[i].name);
    }
    /* text 33 字节超限 */
    uint8_t long_text[40];
    long_text[0] = 0x78; long_text[1] = 33;
    memset(long_text + 2, 'a', 33);
    check(ajp1_cbor_decode(long_text, 35, nodes, 32, &used) == AJP1_ERR_CBOR,
          "text 33B 超限");
}

static void test_replay(void)
{
    g_group = "[REPLAY]";
    printf("[REPLAY] 重放窗口与回绕判定表\n");
    struct ajp1_replay_window win = {0};
    check(ajp1_replay_check_and_mark(&win, 3, 100) == AJP1_REPLAY_ACCEPT,
          "首帧建立窗口");
    check(ajp1_replay_check_and_mark(&win, 3, 100) == AJP1_REPLAY_DUPLICATE,
          "重复 seq 拒绝");
    check(ajp1_replay_check_and_mark(&win, 3, 102) == AJP1_REPLAY_ACCEPT,
          "前进跳号接受");
    check(ajp1_replay_check_and_mark(&win, 3, 101) == AJP1_REPLAY_ACCEPT,
          "窗口内乱序补帧接受");
    check(ajp1_replay_check_and_mark(&win, 3, 101) == AJP1_REPLAY_DUPLICATE,
          "补帧重复拒绝");
    check(ajp1_replay_check_and_mark(&win, 3, 38) == AJP1_REPLAY_TOO_OLD,
          "seq=highest-64 超窗拒绝");
    check(ajp1_replay_check_and_mark(&win, 3, 39) == AJP1_REPLAY_ACCEPT,
          "seq=highest-63 窗口内接受");
    check(ajp1_replay_check_and_mark(&win, 4, 0) == AJP1_REPLAY_WRONG_BOOT,
          "异 boot 世代不共用窗口");
    check(ajp1_replay_check_and_mark(&win, 3, 1000) == AJP1_REPLAY_ACCEPT,
          "大跳前进接受");
    check(ajp1_replay_check_and_mark(&win, 3, 100) == AJP1_REPLAY_TOO_OLD,
          "大跳后旧 seq 超窗");

    /* boot 基线判定表 */
    struct ajp1_boot_baseline base = {0};
    check(ajp1_boot_judge(&base, true, 0xFF05, false) == AJP1_BOOT_FIRST,
          "epoch 首帧");
    ajp1_boot_baseline_apply(&base, AJP1_BOOT_FIRST, 0xFF05);
    check(ajp1_boot_judge(&base, true, 0xFF10, false) == AJP1_BOOT_OK,
          "正常前进");
    ajp1_boot_baseline_apply(&base, AJP1_BOOT_OK, 0xFF10);
    check(ajp1_boot_judge(&base, true, 0x0100, true) ==
          AJP1_BOOT_WRAP_REBUILD, "合法回绕重建");
    ajp1_boot_baseline_apply(&base, AJP1_BOOT_WRAP_REBUILD, 0x0100);
    check(base.wrapped && base.last_boot == 0x0100, "重建后 wrapped 置位");
    check(ajp1_boot_judge(&base, true, 0xFF20, true) ==
          AJP1_BOOT_POST_WRAP_HIGH, "回绕后高 boot 拒绝");
    check(ajp1_boot_judge(&base, true, 0x00F0, true) ==
          AJP1_BOOT_SECOND_WRAP, "第二次回绕拒绝");
    check(ajp1_boot_judge(&base, false, 0x0001, true) ==
          AJP1_BOOT_OLD_EPOCH, "旧 epoch 不进 WRAP 路径");
    /* guard 不合格的 epoch 不得回绕 */
    struct ajp1_boot_baseline b2 = {0};
    ajp1_boot_baseline_apply(&b2, AJP1_BOOT_FIRST, 0x0100);
    ajp1_boot_baseline_apply(&b2, AJP1_BOOT_OK, 0xFF10);
    check(ajp1_boot_judge(&b2, true, 0x0001, true) == AJP1_BOOT_ROLLBACK,
          "guard<0xFF00 回绕判回滚");
    /* WRAP=0 倒退判回滚 */
    struct ajp1_boot_baseline b3 = {0};
    ajp1_boot_baseline_apply(&b3, AJP1_BOOT_FIRST, 0xFF05);
    check(ajp1_boot_judge(&b3, true, 0x0001, false) == AJP1_BOOT_ROLLBACK,
          "WRAP=0 倒退判回滚");

    /* 发送侧自检 */
    struct ajp1_send_check sc;
    sc = ajp1_wrap_sender_check(true, 0x0000FF05, 0x0000FF10);
    check(sc.allowed && !sc.wrap_flag, "自检：未回绕放行 WRAP=0");
    sc = ajp1_wrap_sender_check(true, 0x0000FF05, 0x00010100);
    check(sc.allowed && sc.wrap_flag, "自检：回绕后低 boot 放行 WRAP=1");
    sc = ajp1_wrap_sender_check(true, 0x0000FF05, 0x0001FF05);
    check(!sc.allowed, "自检：(b) boot 到达起始值禁发");
    sc = ajp1_wrap_sender_check(true, 0x00000100, 0x00010001);
    check(!sc.allowed, "自检：(a) 无资格 epoch 回绕禁发");
    sc = ajp1_wrap_sender_check(true, 0x0000FF05, 0x00020001);
    check(!sc.allowed, "自检：wraps>=2 禁发");
    sc = ajp1_wrap_sender_check(false, 0, 0x0000FF10);
    check(!sc.allowed, "自检：起始计数不可用禁发");
}

int main(int argc, char **argv)
{
    bool dump = argc > 1 && strcmp(argv[1], "--dump-vectors") == 0;
    test_v1(dump);
    test_v2(dump);
    test_v3(dump);
    test_v5(dump);
    test_v10(dump);
    test_v13(dump);
    test_v4_derivation(dump);
    test_v6_derivation(dump);
    test_negative();
    test_cbor();
    test_replay();
    printf("================================================\n");
    printf("AJP1 host test: 通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    printf(g_fail ? "结论：**红**\n" : "结论：**绿**\n");
    return g_fail ? 1 : 0;
}
