/*
 * AJP1 §13 CRL 纯逻辑主机测试：向量 12 合法更新/查询、
 * 签名坏、版本回滚、issuer 不符、格式严格、持久化回调、
 * 启动恢复防回滚。未接 L1 的原因见 ajp1_crl.h。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_crl.h"
#include "ajp1_crypto.h"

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

/* ---------------- CRL 组 ---------------- */

struct crl_store {
    uint8_t blob[AJP1_CRL_BLOB_MAX];
    size_t len;
    int saves;
    bool fail;
};
static bool crl_save(void *user, const uint8_t *blob, size_t len)
{
    struct crl_store *s = user;
    if (s->fail)
        return false;
    memcpy(s->blob, blob, len);
    s->len = len;
    s->saves++;
    return true;
}

static uint8_t CA_SEED[32], CA_PUB[32];
static size_t make_crl(uint32_t version, const uint8_t *entries,
                       size_t entries_len, uint16_t count,
                       uint8_t *out)
{
    uint8_t *p = out;
    *p++ = (uint8_t)(version >> 24); *p++ = (uint8_t)(version >> 16);
    *p++ = (uint8_t)(version >> 8);  *p++ = (uint8_t)version;
    uint8_t hash[32];
    ajp1_sha256(CA_PUB, 32, hash);
    memcpy(p, hash, 4); p += 4;
    *p++ = (uint8_t)(count >> 8); *p++ = (uint8_t)count;
    memcpy(p, entries, entries_len); p += entries_len;
    ajp1_ed25519_sign(CA_SEED, out, (size_t)(p - out), p);
    return (size_t)(p - out) + 64;
}
static size_t seg_entry(uint8_t *out, uint32_t model,
                        uint64_t from, uint64_t to)
{
    uint8_t *p = out;
    *p++ = 0xA3; *p++ = 0x00; *p++ = 0x44;
    for (int i = 3; i >= 0; i--) *p++ = (uint8_t)(model >> (8 * i));
    *p++ = 0x01; *p++ = 0x48;
    for (int i = 7; i >= 0; i--) *p++ = (uint8_t)(from >> (8 * i));
    *p++ = 0x02; *p++ = 0x48;
    for (int i = 7; i >= 0; i--) *p++ = (uint8_t)(to >> (8 * i));
    return (size_t)(p - out);
}
static size_t pub_entry(uint8_t *out, const uint8_t pub[32])
{
    uint8_t hash[32];
    ajp1_sha256(pub, 32, hash);
    out[0] = 0xA1; out[1] = 0x03; out[2] = 0x50;
    memcpy(out + 3, hash, 16);
    return 19;
}

static void test_crl(void)
{
    g_group = "[CRL]";
    printf("[CRL] 向量12/验签/防回滚/查询/持久化\n");
    for (int i = 0; i < 32; i++) CA_SEED[i] = (uint8_t)(0x40 + i);
    ajp1_ed25519_pubkey(CA_SEED, CA_PUB);
    check(hex_eq(CA_PUB, 32,
                 "2543B92FF1095511476ADC8369DB6DDC933665A11978DDA1404"
                 "EE1066CA9559D"),
          "向量12 CA公钥");
    struct crl_store store;
    memset(&store, 0, sizeof(store));
    struct ajp1_crl crl;
    ajp1_crl_init(&crl, CA_PUB, crl_save, &store);
    uint8_t model[4] = {0, 0, 0, 1};
    uint8_t serial[8] = {0, 0, 0, 0, 0, 0, 0, 0x80};
    check(!ajp1_crl_is_revoked(&crl, model, serial, NULL),
          "未加载CRL查询未命中");
    /* 向量 12 blob = body || signature */
    uint8_t blob[AJP1_CRL_BLOB_MAX];
    size_t blen = unhex(
        "00000001033962190002A30044000000010148000000000000000102480000"
        "0000000000FFA1035000112233445566778899AABBCCDDEEFF"
        "B2A295373BD26D0516BB36CB6ACB2D2BF2EF7C0BA67346D39DFE94D21E8473"
        "B0C3C0F26F9AEAE329389C28AFB7C539325424B2180967665558539C727B1E"
        "AB0F", blob);
    check(ajp1_crl_update(&crl, blob, blen) == AJP1_CRL_OK &&
              crl.version == 1 && crl.entry_count == 2 &&
              store.saves == 1 && store.len == blen,
          "向量12更新成功并持久化");
    check(ajp1_crl_is_revoked(&crl, model, serial, NULL),
          "段吊销命中");
    serial[7] = 0x01;
    check(ajp1_crl_is_revoked(&crl, model, serial, NULL),
          "段下界含端点");
    serial[6] = 0x01; serial[7] = 0x00; /* 0x100 > 0xFF */
    check(!ajp1_crl_is_revoked(&crl, model, serial, NULL),
          "段外未命中");
    model[3] = 2; serial[6] = 0; serial[7] = 0x80;
    check(!ajp1_crl_is_revoked(&crl, model, serial, NULL),
          "型号不符未命中");
    model[3] = 1;
    /* 自签 v2：段 + 单台（已知公钥） */
    uint8_t dev_pub[32], other_pub[32], seed2[32];
    for (int i = 0; i < 32; i++) seed2[i] = (uint8_t)(0x60 + i);
    ajp1_ed25519_pubkey(seed2, dev_pub);
    for (int i = 0; i < 32; i++) seed2[i] = (uint8_t)(0x80 + i);
    ajp1_ed25519_pubkey(seed2, other_pub);
    uint8_t entries[64];
    size_t elen = seg_entry(entries, 1, 1, 0xFF);
    elen += pub_entry(entries + elen, dev_pub);
    uint8_t blob2[AJP1_CRL_BLOB_MAX];
    size_t blen2 = make_crl(2, entries, elen, 2, blob2);
    check(ajp1_crl_update(&crl, blob2, blen2) == AJP1_CRL_OK,
          "v2更新成功");
    check(ajp1_crl_is_revoked(&crl, NULL, NULL, dev_pub),
          "单台公钥吊销命中");
    check(!ajp1_crl_is_revoked(&crl, NULL, NULL, other_pub),
          "单台公钥未命中");
    /* 版本回滚/相等拒绝，状态不变 */
    check(ajp1_crl_update(&crl, blob, blen) == AJP1_CRL_ERR_VERSION &&
              ajp1_crl_update(&crl, blob2, blen2) ==
                  AJP1_CRL_ERR_VERSION &&
              crl.version == 2,
          "版本回滚与相等拒绝");
    /* 签名坏：v3 改条目字节不重签 */
    uint8_t blob3[AJP1_CRL_BLOB_MAX];
    size_t blen3 = make_crl(3, entries, elen, 2, blob3);
    blob3[20] ^= 0x01;
    check(ajp1_crl_update(&crl, blob3, blen3) ==
              AJP1_CRL_ERR_SIGNATURE && crl.version == 2,
          "签名坏拒绝且版本未消费");
    blen3 = make_crl(3, entries, elen, 2, blob3);
    check(ajp1_crl_update(&crl, blob3, blen3) == AJP1_CRL_OK,
          "正确v3随后可更新");
    /* issuer 不符（重签也拒） */
    uint8_t blob4[AJP1_CRL_BLOB_MAX];
    size_t blen4 = make_crl(4, entries, elen, 2, blob4);
    blob4[4] ^= 0xFF;
    ajp1_ed25519_sign(CA_SEED, blob4, blen4 - 64, blob4 + blen4 - 64);
    check(ajp1_crl_update(&crl, blob4, blen4) == AJP1_CRL_ERR_ISSUER,
          "issuer不符拒绝");
    /* 格式：截断 / 条目后尾随字节（重签）/ 条目数超限 */
    blen4 = make_crl(4, entries, 27, 2, blob4); /* 条目截断重签 */
    check(ajp1_crl_update(&crl, blob4, blen4) == AJP1_CRL_ERR_FORMAT,
          "条目截断拒绝");
    check(ajp1_crl_update(&crl, blob3, 50) == AJP1_CRL_ERR_FORMAT,
          "总长不足拒绝");
    uint8_t entries_pad[65];
    memcpy(entries_pad, entries, elen);
    entries_pad[elen] = 0x00;
    blen4 = make_crl(4, entries_pad, elen + 1, 2, blob4);
    check(ajp1_crl_update(&crl, blob4, blen4) == AJP1_CRL_ERR_FORMAT,
          "条目尾随字节拒绝");
    blen4 = make_crl(4, entries, elen, 65, blob4);
    check(ajp1_crl_update(&crl, blob4, blen4) ==
              AJP1_CRL_ERR_TOO_MANY,
          "条目数超限拒绝");
    /* 持久化失败拒绝提交，恢复后可更新 */
    blen4 = make_crl(4, entries, elen, 2, blob4);
    store.fail = true;
    check(ajp1_crl_update(&crl, blob4, blen4) == AJP1_CRL_ERR_STORE &&
              crl.version == 3,
          "落盘失败拒绝更新");
    store.fail = false;
    check(ajp1_crl_update(&crl, blob4, blen4) == AJP1_CRL_OK &&
              store.len == blen4,
          "落盘恢复后更新成功");
    /* 启动恢复：新实例装回已存 blob；旧版恢复拒绝 */
    struct ajp1_crl crl2;
    ajp1_crl_init(&crl2, CA_PUB, NULL, NULL);
    check(ajp1_crl_restore(&crl2, store.blob, store.len) ==
                  AJP1_CRL_OK &&
              crl2.version == 4 &&
              ajp1_crl_is_revoked(&crl2, NULL, NULL, dev_pub),
          "恢复已存CRL并可查询");
    check(ajp1_crl_restore(&crl2, blob3, blen3) ==
              AJP1_CRL_ERR_VERSION,
          "恢复旧版拒绝（防回滚跨重启）");
}

int main(void)
{
    test_crl();
    printf("AJP1 crl host test: 通过 %d 项，失败 %d 项\n",
           g_pass, g_fail);
    return g_fail ? 1 : 0;
}
