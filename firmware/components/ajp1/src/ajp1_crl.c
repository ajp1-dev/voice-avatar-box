/*
 * AJP1 CRL 纯逻辑实现（线级 v0.4 §13）。接口与未接 L1 的
 * 原因/将来接法见 ajp1_crl.h 文件头。
 *
 * 条目解析不用通用 CBOR 解码器：§13 线序化把条目形态钉死
 * 为两种确定性 map，逐字节严格匹配（map 头、键序、bstr
 * 头与长度）比通用解码更严——非确定性编码（键乱序、长
 * 形式长度、uint 代替 bstr）在验签通过的前提下也拒绝，
 * 保证同一份 CRL 在所有实现上解析结果一致。
 */
#include "ajp1_crl.h"

#include <string.h>

void ajp1_crl_init(struct ajp1_crl *crl,
                   const uint8_t ca_pubkey[AJP1_ED25519_PUB_LEN],
                   bool (*save)(void *user, const uint8_t *blob,
                                size_t len),
                   void *user)
{
    memset(crl, 0, sizeof(*crl));
    memcpy(crl->ca_pubkey, ca_pubkey, AJP1_ED25519_PUB_LEN);
    uint8_t hash[AJP1_SHA256_LEN];
    if (ajp1_sha256(ca_pubkey, AJP1_ED25519_PUB_LEN, hash))
        memcpy(crl->issuer_key_id, hash, 4);
    crl->save = save;
    crl->user = user;
}

/* 严格解析一条 entry，成功返回消费字节数，失败返回 0。 */
static size_t parse_entry(const uint8_t *p, size_t len,
                          struct ajp1_crl_entry *out)
{
    memset(out, 0, sizeof(*out));
    if (len >= 27 && p[0] == 0xA3) {
        /* {0: bstr(4), 1: bstr(8), 2: bstr(8)} 定长 27B */
        static const uint8_t shape[7] = {0xA3, 0x00, 0x44, 0x01,
                                         0x48, 0x02, 0x48};
        /* 键/头位置：0:A3 1:00 2:44 3-6:model 7:01 8:48
         * 9-16:from 17:02 18:48 19-26:to */
        if (p[1] != shape[1] || p[2] != shape[2] || p[7] != shape[3] ||
            p[8] != shape[4] || p[17] != shape[5] || p[18] != shape[6])
            return 0;
        out->kind = AJP1_CRL_ENTRY_SEGMENT;
        memcpy(out->model_id, p + 3, 4);
        memcpy(out->serial_from, p + 9, 8);
        memcpy(out->serial_to, p + 19, 8);
        /* serial_from > serial_to 的空段不拒绝整份 CRL：
         * 签名已验，发行方笔误不应阻断其余吊销生效；
         * 空段查询永不命中（见 is_revoked 比较）。 */
        return 27;
    }
    if (len >= 19 && p[0] == 0xA1) {
        /* {3: bstr(16)} 定长 19B：0:A1 1:03 2:50 3-18:hash */
        if (p[1] != 0x03 || p[2] != 0x50)
            return 0;
        out->kind = AJP1_CRL_ENTRY_PUBKEY;
        memcpy(out->pubkey_sha256_16, p + 3, 16);
        return 19;
    }
    return 0;
}

static enum ajp1_crl_result crl_apply(struct ajp1_crl *crl,
                                      const uint8_t *blob, size_t len,
                                      bool is_restore)
{
    if (!crl || !blob || len < AJP1_CRL_HDR_LEN + AJP1_ED25519_SIG_LEN ||
        len > AJP1_CRL_BLOB_MAX)
        return AJP1_CRL_ERR_FORMAT;
    size_t body_len = len - AJP1_ED25519_SIG_LEN;
    const uint8_t *sig = blob + body_len;
    uint32_t version = ((uint32_t)blob[0] << 24) |
                       ((uint32_t)blob[1] << 16) |
                       ((uint32_t)blob[2] << 8) | (uint32_t)blob[3];
    uint16_t count = (uint16_t)(((uint16_t)blob[8] << 8) | blob[9]);
    if (memcmp(blob + 4, crl->issuer_key_id, 4) != 0)
        return AJP1_CRL_ERR_ISSUER;
    if (count > AJP1_CRL_MAX_ENTRIES)
        return AJP1_CRL_ERR_TOO_MANY;
    /* 版本单调：update 须严格大于已存；restore 装回的正是
     * 已存版本，允许相等（下限语义）。未加载时任意版本。 */
    if (crl->loaded &&
        (is_restore ? version < crl->version
                    : version <= crl->version))
        return AJP1_CRL_ERR_VERSION;
    /* 验签对 body 原字节，禁止解析后重序列化（§13） */
    if (!ajp1_ed25519_verify(crl->ca_pubkey, blob, body_len, sig))
        return AJP1_CRL_ERR_SIGNATURE;
    /* 条目严格解析到临时表，全部通过才提交 */
    struct ajp1_crl_entry tmp[AJP1_CRL_MAX_ENTRIES];
    size_t off = AJP1_CRL_HDR_LEN;
    for (uint16_t i = 0; i < count; i++) {
        size_t used = parse_entry(blob + off, body_len - off, &tmp[i]);
        if (used == 0)
            return AJP1_CRL_ERR_FORMAT;
        off += used;
    }
    if (off != body_len)
        return AJP1_CRL_ERR_FORMAT; /* 条目与 body 长度不严丝合缝 */
    /* 先落盘后提交：save 失败拒绝更新，重启不回滚旧版 */
    if (!is_restore && crl->save &&
        !crl->save(crl->user, blob, len))
        return AJP1_CRL_ERR_STORE;
    memcpy(crl->entries, tmp, sizeof(tmp[0]) * count);
    crl->entry_count = count;
    crl->version = version;
    crl->loaded = true;
    return AJP1_CRL_OK;
}

enum ajp1_crl_result ajp1_crl_update(struct ajp1_crl *crl,
                                     const uint8_t *blob, size_t len)
{
    return crl_apply(crl, blob, len, false);
}

enum ajp1_crl_result ajp1_crl_restore(struct ajp1_crl *crl,
                                      const uint8_t *blob, size_t len)
{
    return crl_apply(crl, blob, len, true);
}

bool ajp1_crl_is_revoked(const struct ajp1_crl *crl,
                         const uint8_t *model_id,
                         const uint8_t *serial,
                         const uint8_t *dev_pubkey)
{
    if (!crl || !crl->loaded)
        return false;
    uint8_t pub_hash[AJP1_SHA256_LEN];
    bool have_hash = dev_pubkey &&
                     ajp1_sha256(dev_pubkey, AJP1_ED25519_PUB_LEN,
                                 pub_hash);
    for (uint16_t i = 0; i < crl->entry_count; i++) {
        const struct ajp1_crl_entry *e = &crl->entries[i];
        if (e->kind == AJP1_CRL_ENTRY_SEGMENT) {
            /* 定长大端字节序比较即数值比较（§13） */
            if (model_id && serial &&
                memcmp(e->model_id, model_id, 4) == 0 &&
                memcmp(serial, e->serial_from, 8) >= 0 &&
                memcmp(serial, e->serial_to, 8) <= 0)
                return true;
        } else if (have_hash &&
                   memcmp(e->pubkey_sha256_16, pub_hash, 16) == 0) {
            return true;
        }
    }
    return false;
}
