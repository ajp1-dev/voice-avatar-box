/*
 * AJP1 加密抽象的主机实现（OpenSSL 3）——仅供主机向量验收与
 * 交叉验证，ESP32 侧实现（mbedTLS+Monocypher+micro-ecc）③b 补。
 */
#include "ajp1_crypto.h"

#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

bool ajp1_sha256(const uint8_t *data, size_t len,
                 uint8_t out[AJP1_SHA256_LEN])
{
    return SHA256(data, len, out) != NULL;
}

bool ajp1_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t len,
                      uint8_t out[AJP1_SHA256_LEN])
{
    unsigned int olen = 0;
    return HMAC(EVP_sha256(), key, (int)key_len, data, len,
                out, &olen) != NULL && olen == AJP1_SHA256_LEN;
}

bool ajp1_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *salt, size_t salt_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *out, size_t out_len)
{
    static const uint8_t zero_salt[32] = {0};
    if (!salt) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!ctx)
        return false;
    bool ok = EVP_PKEY_derive_init(ctx) == 1 &&
              EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) == 1 &&
              EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) == 1 &&
              EVP_PKEY_derive(ctx, out, &out_len) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool ajp1_aes128gcm_seal(const uint8_t key[AJP1_AES_KEY_LEN],
                         const uint8_t nonce[AJP1_NONCE_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt, size_t pt_len,
                         uint8_t *ct_out, uint8_t tag_out[16])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;
    int len = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                  AJP1_NONCE_LEN, NULL) == 1 &&
              EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1;
    if (ok && aad_len > 0)
        ok = EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1;
    if (ok && pt_len > 0)
        ok = EVP_EncryptUpdate(ctx, ct_out, &len, pt, (int)pt_len) == 1 &&
             (size_t)len == pt_len;
    if (ok)
        ok = EVP_EncryptFinal_ex(ctx, ct_out + pt_len, &len) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool ajp1_aes128gcm_open(const uint8_t key[AJP1_AES_KEY_LEN],
                         const uint8_t nonce[AJP1_NONCE_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t ct_len,
                         const uint8_t tag[16], uint8_t *pt_out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;
    int len = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                  AJP1_NONCE_LEN, NULL) == 1 &&
              EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1;
    if (ok && aad_len > 0)
        ok = EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1;
    if (ok && ct_len > 0)
        ok = EVP_DecryptUpdate(ctx, pt_out, &len, ct, (int)ct_len) == 1 &&
             (size_t)len == ct_len;
    if (ok)
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                 (void *)tag) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt_out + ct_len, &len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* ---- Ed25519 / X25519 原始密钥 ---- */

static EVP_PKEY *raw_priv(int nid, const uint8_t priv[32])
{
    return EVP_PKEY_new_raw_private_key(nid, NULL, priv, 32);
}

bool ajp1_ed25519_pubkey(const uint8_t priv[32],
                         uint8_t pub_out[AJP1_ED25519_PUB_LEN])
{
    EVP_PKEY *p = raw_priv(EVP_PKEY_ED25519, priv);
    if (!p)
        return false;
    size_t len = AJP1_ED25519_PUB_LEN;
    bool ok = EVP_PKEY_get_raw_public_key(p, pub_out, &len) == 1 &&
              len == AJP1_ED25519_PUB_LEN;
    EVP_PKEY_free(p);
    return ok;
}

bool ajp1_ed25519_sign(const uint8_t priv[32],
                       const uint8_t *msg, size_t msg_len,
                       uint8_t sig_out[AJP1_ED25519_SIG_LEN])
{
    EVP_PKEY *p = raw_priv(EVP_PKEY_ED25519, priv);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!p || !ctx) {
        EVP_PKEY_free(p);
        EVP_MD_CTX_free(ctx);
        return false;
    }
    size_t sig_len = AJP1_ED25519_SIG_LEN;
    bool ok = EVP_DigestSignInit(ctx, NULL, NULL, NULL, p) == 1 &&
              EVP_DigestSign(ctx, sig_out, &sig_len, msg, msg_len) == 1 &&
              sig_len == AJP1_ED25519_SIG_LEN;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(p);
    return ok;
}

bool ajp1_ed25519_verify(const uint8_t pub[AJP1_ED25519_PUB_LEN],
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t sig[AJP1_ED25519_SIG_LEN])
{
    EVP_PKEY *p = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
                                              pub, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!p || !ctx) {
        EVP_PKEY_free(p);
        EVP_MD_CTX_free(ctx);
        return false;
    }
    bool ok = EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, p) == 1 &&
              EVP_DigestVerify(ctx, sig, AJP1_ED25519_SIG_LEN,
                               msg, msg_len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(p);
    return ok;
}

bool ajp1_x25519_pubkey(const uint8_t priv[AJP1_X25519_LEN],
                        uint8_t pub_out[AJP1_X25519_LEN])
{
    EVP_PKEY *p = raw_priv(EVP_PKEY_X25519, priv);
    if (!p)
        return false;
    size_t len = AJP1_X25519_LEN;
    bool ok = EVP_PKEY_get_raw_public_key(p, pub_out, &len) == 1 &&
              len == AJP1_X25519_LEN;
    EVP_PKEY_free(p);
    return ok;
}

bool ajp1_x25519(const uint8_t priv[AJP1_X25519_LEN],
                 const uint8_t peer_pub[AJP1_X25519_LEN],
                 uint8_t out[AJP1_X25519_LEN])
{
    EVP_PKEY *p = raw_priv(EVP_PKEY_X25519, priv);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                 peer_pub, 32);
    EVP_PKEY_CTX *ctx = p ? EVP_PKEY_CTX_new(p, NULL) : NULL;
    if (!p || !peer || !ctx) {
        EVP_PKEY_free(p);
        EVP_PKEY_free(peer);
        EVP_PKEY_CTX_free(ctx);
        return false;
    }
    size_t len = AJP1_X25519_LEN;
    bool ok = EVP_PKEY_derive_init(ctx) == 1 &&
              EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
              EVP_PKEY_derive(ctx, out, &len) == 1 &&
              len == AJP1_X25519_LEN;
    /* 小阶点全零输出必须拒绝 */
    if (ok) {
        uint8_t acc = 0;
        for (size_t i = 0; i < AJP1_X25519_LEN; i++)
            acc |= out[i];
        ok = acc != 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(p);
    return ok;
}

/* ---- P-256 群运算（SPAKE2+） ---- */

static EC_GROUP *p256_group(void)
{
    return EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
}

static EC_POINT *point_from_bytes(const EC_GROUP *g,
                                  const uint8_t in[AJP1_P256_POINT_LEN],
                                  BN_CTX *bnctx)
{
    if (in[0] != 0x04)
        return NULL;
    EC_POINT *p = EC_POINT_new(g);
    if (!p)
        return NULL;
    if (EC_POINT_oct2point(g, p, in, AJP1_P256_POINT_LEN, bnctx) != 1 ||
        EC_POINT_is_on_curve(g, p, bnctx) != 1 ||
        EC_POINT_is_at_infinity(g, p)) {
        EC_POINT_free(p);
        return NULL;
    }
    return p;
}

static bool point_to_bytes(const EC_GROUP *g, const EC_POINT *p,
                           uint8_t out[AJP1_P256_POINT_LEN], BN_CTX *bnctx)
{
    if (EC_POINT_is_at_infinity(g, p))
        return false;
    return EC_POINT_point2oct(g, p, POINT_CONVERSION_UNCOMPRESSED,
                              out, AJP1_P256_POINT_LEN, bnctx) ==
           AJP1_P256_POINT_LEN;
}

bool ajp1_p256_point_valid(const uint8_t point[AJP1_P256_POINT_LEN])
{
    EC_GROUP *g = p256_group();
    BN_CTX *bnctx = BN_CTX_new();
    if (!g || !bnctx) {
        EC_GROUP_free(g);
        BN_CTX_free(bnctx);
        return false;
    }
    EC_POINT *p = point_from_bytes(g, point, bnctx);
    bool ok = p != NULL;
    EC_POINT_free(p);
    BN_CTX_free(bnctx);
    EC_GROUP_free(g);
    return ok;
}

bool ajp1_p256_base_mul(const uint8_t scalar[32],
                        uint8_t point_out[AJP1_P256_POINT_LEN])
{
    EC_GROUP *g = p256_group();
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *k = BN_bin2bn(scalar, 32, NULL);
    EC_POINT *r = g ? EC_POINT_new(g) : NULL;
    bool ok = g && bnctx && k && r &&
              EC_POINT_mul(g, r, k, NULL, NULL, bnctx) == 1 &&
              point_to_bytes(g, r, point_out, bnctx);
    EC_POINT_free(r);
    BN_free(k);
    BN_CTX_free(bnctx);
    EC_GROUP_free(g);
    return ok;
}

bool ajp1_p256_mul(const uint8_t scalar[32],
                   const uint8_t point[AJP1_P256_POINT_LEN],
                   uint8_t point_out[AJP1_P256_POINT_LEN])
{
    EC_GROUP *g = p256_group();
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *k = BN_bin2bn(scalar, 32, NULL);
    EC_POINT *p = (g && bnctx) ? point_from_bytes(g, point, bnctx) : NULL;
    EC_POINT *r = g ? EC_POINT_new(g) : NULL;
    bool ok = g && bnctx && k && p && r &&
              EC_POINT_mul(g, r, NULL, p, k, bnctx) == 1 &&
              point_to_bytes(g, r, point_out, bnctx);
    EC_POINT_free(r);
    EC_POINT_free(p);
    BN_free(k);
    BN_CTX_free(bnctx);
    EC_GROUP_free(g);
    return ok;
}

bool ajp1_p256_add(const uint8_t a[AJP1_P256_POINT_LEN],
                   const uint8_t b[AJP1_P256_POINT_LEN],
                   uint8_t point_out[AJP1_P256_POINT_LEN])
{
    EC_GROUP *g = p256_group();
    BN_CTX *bnctx = BN_CTX_new();
    EC_POINT *pa = (g && bnctx) ? point_from_bytes(g, a, bnctx) : NULL;
    EC_POINT *pb = (g && bnctx) ? point_from_bytes(g, b, bnctx) : NULL;
    EC_POINT *r = g ? EC_POINT_new(g) : NULL;
    bool ok = g && bnctx && pa && pb && r &&
              EC_POINT_add(g, r, pa, pb, bnctx) == 1 &&
              point_to_bytes(g, r, point_out, bnctx);
    EC_POINT_free(r);
    EC_POINT_free(pb);
    EC_POINT_free(pa);
    BN_CTX_free(bnctx);
    EC_GROUP_free(g);
    return ok;
}

bool ajp1_random(uint8_t *out, size_t len)
{
    return RAND_bytes(out, (int)len) == 1;
}
