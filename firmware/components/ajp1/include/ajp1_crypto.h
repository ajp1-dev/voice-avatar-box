/*
 * AJP1 加密抽象接口（线级 v0.4 §3）。
 *
 * 核心层只依赖本接口；平台实现注入：
 *   - 主机：port/host/ajp1_crypto_openssl.c（OpenSSL 3，向量验收）
 *   - ESP32（③b）：mbedTLS（AES-GCM/HKDF/HMAC/SHA256/X25519）
 *     + Monocypher（Ed25519）+ micro-ecc（P-256 群运算）。
 *     mbedTLS 无 Ed25519（§3.5 写明），不得在 mbedTLS 菜单里找。
 *
 * 约定：私钥/种子一律 32B 原始字节；Ed25519 公钥 32B、签名 64B；
 * X25519 公钥 32B；P-256 点在接口边界用未压缩形式 65B
 * （0x04||X||Y，SPAKE2+ transcript 用此形态，§7.4）。
 * 所有函数返回 bool 成功/失败，不抛错、不分配内存。
 */
#ifndef AJP1_CRYPTO_H
#define AJP1_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_SHA256_LEN   32u
#define AJP1_AES_KEY_LEN  16u  /* AES-128 唯一必选（§3.4） */
#define AJP1_NONCE_LEN    12u
#define AJP1_ED25519_PUB_LEN  32u
#define AJP1_ED25519_SIG_LEN  64u
#define AJP1_X25519_LEN       32u
#define AJP1_P256_POINT_LEN   65u

bool ajp1_sha256(const uint8_t *data, size_t len,
                 uint8_t out[AJP1_SHA256_LEN]);

bool ajp1_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t len,
                      uint8_t out[AJP1_SHA256_LEN]);

/* HKDF-SHA256（RFC 5869）。salt 可为 NULL（等价全零 32B）。 */
bool ajp1_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *salt, size_t salt_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *out, size_t out_len);

/* AES-128-GCM。ct_out/pt_out 与输入可同址（原地加解密）。 */
bool ajp1_aes128gcm_seal(const uint8_t key[AJP1_AES_KEY_LEN],
                         const uint8_t nonce[AJP1_NONCE_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt, size_t pt_len,
                         uint8_t *ct_out, uint8_t tag_out[16]);

/* 验证失败返回 false，pt_out 内容未定义（不得使用）。 */
bool ajp1_aes128gcm_open(const uint8_t key[AJP1_AES_KEY_LEN],
                         const uint8_t nonce[AJP1_NONCE_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t ct_len,
                         const uint8_t tag[16], uint8_t *pt_out);

/* Ed25519：priv 为 32B 种子。 */
bool ajp1_ed25519_pubkey(const uint8_t priv[32],
                         uint8_t pub_out[AJP1_ED25519_PUB_LEN]);
bool ajp1_ed25519_sign(const uint8_t priv[32],
                       const uint8_t *msg, size_t msg_len,
                       uint8_t sig_out[AJP1_ED25519_SIG_LEN]);
bool ajp1_ed25519_verify(const uint8_t pub[AJP1_ED25519_PUB_LEN],
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t sig[AJP1_ED25519_SIG_LEN]);

/* X25519：全零输出（小阶点）必须拒绝，返回 false。 */
bool ajp1_x25519(const uint8_t priv[AJP1_X25519_LEN],
                 const uint8_t peer_pub[AJP1_X25519_LEN],
                 uint8_t out[AJP1_X25519_LEN]);
bool ajp1_x25519_pubkey(const uint8_t priv[AJP1_X25519_LEN],
                        uint8_t pub_out[AJP1_X25519_LEN]);

/* P-256 群运算（SPAKE2+ 用，§7.4）。点为未压缩 65B；
 * 无穷远点无表示法：结果为无穷远时返回 false。 */
bool ajp1_p256_base_mul(const uint8_t scalar[32],
                        uint8_t point_out[AJP1_P256_POINT_LEN]);
bool ajp1_p256_mul(const uint8_t scalar[32],
                   const uint8_t point[AJP1_P256_POINT_LEN],
                   uint8_t point_out[AJP1_P256_POINT_LEN]);
bool ajp1_p256_add(const uint8_t a[AJP1_P256_POINT_LEN],
                   const uint8_t b[AJP1_P256_POINT_LEN],
                   uint8_t point_out[AJP1_P256_POINT_LEN]);
bool ajp1_p256_point_valid(const uint8_t point[AJP1_P256_POINT_LEN]);

/* 密码学安全随机数。失败必须返回 false，调用方不得降级使用。 */
bool ajp1_random(uint8_t *out, size_t len);

/* 平台无关工具（核心层实现，各 port 不必重复） */
bool ajp1_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
void ajp1_memzero(void *buf, size_t len);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_CRYPTO_H */
