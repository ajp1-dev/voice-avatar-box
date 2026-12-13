/*
 * AJP1 加密抽象的 ESP32 实现（ajp1_crypto.h，线级 v0.4 §3，第③b期）。
 *
 * 分工（设计 §2/§7 已批准）：
 *   - SHA-256 / HMAC / HKDF / AES-128-GCM：mbedTLS（硬件 AES 加速）
 *   - X25519：mbedTLS ECP Curve25519；若固件配置未启用
 *     MBEDTLS_ECP_DP_CURVE25519_ENABLED，编译期改走 Monocypher
 *     crypto_x25519（RFC 7748 向量已在主机验证，见 third_party/
 *     README.md）——避免因 sdkconfig 差异整机编译失败。
 *   - HKDF 同理：MBEDTLS_HKDF_C 未启用时改走 RFC 5869
 *     extract/expand over HMAC-SHA256（本文件内，主机向量验证）。
 *   - Ed25519：Monocypher（mbedTLS 无 Ed25519，§3.5）。
 *   - P-256 群运算：mbedTLS ECP secp256r1（mbedtls_ecp_mul /
 *     muladd）。原 micro-ecc vendored 源码约 1.9MB，用户决定
 *     去掉改走 mbedTLS（见 third_party/README.md）；依赖
 *     CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED（IDF 默认 y，
 *     未启用时本文件 P-256 fail-closed 返回 false，打开
 *     CONFIG_ELDER_AJP1_ENABLE 时编译期 #error 明示）。
 *   - 随机数：esp_fill_random（RF 开启时硬件 RNG；RF 关闭时
 *     IDF 用 SAR ADC 噪声源，仍为密码学强度，见 IDF 文档）。
 *
 * 纪律：全部返回 bool；失败清零输出（GCM 原地加解密别名情形
 * 见各函数注释）；临时密钥材料用后 ajp1_memzero。
 * 本文件始终参与编译（ajp1 组件被 elder REQUIRES），是否被调用
 * 由 CONFIG_ELDER_AJP1_ENABLE 决定，关时链接期回收。
 */
#include "ajp1_crypto.h"
#include "ajp1_port_esp32.h"

#include <string.h>

#include "esp_random.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "sdkconfig.h"
#if defined(MBEDTLS_HKDF_C)
#include "mbedtls/hkdf.h"
#endif
#if defined(MBEDTLS_ECP_DP_CURVE25519_ENABLED) || \
    defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
#include "mbedtls/ecp.h"
#endif

#include "monocypher-ed25519.h"

#if defined(CONFIG_ELDER_AJP1_ENABLE) && \
    !defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
#error "AJP1 P-256 (SPAKE2+) 需要 CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED=y（ESP-IDF 默认 y；若 sdkconfig 显式关闭，须在 sdkconfig.defaults 覆盖回来，见 elder Kconfig ELDER_AJP1_ENABLE help）"
#endif

/* len==0 时给底层库一个非 NULL 指针，避免 NULL+0 的未定义行为。 */
static const uint8_t k_dummy = 0;
static const uint8_t *nonnull(const uint8_t *p, size_t len)
{
    return (p != NULL || len != 0) ? p : &k_dummy;
}

/* ---------------- SHA-256 / HMAC / HKDF ---------------- */

bool ajp1_sha256(const uint8_t *data, size_t len,
                 uint8_t out[AJP1_SHA256_LEN])
{
    if (out == NULL || (data == NULL && len != 0))
        return false;
    const mbedtls_md_info_t *info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL ||
        mbedtls_md(info, nonnull(data, len), len, out) != 0) {
        ajp1_memzero(out, AJP1_SHA256_LEN);
        return false;
    }
    return true;
}

bool ajp1_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t len,
                      uint8_t out[AJP1_SHA256_LEN])
{
    if (out == NULL || (key == NULL && key_len != 0) ||
        (data == NULL && len != 0))
        return false;
    const mbedtls_md_info_t *info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL ||
        mbedtls_md_hmac(info, nonnull(key, key_len), key_len,
                        nonnull(data, len), len, out) != 0) {
        ajp1_memzero(out, AJP1_SHA256_LEN);
        return false;
    }
    return true;
}

bool ajp1_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *salt, size_t salt_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *out, size_t out_len)
{
    if (out == NULL || out_len == 0 || out_len > 255u * AJP1_SHA256_LEN ||
        (ikm == NULL && ikm_len != 0) ||
        (info == NULL && info_len != 0))
        return false;
    static const uint8_t zero_salt[AJP1_SHA256_LEN] = {0};
    if (salt == NULL) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }
#if defined(MBEDTLS_HKDF_C)
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL ||
        mbedtls_hkdf(md, salt, salt_len, nonnull(ikm, ikm_len), ikm_len,
                     nonnull(info, info_len), info_len, out,
                     out_len) != 0) {
        ajp1_memzero(out, out_len);
        return false;
    }
    return true;
#else
    /* RFC 5869 over HMAC-SHA256（MBEDTLS_HKDF_C 未启用时）。 */
    uint8_t prk[AJP1_SHA256_LEN];
    uint8_t t[AJP1_SHA256_LEN];
    bool ok = ajp1_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    size_t done = 0;
    uint8_t counter = 1;
    while (ok && done < out_len) {
        /* T(i) = HMAC(PRK, T(i-1) || info || i)；分段 HMAC 需
         * md 上下文，信息段长度在 AJP1 内有界（<= 64B 量级），
         * 这里用 mbedtls_md_hmac_starts/update/finish 通用实现。 */
        mbedtls_md_context_t ctx;
        mbedtls_md_init(&ctx);
        const mbedtls_md_info_t *md =
            mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        ok = md != NULL &&
             mbedtls_md_setup(&ctx, md, 1) == 0 &&
             mbedtls_md_hmac_starts(&ctx, prk, sizeof(prk)) == 0 &&
             (counter == 1 ||
              mbedtls_md_hmac_update(&ctx, t, sizeof(t)) == 0) &&
             (info_len == 0 ||
              mbedtls_md_hmac_update(&ctx, info, info_len) == 0) &&
             mbedtls_md_hmac_update(&ctx, &counter, 1) == 0 &&
             mbedtls_md_hmac_finish(&ctx, t) == 0;
        mbedtls_md_free(&ctx);
        if (!ok)
            break;
        size_t take = out_len - done;
        if (take > sizeof(t))
            take = sizeof(t);
        memcpy(out + done, t, take);
        done += take;
        counter++;
    }
    ajp1_memzero(prk, sizeof(prk));
    ajp1_memzero(t, sizeof(t));
    if (!ok)
        ajp1_memzero(out, out_len);
    return ok;
#endif
}

/* ---------------- AES-128-GCM ---------------- */

bool ajp1_aes128gcm_seal(const uint8_t key[AJP1_AES_KEY_LEN],
                         const uint8_t nonce[AJP1_NONCE_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt, size_t pt_len,
                         uint8_t *ct_out, uint8_t tag_out[16])
{
    if (key == NULL || nonce == NULL || tag_out == NULL ||
        (aad == NULL && aad_len != 0) || (pt == NULL && pt_len != 0) ||
        (ct_out == NULL && pt_len != 0))
        return false;
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    bool ok = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key,
                                 AJP1_AES_KEY_LEN * 8) == 0 &&
              mbedtls_gcm_crypt_and_tag(
                  &ctx, MBEDTLS_GCM_ENCRYPT, pt_len, nonce,
                  AJP1_NONCE_LEN, nonnull(aad, aad_len), aad_len,
                  nonnull(pt, pt_len),
                  ct_out != NULL ? ct_out : (uint8_t *)&k_dummy,
                  16, tag_out) == 0;
    mbedtls_gcm_free(&ctx);
    if (!ok) {
        /* ct_out 可能与 pt 同址（原地加密）：失败时清零会毁掉
         * 明文，但加密失败意味着帧发不出去，明文不得再用，
         * 清零是安全方向。 */
        if (ct_out != NULL && pt_len != 0)
            ajp1_memzero(ct_out, pt_len);
        ajp1_memzero(tag_out, 16);
    }
    return ok;
}

bool ajp1_aes128gcm_open(const uint8_t key[AJP1_AES_KEY_LEN],
                         const uint8_t nonce[AJP1_NONCE_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t ct_len,
                         const uint8_t tag[16], uint8_t *pt_out)
{
    if (key == NULL || nonce == NULL || tag == NULL ||
        (aad == NULL && aad_len != 0) || (ct == NULL && ct_len != 0) ||
        (pt_out == NULL && ct_len != 0))
        return false;
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    bool ok = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key,
                                 AJP1_AES_KEY_LEN * 8) == 0 &&
              mbedtls_gcm_auth_decrypt(
                  &ctx, ct_len, nonce, AJP1_NONCE_LEN,
                  nonnull(aad, aad_len), aad_len, tag, 16,
                  nonnull(ct, ct_len),
                  pt_out != NULL ? pt_out : (uint8_t *)&k_dummy) == 0;
    mbedtls_gcm_free(&ctx);
    if (!ok && pt_out != NULL && ct_len != 0) {
        /* auth_decrypt 失败时输出里是未认证明文，必须清零；
         * 原地解密时这会同时毁掉密文——失败帧本就应丢弃。 */
        ajp1_memzero(pt_out, ct_len);
    }
    return ok;
}

/* ---------------- Ed25519（Monocypher） ---------------- */

/* seed -> secret64(seed||pub) + pub。Monocypher key_pair 会清零
 * 传入的 seed，故传副本。 */
static bool ed25519_expand(const uint8_t priv[32], uint8_t secret[64],
                           uint8_t pub[AJP1_ED25519_PUB_LEN])
{
    uint8_t seed_copy[32];
    memcpy(seed_copy, priv, sizeof(seed_copy));
    crypto_ed25519_key_pair(secret, pub, seed_copy);
    ajp1_memzero(seed_copy, sizeof(seed_copy));
    return true;
}

bool ajp1_ed25519_pubkey(const uint8_t priv[32],
                         uint8_t pub_out[AJP1_ED25519_PUB_LEN])
{
    if (priv == NULL || pub_out == NULL)
        return false;
    uint8_t secret[64];
    bool ok = ed25519_expand(priv, secret, pub_out);
    ajp1_memzero(secret, sizeof(secret));
    if (!ok)
        ajp1_memzero(pub_out, AJP1_ED25519_PUB_LEN);
    return ok;
}

bool ajp1_ed25519_sign(const uint8_t priv[32], const uint8_t *msg,
                       size_t msg_len,
                       uint8_t sig_out[AJP1_ED25519_SIG_LEN])
{
    if (priv == NULL || sig_out == NULL || (msg == NULL && msg_len != 0))
        return false;
    uint8_t secret[64];
    uint8_t pub[AJP1_ED25519_PUB_LEN];
    bool ok = ed25519_expand(priv, secret, pub);
    if (ok)
        crypto_ed25519_sign(sig_out, secret, nonnull(msg, msg_len),
                            msg_len);
    ajp1_memzero(secret, sizeof(secret));
    if (!ok)
        ajp1_memzero(sig_out, AJP1_ED25519_SIG_LEN);
    return ok;
}

bool ajp1_ed25519_verify(const uint8_t pub[AJP1_ED25519_PUB_LEN],
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t sig[AJP1_ED25519_SIG_LEN])
{
    if (pub == NULL || sig == NULL || (msg == NULL && msg_len != 0))
        return false;
    return crypto_ed25519_check(sig, pub, nonnull(msg, msg_len),
                                msg_len) == 0;
}

/* ---------------- X25519 ---------------- */

static bool x25519_reject_zero(uint8_t out[AJP1_X25519_LEN])
{
    uint8_t acc = 0;
    for (size_t i = 0; i < AJP1_X25519_LEN; i++)
        acc |= out[i];
    if (acc == 0) {
        ajp1_memzero(out, AJP1_X25519_LEN);
        return false;
    }
    return true;
}

#if defined(MBEDTLS_ECP_DP_CURVE25519_ENABLED) || \
    defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
/* mbedTLS ECP 盲化用 RNG（坐标随机化/标量盲化由库内完成）。 */
static int esp_rng(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    esp_fill_random(out, len);
    return 0;
}
#endif

#if defined(MBEDTLS_ECP_DP_CURVE25519_ENABLED)

/* out = priv * peer_pub（peer_pub=NULL 时乘基点）。
 * mbedTLS Curve25519 标量乘内部做 clamping（RFC 7748）。 */
static bool x25519_mbedtls(const uint8_t priv[AJP1_X25519_LEN],
                           const uint8_t *peer_pub,
                           uint8_t out[AJP1_X25519_LEN])
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&d);
    bool ok = mbedtls_ecp_group_load(&grp,
                                     MBEDTLS_ECP_DP_CURVE25519) == 0 &&
              mbedtls_mpi_read_binary(&d, priv, AJP1_X25519_LEN) == 0;
    if (ok && peer_pub != NULL) {
        mbedtls_ecp_point p;
        mbedtls_ecp_point_init(&p);
        ok = mbedtls_ecp_point_read_binary(&grp, &p, peer_pub,
                                           AJP1_X25519_LEN) == 0 &&
             mbedtls_ecp_mul(&grp, &q, &d, &p, esp_rng, NULL) == 0;
        mbedtls_ecp_point_free(&p);
    } else if (ok) {
        ok = mbedtls_ecp_mul(&grp, &q, &d, &grp.G, esp_rng, NULL) == 0;
    }
    size_t olen = 0;
    if (ok)
        ok = mbedtls_ecp_point_write_binary(
                 &grp, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out,
                 AJP1_X25519_LEN) == 0 &&
             olen == AJP1_X25519_LEN;
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    if (!ok)
        ajp1_memzero(out, AJP1_X25519_LEN);
    return ok;
}
#endif /* MBEDTLS_ECP_DP_CURVE25519_ENABLED */

bool ajp1_x25519(const uint8_t priv[AJP1_X25519_LEN],
                 const uint8_t peer_pub[AJP1_X25519_LEN],
                 uint8_t out[AJP1_X25519_LEN])
{
    if (priv == NULL || peer_pub == NULL || out == NULL)
        return false;
#if defined(MBEDTLS_ECP_DP_CURVE25519_ENABLED)
    if (!x25519_mbedtls(priv, peer_pub, out))
        return false;
#else
    crypto_x25519(out, priv, peer_pub);
#endif
    /* 小阶点全零输出必须拒绝（ajp1_crypto.h）。 */
    return x25519_reject_zero(out);
}

bool ajp1_x25519_pubkey(const uint8_t priv[AJP1_X25519_LEN],
                        uint8_t pub_out[AJP1_X25519_LEN])
{
    if (priv == NULL || pub_out == NULL)
        return false;
#if defined(MBEDTLS_ECP_DP_CURVE25519_ENABLED)
    return x25519_mbedtls(priv, NULL, pub_out);
#else
    crypto_x25519_public_key(pub_out, priv);
    return true;
#endif
}

/* ---------------- P-256（mbedTLS ECP secp256r1） ---------------- */
/*
 * 接口边界点形态：未压缩 65B（0x04||X||Y）。语义与主机
 * OpenSSL 实现对齐：标量按整数取模 n（>=n 时减 n 一次足够：
 * n > 2^255，故 2n > 2^256 > 标量）；结果无穷远（标量 ≡ 0、
 * P + (-P)）无表示法，返回 false；输入点必须 0x04 前缀、在
 * 曲线上、坐标 < p、非无穷远（read_binary + check_pubkey
 * 双重校验，后者显式再查不依赖前者内部实现）。
 * 点加用 mbedtls_ecp_muladd(1*P + 1*Q)：mbedTLS 无公开
 * ecp_add，muladd 是其公开等价物，标量 1 为公开常数。
 *
 * 常量时间能做到的程度：mbedTLS ECP 非严格常时（窗口法标量
 * 乘 + MPI 变时运算），传 esp_rng 做库内盲化（坐标随机化等）
 * 是可做到的上限，与此前 micro-ecc 通用 C 路径（Z 盲化、
 * uECC_CONSTANT_TIME=0）同级。标量约减的 >=n 分支被走到的
 * 概率约 2^-32（2^256-n ≈ 2^224），只泄露该一位信息；
 * 标量 ≡ 0 的拒绝同理。SPAKE2+ 的 w0/w1/x/y 均为近均匀
 * 256 位值，实际侧信道面与旧实现一致。
 *
 * 配置：依赖 MBEDTLS_ECP_DP_SECP256R1_ENABLED（IDF Kconfig
 * CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED，默认 y）。未启用
 * 时下方函数 fail-closed 返回 false（组件始终编译、开关关时
 * 零变化）；开关打开而曲线未启用则文件头 #error 拦下。
 * 错误路径一律清零输出；mpi/point/group 的 free 自带清零。
 */
void ajp1_crypto_esp32_init(void)
{
    /* mbedTLS/Monocypher 均无需注入 RNG（esp_fill_random 直用），
     * 本钩子保留给 elder 胶水既有调用与将来平台初始化。 */
}

#if defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)

static bool p256_load_group(mbedtls_ecp_group *grp)
{
    mbedtls_ecp_group_init(grp);
    return mbedtls_ecp_group_load(grp, MBEDTLS_ECP_DP_SECP256R1) == 0;
}

static bool p256_read_point(mbedtls_ecp_group *grp,
                            const uint8_t in[AJP1_P256_POINT_LEN],
                            mbedtls_ecp_point *pt)
{
    if (in[0] != 0x04)
        return false;
    return mbedtls_ecp_point_read_binary(grp, pt, in,
                                         AJP1_P256_POINT_LEN) == 0 &&
           mbedtls_ecp_check_pubkey(grp, pt) == 0 &&
           !mbedtls_ecp_is_zero(pt);
}

static bool p256_write_point(mbedtls_ecp_group *grp,
                             const mbedtls_ecp_point *pt,
                             uint8_t out[AJP1_P256_POINT_LEN])
{
    size_t olen = 0;
    return !mbedtls_ecp_is_zero(pt) &&
           mbedtls_ecp_point_write_binary(
               grp, pt, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out,
               AJP1_P256_POINT_LEN) == 0 &&
           olen == AJP1_P256_POINT_LEN;
}

/* point=NULL 时乘基点 G。 */
static bool p256_mul_impl(const uint8_t scalar[32],
                          const uint8_t *point,
                          uint8_t point_out[AJP1_P256_POINT_LEN])
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pt;
    mbedtls_ecp_point res;
    mbedtls_mpi k;
    mbedtls_ecp_point_init(&pt);
    mbedtls_ecp_point_init(&res);
    mbedtls_mpi_init(&k);
    bool ok = p256_load_group(&grp) &&
              (point == NULL || p256_read_point(&grp, point, &pt)) &&
              mbedtls_mpi_read_binary(&k, scalar, 32) == 0;
    if (ok && mbedtls_mpi_cmp_mpi(&k, &grp.N) >= 0)
        ok = mbedtls_mpi_sub_mpi(&k, &k, &grp.N) == 0;
    if (ok && mbedtls_mpi_cmp_int(&k, 0) == 0)
        ok = false; /* 无穷远，无表示法 */
    if (ok)
        ok = mbedtls_ecp_mul(&grp, &res, &k,
                             point != NULL ? &pt : &grp.G,
                             esp_rng, NULL) == 0 &&
             p256_write_point(&grp, &res, point_out);
    mbedtls_mpi_free(&k);
    mbedtls_ecp_point_free(&pt);
    mbedtls_ecp_point_free(&res);
    mbedtls_ecp_group_free(&grp);
    if (!ok)
        ajp1_memzero(point_out, AJP1_P256_POINT_LEN);
    return ok;
}

#endif /* MBEDTLS_ECP_DP_SECP256R1_ENABLED */

bool ajp1_p256_point_valid(const uint8_t point[AJP1_P256_POINT_LEN])
{
    if (point == NULL)
        return false;
#if defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pt;
    mbedtls_ecp_point_init(&pt);
    bool ok = p256_load_group(&grp) && p256_read_point(&grp, point, &pt);
    mbedtls_ecp_point_free(&pt);
    mbedtls_ecp_group_free(&grp);
    return ok;
#else
    return false;
#endif
}

bool ajp1_p256_mul(const uint8_t scalar[32],
                   const uint8_t point[AJP1_P256_POINT_LEN],
                   uint8_t point_out[AJP1_P256_POINT_LEN])
{
    if (scalar == NULL || point == NULL || point_out == NULL)
        return false;
#if defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
    return p256_mul_impl(scalar, point, point_out);
#else
    ajp1_memzero(point_out, AJP1_P256_POINT_LEN);
    return false;
#endif
}

bool ajp1_p256_base_mul(const uint8_t scalar[32],
                        uint8_t point_out[AJP1_P256_POINT_LEN])
{
    if (scalar == NULL || point_out == NULL)
        return false;
#if defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
    return p256_mul_impl(scalar, NULL, point_out);
#else
    ajp1_memzero(point_out, AJP1_P256_POINT_LEN);
    return false;
#endif
}

bool ajp1_p256_add(const uint8_t a[AJP1_P256_POINT_LEN],
                   const uint8_t b[AJP1_P256_POINT_LEN],
                   uint8_t point_out[AJP1_P256_POINT_LEN])
{
    if (a == NULL || b == NULL || point_out == NULL)
        return false;
#if defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED)
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pa;
    mbedtls_ecp_point pb;
    mbedtls_ecp_point res;
    mbedtls_mpi one;
    mbedtls_ecp_point_init(&pa);
    mbedtls_ecp_point_init(&pb);
    mbedtls_ecp_point_init(&res);
    mbedtls_mpi_init(&one);
    bool ok = p256_load_group(&grp) &&
              p256_read_point(&grp, a, &pa) &&
              p256_read_point(&grp, b, &pb) &&
              mbedtls_mpi_lset(&one, 1) == 0 &&
              /* mbedTLS 3.6 的 ecp_muladd 无 rng 参数（旧版有） */
              mbedtls_ecp_muladd(&grp, &res, &one, &pa, &one, &pb) == 0 &&
              p256_write_point(&grp, &res, point_out);
    mbedtls_mpi_free(&one);
    mbedtls_ecp_point_free(&pa);
    mbedtls_ecp_point_free(&pb);
    mbedtls_ecp_point_free(&res);
    mbedtls_ecp_group_free(&grp);
    if (!ok)
        ajp1_memzero(point_out, AJP1_P256_POINT_LEN);
    return ok;
#else
    ajp1_memzero(point_out, AJP1_P256_POINT_LEN);
    return false;
#endif
}

/* ---------------- 随机数 ---------------- */

bool ajp1_random(uint8_t *out, size_t len)
{
    if (out == NULL && len != 0)
        return false;
    if (len != 0)
        esp_fill_random(out, len);
    return true;
}
