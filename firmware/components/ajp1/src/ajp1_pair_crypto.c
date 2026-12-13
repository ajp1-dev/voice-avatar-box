/*
 * AJP1 配对纯函数（线级 v0.4 §7.2/§7.4）：PBKDF2、SPAKE2+
 * （RFC 9383 P256-SHA256-HKDF-HMAC）、transcript 拼装与握手
 * 密钥派生。向量验收面：V6（L2 全链）与 V4（L1 transcript/派生）。
 */
#include "ajp1_pair_internal.h"

/* ---------------- PBKDF2-HMAC-SHA256（RFC 8018） ---------------- */

bool ajp1_pbkdf2_sha256(const uint8_t *password, size_t password_len,
                        const uint8_t *salt, size_t salt_len,
                        uint32_t iterations, uint8_t *out, size_t out_len)
{
    if (!out || iterations == 0 || out_len == 0)
        return false;
    if ((password_len > 0 && !password) || (salt_len > 0 && !salt))
        return false;
    /* salt || INT32BE(block) 拼装缓冲：本协议盐 19B，上限防栈溢出 */
    if (salt_len > 256)
        return false;
    uint8_t msg[256 + 4];
    if (salt_len > 0)
        memcpy(msg, salt, salt_len);

    size_t done = 0;
    for (uint32_t block = 1; done < out_len; block++) {
        msg[salt_len] = (uint8_t)(block >> 24);
        msg[salt_len + 1] = (uint8_t)(block >> 16);
        msg[salt_len + 2] = (uint8_t)(block >> 8);
        msg[salt_len + 3] = (uint8_t)block;
        uint8_t u[32], t[32];
        if (!ajp1_hmac_sha256(password, password_len, msg, salt_len + 4, u))
            return false;
        memcpy(t, u, 32);
        for (uint32_t i = 1; i < iterations; i++) {
            if (!ajp1_hmac_sha256(password, password_len, u, 32, u))
                return false;
            for (size_t j = 0; j < 32; j++)
                t[j] ^= u[j];
        }
        size_t take = out_len - done;
        if (take > 32)
            take = 32;
        memcpy(out + done, t, take);
        done += take;
        ajp1_memzero(u, sizeof(u));
        ajp1_memzero(t, sizeof(t));
    }
    return true;
}

/* 大端字节串对群阶 n 取模，输出 32B 大端。逐位长除法：
 * 输入最长 40B（w0s/w1s），320 步平凡开销，换零大数依赖。 */
static void mod_group_order(const uint8_t *in, size_t in_len, uint8_t out[32])
{
    const uint8_t *n = pair_group_order();
    uint8_t r[33] = {0}; /* r < n，左移一位后 < 2n，需 33B */
    for (size_t i = 0; i < in_len; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            uint16_t carry = (uint16_t)((in[i] >> bit) & 1u);
            for (int j = 32; j >= 0; j--) {
                uint16_t v = (uint16_t)((r[j] << 1) | carry);
                r[j] = (uint8_t)v;
                carry = (uint16_t)(v >> 8);
            }
            /* r >= n（33B 比较，n 高字节视为 0）则 r -= n */
            bool ge = r[0] != 0 || memcmp(r + 1, n, 32) >= 0;
            if (ge) {
                int borrow = 0;
                for (int j = 32; j >= 1; j--) {
                    int v = (int)r[j] - (int)n[j - 1] - borrow;
                    r[j] = (uint8_t)v;
                    borrow = v < 0 ? 1 : 0;
                }
                r[0] = (uint8_t)(r[0] - borrow);
            }
        }
    }
    memcpy(out, r + 1, 32);
    ajp1_memzero(r, sizeof(r));
}

bool ajp1_spake2p_w0w1(const char code[AJP1_PAIR_CODE_LEN],
                       const uint8_t dev_mac[6], const uint8_t hub_node[6],
                       uint8_t w0[32], uint8_t w1[32])
{
    if (!code || !dev_mac || !hub_node || !w0 || !w1)
        return false;
    /* §7.2 冻结：PBKDF2 输入 = len8le(pw)||pw||len8le(A)||A||
     * len8le(B)||B（A=设备链路 MAC，B=hub_node_id），盐固定、
     * 4096 次、输出 80B，前 40B 为 w0s、后 40B 为 w1s，
     * 大端解释后对群阶 n 取模（不是域素数 p）。 */
    uint8_t input[8 + 4 + 8 + 6 + 8 + 6];
    size_t o = 0;
    memset(input + o, 0, 8); input[o] = AJP1_PAIR_CODE_LEN; o += 8;
    memcpy(input + o, code, AJP1_PAIR_CODE_LEN); o += AJP1_PAIR_CODE_LEN;
    memset(input + o, 0, 8); input[o] = 6; o += 8;
    memcpy(input + o, dev_mac, 6); o += 6;
    memset(input + o, 0, 8); input[o] = 6; o += 8;
    memcpy(input + o, hub_node, 6); o += 6;

    static const char salt[] = "AJP1-SPAKE2-SALT-V1";
    uint8_t dk[80];
    bool ok = ajp1_pbkdf2_sha256(input, sizeof(input),
                                 (const uint8_t *)salt, sizeof(salt) - 1,
                                 4096, dk, sizeof(dk));
    ajp1_memzero(input, sizeof(input));
    if (!ok)
        return false;
    mod_group_order(dk, 40, w0);
    mod_group_order(dk + 40, 40, w1);
    ajp1_memzero(dk, sizeof(dk));
    return true;
}

/* ---------------- SPAKE2+（RFC 9383 §3.3/§3.4，P-256） ---------------- */

/* M/N 固定点：RFC 9383 §4 的 33B 压缩种子
 * M = 02886e2f...d8fa12f，N = 03d8bbd6...1292b49，
 * 此处存解压后的未压缩形式（65B，§7.2 点编码裁决）。 */
static const uint8_t SPAKE_M[AJP1_P256_POINT_LEN] = {
    0x04,0x88,0x6E,0x2F,0x97,0xAC,0xE4,0x6E,0x55,0xBA,0x9D,0xD7,0x24,0x25,
    0x79,0xF2,0x99,0x3B,0x64,0xE1,0x6E,0xF3,0xDC,0xAB,0x95,0xAF,0xD4,0x97,
    0x33,0x3D,0x8F,0xA1,0x2F,0x5F,0xF3,0x55,0x16,0x3E,0x43,0xCE,0x22,0x4E,
    0x0B,0x0E,0x65,0xFF,0x02,0xAC,0x8E,0x5C,0x7B,0xE0,0x94,0x19,0xC7,0x85,
    0xE0,0xCA,0x54,0x7D,0x55,0xA1,0x2E,0x2D,0x20,
};
static const uint8_t SPAKE_N[AJP1_P256_POINT_LEN] = {
    0x04,0xD8,0xBB,0xD6,0xC6,0x39,0xC6,0x29,0x37,0xB0,0x4D,0x99,0x7F,0x38,
    0xC3,0x77,0x07,0x19,0xC6,0x29,0xD7,0x01,0x4D,0x49,0xA2,0x4B,0x4F,0x98,
    0xBA,0xA1,0x29,0x2B,0x49,0x07,0xD6,0x0A,0xA6,0xBF,0xAD,0xE4,0x50,0x08,
    0xA6,0x36,0x33,0x7F,0x51,0x68,0xC6,0x4D,0x9B,0xD3,0x60,0x34,0x80,0x8C,
    0xD5,0x64,0x49,0x0B,0x1E,0x65,0x6E,0xDB,0xE7,
};

static bool scalar_is_zero(const uint8_t s[32])
{
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; i++)
        acc |= s[i];
    return acc == 0;
}

/* share = scalar*G + w0*(M|N)。w0==0 时第二项为无穷远点，
 * 接口无表示法，直接取 scalar*G（w0 由 PBKDF2 取模得 0
 * 的概率可忽略，但不得因此误报失败）。 */
bool ajp1_spake2p_start(struct ajp1_spake2p_ctx *ctx, bool is_prover,
                        const uint8_t w0[32], const uint8_t w1[32],
                        const uint8_t scalar[32])
{
    if (!ctx || !w0 || !w1 || !scalar)
        return false;
    memset(ctx, 0, sizeof(*ctx));
    uint8_t base[AJP1_P256_POINT_LEN];
    if (!ajp1_p256_base_mul(scalar, base))
        return false; /* scalar 为 0 或 n 的倍数 */
    if (scalar_is_zero(w0)) {
        memcpy(ctx->share, base, sizeof(base));
    } else {
        uint8_t blind[AJP1_P256_POINT_LEN];
        const uint8_t *fixed = is_prover ? SPAKE_M : SPAKE_N;
        if (!ajp1_p256_mul(w0, fixed, blind) ||
            !ajp1_p256_add(base, blind, ctx->share))
            return false;
    }
    memcpy(ctx->w0, w0, 32);
    memcpy(ctx->w1, w1, 32);
    memcpy(ctx->scalar, scalar, 32);
    ctx->is_prover = is_prover;
    return true;
}

/* TT 段：len8le(x) || x（RFC 9383 §3.4）。 */
static size_t tt_append(uint8_t *buf, size_t o, const uint8_t *x, size_t len)
{
    memset(buf + o, 0, 8);
    buf[o] = (uint8_t)len; /* 本协议各段均 < 256B */
    memcpy(buf + o + 8, x, len);
    return o + 8 + len;
}

bool ajp1_spake2p_finish(struct ajp1_spake2p_ctx *ctx,
                         const uint8_t peer_share[AJP1_P256_POINT_LEN],
                         const uint8_t dev_mac[6],
                         const uint8_t hub_node[6],
                         uint8_t k_shared[32])
{
    if (!ctx || !peer_share || !dev_mac || !hub_node || !k_shared)
        return false;
    /* 群成员检查（§7.2）：拒绝非曲线点与无穷远点。P-256
     * 余因子 1，无小子群，不必做余因子乘法。 */
    if (!ajp1_p256_point_valid(peer_share))
        return false;
    if (scalar_is_zero(ctx->w1))
        return false; /* L/V 为无穷远点，无编码；概率可忽略 */

    /* T = peer_share - w0*(对端固定点)：prover 减 N，verifier 减 M */
    uint8_t t[AJP1_P256_POINT_LEN];
    if (scalar_is_zero(ctx->w0)) {
        memcpy(t, peer_share, sizeof(t));
    } else {
        /* neg = n - w0 */
        const uint8_t *n = pair_group_order();
        uint8_t neg[32];
        int borrow = 0;
        for (int i = 31; i >= 0; i--) {
            int v = (int)n[i] - (int)ctx->w0[i] - borrow;
            neg[i] = (uint8_t)v;
            borrow = v < 0 ? 1 : 0;
        }
        uint8_t blind[AJP1_P256_POINT_LEN];
        const uint8_t *fixed = ctx->is_prover ? SPAKE_N : SPAKE_M;
        bool ok = ajp1_p256_mul(neg, fixed, blind) &&
                  ajp1_p256_add(peer_share, blind, t);
        ajp1_memzero(neg, sizeof(neg));
        if (!ok)
            return false;
    }

    /* Z = scalar*T；V：prover = w1*T，verifier = y*L（L = w1*G） */
    uint8_t z[AJP1_P256_POINT_LEN], v[AJP1_P256_POINT_LEN];
    if (!ajp1_p256_mul(ctx->scalar, t, z))
        return false;
    if (ctx->is_prover) {
        if (!ajp1_p256_mul(ctx->w1, t, v))
            return false;
    } else {
        uint8_t l[AJP1_P256_POINT_LEN];
        if (!ajp1_p256_base_mul(ctx->w1, l) ||
            !ajp1_p256_mul(ctx->scalar, l, v))
            return false;
    }

    const uint8_t *pa = ctx->is_prover ? ctx->share : peer_share;
    const uint8_t *pb = ctx->is_prover ? peer_share : ctx->share;
    static const char context[] = "AJP1-SPAKE2-V1"; /* §7.2 上下文 */
    /* context 14B（"AJP1-SPAKE2-V1"），勿写死长度 */
    uint8_t tt[8 + (sizeof(context) - 1) + (8 + 6) * 2 +
               (8 + 65) * 6 + 8 + 32];
    size_t o = 0;
    o = tt_append(tt, o, (const uint8_t *)context, sizeof(context) - 1);
    o = tt_append(tt, o, dev_mac, 6);   /* idP = A */
    o = tt_append(tt, o, hub_node, 6);  /* idV = B */
    o = tt_append(tt, o, SPAKE_M, AJP1_P256_POINT_LEN);
    o = tt_append(tt, o, SPAKE_N, AJP1_P256_POINT_LEN);
    o = tt_append(tt, o, pa, AJP1_P256_POINT_LEN);
    o = tt_append(tt, o, pb, AJP1_P256_POINT_LEN);
    o = tt_append(tt, o, z, AJP1_P256_POINT_LEN);
    o = tt_append(tt, o, v, AJP1_P256_POINT_LEN);
    o = tt_append(tt, o, ctx->w0, 32);

    uint8_t k_main[32];
    bool ok = ajp1_sha256(tt, o, k_main) &&
              ajp1_hkdf_sha256(k_main, 32, NULL, 0,
                               (const uint8_t *)"SharedKey", 9,
                               k_shared, 32);
    /* Ka/KcA/KcB 与 confirmP/confirmV 不参与空中消息（§7.4
     * 第 1 步），密钥确认由 Finished 承担，此处不派生。 */
    ajp1_memzero(tt, sizeof(tt));
    ajp1_memzero(k_main, sizeof(k_main));
    ajp1_memzero(z, sizeof(z));
    ajp1_memzero(v, sizeof(v));
    ajp1_memzero(t, sizeof(t));
    /* ctx 单次使用：标量与 w0/w1 用后清零（§7.4 第 6 步） */
    ajp1_memzero(ctx->scalar, 32);
    ajp1_memzero(ctx->w0, 32);
    ajp1_memzero(ctx->w1, 32);
    return ok;
}

/* ---------------- transcript 与握手密钥派生（§7.4） ---------------- */

size_t ajp1_pair_transcript(uint8_t level, const uint8_t dev_mac[6],
                            const uint8_t hub_node[6],
                            const uint8_t *m1, size_t m1_len,
                            const uint8_t *m1b, size_t m1b_len,
                            const uint8_t *m2_seg, size_t m2_seg_len,
                            const uint8_t *m2b, size_t m2b_len,
                            uint8_t *out, size_t out_cap)
{
    if (!dev_mac || !hub_node || !out || !m1 || m1_len == 0 ||
        !m2_seg || m2_seg_len == 0)
        return 0;
    if ((m1b_len > 0 && !m1b) || (m2b_len > 0 && !m2b))
        return 0;
    if (out_cap < PAIR_PREFIX_LEN)
        return 0;
    pair_prefix(out, level, dev_mac, hub_node);
    size_t len = PAIR_PREFIX_LEN;
    if (!pair_lp_append(out, &len, out_cap, m1, m1_len))
        return 0;
    if (m1b_len > 0 && !pair_lp_append(out, &len, out_cap, m1b, m1b_len))
        return 0;
    if (!pair_lp_append(out, &len, out_cap, m2_seg, m2_seg_len))
        return 0;
    if (m2b_len > 0 && !pair_lp_append(out, &len, out_cap, m2b, m2b_len))
        return 0;
    return len;
}

static bool derive_hs(const uint8_t shared[32], const char *label,
                      size_t label_len, const uint8_t th[32],
                      uint8_t out[16])
{
    uint8_t info[6 + 32]; /* 最长标签 "fk-dev"/"fk-hub" */
    memcpy(info, label, label_len);
    memcpy(info + label_len, th, 32);
    static const char salt[] = "AJP1-HS-V1";
    return ajp1_hkdf_sha256(shared, 32, (const uint8_t *)salt,
                            sizeof(salt) - 1, info, label_len + 32,
                            out, 16);
}

bool ajp1_pair_derive_keys(const uint8_t shared[32],
                           const uint8_t transcript_hash[32],
                           uint8_t k_handshake[16], uint8_t fk_dev[16],
                           uint8_t fk_hub[16])
{
    if (!shared || !transcript_hash || !k_handshake || !fk_dev || !fk_hub)
        return false;
    return derive_hs(shared, "hs", 2, transcript_hash, k_handshake) &&
           derive_hs(shared, "fk-dev", 6, transcript_hash, fk_dev) &&
           derive_hs(shared, "fk-hub", 6, transcript_hash, fk_hub);
}

bool ajp1_pair_finished(const uint8_t fk[16],
                        const uint8_t transcript_hash[32],
                        uint8_t out[16])
{
    if (!fk || !transcript_hash || !out)
        return false;
    uint8_t mac[32];
    if (!ajp1_hmac_sha256(fk, 16, transcript_hash, 32, mac))
        return false;
    memcpy(out, mac, 16);
    ajp1_memzero(mac, sizeof(mac));
    return true;
}

bool ajp1_pair_device_key(const uint8_t shared[32],
                          const uint8_t transcript_hash[32],
                          const uint8_t dev_node_id[6],
                          const uint8_t home_id[AJP1_HOME_ID_LEN],
                          uint8_t device_key[32])
{
    if (!shared || !transcript_hash || !dev_node_id || !home_id ||
        !device_key)
        return false;
    uint8_t info[2 + 32 + 6 + AJP1_HOME_ID_LEN];
    size_t o = 0;
    memcpy(info + o, "dk", 2); o += 2;
    memcpy(info + o, transcript_hash, 32); o += 32;
    memcpy(info + o, dev_node_id, 6); o += 6;
    memcpy(info + o, home_id, AJP1_HOME_ID_LEN); o += AJP1_HOME_ID_LEN;
    static const char salt[] = "AJP1-DK-V1";
    return ajp1_hkdf_sha256(shared, 32, (const uint8_t *)salt,
                            sizeof(salt) - 1, info, o, device_key, 32);
}
