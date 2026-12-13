/*
 * AJP1 配对设备侧状态机（线级 v0.4 §7）：L2 SPAKE2+ 四步握手，
 * 参考设备（雷达/药箱）复用。设备侧按键进入配对模式后由
 * ajp1_pair_dev_start 发 M1（§7.1 物理授权：设备侧按键与
 * 音箱侧确认必须同时成立）。
 *
 * 失败处理：任何一步失败清零临时密钥材料（§7.4 第 6 步）、
 * 回 IDLE、经 on_failed 报告错误码；不销毁已有旧配对
 * （旧配对存储不在本状态机内）。收到 Pair_Error 只中止
 * 当次握手（未认证，不做任何计数——设备侧无退避表）。
 */
#include "ajp1_pair_internal.h"

void ajp1_pair_dev_init(struct ajp1_pair_dev *dev,
                        const struct ajp1_pair_dev_cfg *cfg)
{
    memset(dev, 0, sizeof(*dev));
    if (cfg)
        dev->cfg = *cfg;
    dev->state = AJP1_PD_IDLE;
}

static void dev_clear_secrets(struct ajp1_pair_dev *dev)
{
    ajp1_memzero(&dev->spake, sizeof(dev->spake));
    ajp1_memzero(dev->shared, sizeof(dev->shared));
    ajp1_memzero(dev->k_handshake, sizeof(dev->k_handshake));
    ajp1_memzero(dev->fk_dev, sizeof(dev->fk_dev));
    ajp1_memzero(dev->fk_hub, sizeof(dev->fk_hub));
    ajp1_memzero(dev->transcript, sizeof(dev->transcript));
    ajp1_memzero(dev->transcript_hash, sizeof(dev->transcript_hash));
    ajp1_memzero(dev->code, sizeof(dev->code));
    dev->transcript_len = 0;
}

/* 中止握手：清零 + 回 IDLE + on_failed（error_code 为线级码；
 * 本地超时无对应线级码，用 0x06 内部错误报告，见 tick）。 */
static void dev_fail(struct ajp1_pair_dev *dev, uint8_t error_code)
{
    dev_clear_secrets(dev);
    dev->state = AJP1_PD_IDLE;
    dev->stat_fail++;
    if (dev->cfg.on_failed)
        dev->cfg.on_failed(dev->cfg.user, error_code);
}

static uint8_t dev_flags(const struct ajp1_pair_dev *dev)
{
    return dev->cfg.sleep_flag ? AJP1_FL_SLEEP : 0;
}

/* M1 阶段错误载荷哈希：SHA256(M1 payload)[:4]。M1 整帧存在
 * transcript 的 PREFIX+LP 之后（偏移 19+2），载荷再跳帧头。 */
static void dev_m1_hash4(const struct ajp1_pair_dev *dev, uint8_t hash4[4])
{
    uint8_t hash[32];
    const uint8_t *payload =
        dev->transcript + PAIR_PREFIX_LEN + 2 + AJP1_HDR_LEN;
    ajp1_sha256(payload, PAIR_M1_L2_LEN, hash);
    memcpy(hash4, hash, 4);
}

static void dev_send_error(struct ajp1_pair_dev *dev, uint8_t error_code,
                           const uint8_t hash4[4])
{
    pair_send_error(dev->cfg.send, dev->cfg.user, dev->cfg.dev_mac,
                    dev_flags(dev), dev->cfg.dev_boot, error_code, hash4);
}

bool ajp1_pair_dev_start(struct ajp1_pair_dev *dev,
                         const uint8_t hub_node_id[6],
                         const char code[AJP1_PAIR_CODE_LEN],
                         uint64_t now_ms)
{
    if (!dev || !hub_node_id || !code || !pair_code_valid(code) ||
        !dev->cfg.send)
        return false;
    if (dev->state == AJP1_PD_WAIT_M2 || dev->state == AJP1_PD_WAIT_M4)
        return false; /* 握手进行中，不重入 */
    dev_clear_secrets(dev);
    memcpy(dev->hub_node_id, hub_node_id, 6);
    memcpy(dev->code, code, AJP1_PAIR_CODE_LEN);

    uint8_t w0[32], w1[32], scalar[32], dev_rand[AJP1_PAIR_RAND_LEN];
    bool ok = ajp1_spake2p_w0w1(code, dev->cfg.dev_mac, hub_node_id,
                                w0, w1) &&
              pair_scalar(dev->cfg.fixed_scalar, dev->cfg.rand,
                          dev->cfg.user, scalar) &&
              pair_random(dev->cfg.fixed_rand, dev->cfg.rand,
                          dev->cfg.user, dev_rand, sizeof(dev_rand)) &&
              ajp1_spake2p_start(&dev->spake, true, w0, w1, scalar);
    ajp1_memzero(w0, sizeof(w0));
    ajp1_memzero(w1, sizeof(w1));
    ajp1_memzero(scalar, sizeof(scalar));
    if (!ok) {
        dev_clear_secrets(dev);
        dev->state = AJP1_PD_IDLE;
        return false;
    }

    /* M1：0x00 || pA || rand || level=2；peer_id = 设备临时 MAC */
    uint8_t m1[AJP1_HDR_LEN + PAIR_M1_L2_LEN];
    struct ajp1_hdr hdr;
    pair_hdr(&hdr, dev_flags(dev), dev->cfg.dev_mac, dev->cfg.dev_boot, 0,
             PAIR_M1_L2_LEN);
    ajp1_hdr_encode(&hdr, m1);
    uint8_t *p = m1 + AJP1_HDR_LEN;
    *p++ = AJP1_PAIR_M1;
    memcpy(p, dev->spake.share, AJP1_P256_POINT_LEN);
    p += AJP1_P256_POINT_LEN;
    memcpy(p, dev_rand, AJP1_PAIR_RAND_LEN);
    p += AJP1_PAIR_RAND_LEN;
    *p = AJP1_PAIR_LEVEL_L2;

    /* transcript 增量拼装：先 PREFIX || LP(M1)，M2 到达后追加 */
    pair_prefix(dev->transcript, AJP1_PAIR_LEVEL_L2, dev->cfg.dev_mac,
                hub_node_id);
    dev->transcript_len = PAIR_PREFIX_LEN;
    if (!pair_lp_append(dev->transcript, &dev->transcript_len,
                        AJP1_TRANSCRIPT_MAX, m1, sizeof(m1))) {
        dev_clear_secrets(dev);
        dev->state = AJP1_PD_IDLE;
        return false;
    }
    dev->deadline_ms = now_ms + AJP1_PAIR_TIMEOUT_MS;
    dev->state = AJP1_PD_WAIT_M2;
    dev->stat_started++;
    if (!dev->cfg.send(dev->cfg.user, dev->cfg.dev_mac, m1, sizeof(m1))) {
        dev_clear_secrets(dev);
        dev->state = AJP1_PD_IDLE;
        dev->stat_fail++;
        return false;
    }
    return true;
}

/* M2 处理：验 accepted_level、音箱签名，算共享秘密，发 M3。 */
static enum ajp1_err dev_rx_m2(struct ajp1_pair_dev *dev,
                               const struct ajp1_hdr *hdr,
                               const uint8_t *frame, size_t len,
                               uint64_t now_ms)
{
    const uint8_t *f = frame + AJP1_HDR_LEN + 1; /* 字段起点 */
    if (hdr->len != PAIR_M2_LEN || hdr->seq != 0 ||
        !(hdr->flags & AJP1_FL_DOWN)) {
        uint8_t hash4[4];
        dev_m1_hash4(dev, hash4);
        dev_send_error(dev, AJP1_PE_FORMAT, hash4);
        dev_fail(dev, AJP1_PE_FORMAT);
        return AJP1_OK;
    }
    const uint8_t *pb = f;
    const uint8_t *hub_pub = f + AJP1_P256_POINT_LEN + AJP1_PAIR_RAND_LEN;
    uint8_t schema = hub_pub[AJP1_ED25519_PUB_LEN];
    uint8_t accepted = hub_pub[AJP1_ED25519_PUB_LEN + 1];
    const uint8_t *sig = f + PAIR_M2_FIELDS;

    /* 追加 LP(M2头||0x02||字段) 完成 transcript（L2 无 M2b） */
    if (!pair_lp_append(dev->transcript, &dev->transcript_len,
                        AJP1_TRANSCRIPT_MAX, frame,
                        AJP1_HDR_LEN + 1 + PAIR_M2_FIELDS) ||
        !ajp1_sha256(dev->transcript, dev->transcript_len,
                     dev->transcript_hash)) {
        dev_fail(dev, AJP1_PE_INTERNAL);
        return AJP1_OK;
    }
    (void)len;
    uint8_t hash4[4];
    memcpy(hash4, dev->transcript_hash, 4);

    /* accepted_level 必须等于声明级别（§7.4 第 2 步），
     * 不一致中止——握手中途不得切换套件/降级。 */
    if (accepted != AJP1_PAIR_LEVEL_L2) {
        dev_send_error(dev, AJP1_PE_LEVEL_REJECTED, hash4);
        dev_fail(dev, AJP1_PE_LEVEL_REJECTED);
        return AJP1_OK;
    }
    if (schema == 0) {
        dev_send_error(dev, AJP1_PE_VERSION, hash4);
        dev_fail(dev, AJP1_PE_VERSION);
        return AJP1_OK;
    }
    /* 音箱签名输入 = transcript-so-far 哈希（L2 即 TH） */
    if (!ajp1_ed25519_verify(hub_pub, dev->transcript_hash, 32, sig)) {
        dev_send_error(dev, 0x0B, hash4); /* 认证失败（§9 全局表） */
        dev_fail(dev, 0x0B);
        return AJP1_OK;
    }
    if (!ajp1_spake2p_finish(&dev->spake, pb, dev->cfg.dev_mac,
                             dev->hub_node_id, dev->shared) ||
        !ajp1_pair_derive_keys(dev->shared, dev->transcript_hash,
                               dev->k_handshake, dev->fk_dev, dev->fk_hub)) {
        /* pB 点无效等：格式错误中止，不回错误帧亦可，
         * 此处回 0x0C 供对端日志（未认证，网关只中止）。 */
        dev_send_error(dev, AJP1_PE_FORMAT, hash4);
        dev_fail(dev, AJP1_PE_FORMAT);
        return AJP1_OK;
    }
    memcpy(dev->hub_pubkey, hub_pub, AJP1_ED25519_PUB_LEN);
    dev->neg_schema = schema < AJP1_PAIR_SCHEMA_VERSION
                          ? schema
                          : AJP1_PAIR_SCHEMA_VERSION;

    /* M3：Finished_dev，K_handshake 加密，boot=0 seq=0 dir=0 */
    uint8_t fin_dev[16];
    if (!ajp1_pair_finished(dev->fk_dev, dev->transcript_hash, fin_dev)) {
        dev_fail(dev, AJP1_PE_INTERNAL);
        return AJP1_OK;
    }
    uint8_t m3[AJP1_HDR_LEN + PAIR_M3_LEN + AJP1_TAG_LEN];
    struct ajp1_hdr m3_hdr;
    pair_hdr(&m3_hdr, dev_flags(dev), dev->cfg.dev_mac, 0, 0, PAIR_M3_LEN);
    size_t m3_len = ajp1_pair_finish_seal(dev->k_handshake, &m3_hdr,
                                          AJP1_PAIR_FINISH_DEV, fin_dev,
                                          sizeof(fin_dev), m3, sizeof(m3));
    ajp1_memzero(fin_dev, sizeof(fin_dev));
    if (m3_len == 0 ||
        !dev->cfg.send(dev->cfg.user, dev->cfg.dev_mac, m3, m3_len)) {
        dev_fail(dev, AJP1_PE_INTERNAL);
        return AJP1_OK;
    }
    dev->deadline_ms = now_ms + AJP1_PAIR_TIMEOUT_MS;
    dev->state = AJP1_PD_WAIT_M4;
    return AJP1_OK;
}

/* M4 处理：验 Finished_hub，取 home/node/epoch，算 DeviceKey。 */
static enum ajp1_err dev_rx_m4(struct ajp1_pair_dev *dev,
                               const uint8_t *frame, size_t len)
{
    uint8_t hash4[4];
    memcpy(hash4, dev->transcript_hash, 4);
    uint8_t pt[AJP1_HOME_ID_LEN + 6 + 2 + 16];
    uint8_t subtype = 0;
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    enum ajp1_err e = ajp1_pair_finish_open(dev->k_handshake, frame, len,
                                            &subtype, pt, sizeof(pt), &hdr);
    uint8_t expect[16];
    bool ok = e == AJP1_OK && hdr.len == PAIR_M4_LEN && hdr.boot == 0 &&
              hdr.seq == 1 && (hdr.flags & AJP1_FL_DOWN) &&
              ajp1_pair_finished(dev->fk_hub, dev->transcript_hash,
                                 expect) &&
              ajp1_ct_equal(pt + 24, expect, 16);
    ajp1_memzero(expect, sizeof(expect));
    if (!ok) {
        ajp1_memzero(pt, sizeof(pt));
        /* Finished_hub 不匹配/AEAD 失败：密码学验证过的失败。
         * 回 Pair_Error 0x02（网关已视配对完成、会忽略），
         * 本地 on_failed 报告。 */
        dev_send_error(dev, AJP1_PE_SPAKE_FAIL, hash4);
        dev_fail(dev, AJP1_PE_SPAKE_FAIL);
        return AJP1_OK;
    }

    struct ajp1_pair_result result;
    memset(&result, 0, sizeof(result));
    result.level = AJP1_PAIR_LEVEL_L2;
    memcpy(result.dev_mac, dev->cfg.dev_mac, 6);
    memcpy(result.home_id, pt, AJP1_HOME_ID_LEN);
    memcpy(result.dev_node_id, pt + 16, 6);
    result.key_epoch = (uint16_t)((pt[22] << 8) | pt[23]);
    memcpy(result.hub_node_id, dev->hub_node_id, 6);
    memcpy(result.hub_pubkey, dev->hub_pubkey, AJP1_ED25519_PUB_LEN);
    result.neg_schema = dev->neg_schema;
    ajp1_memzero(pt, sizeof(pt));
    if (!ajp1_pair_device_key(dev->shared, dev->transcript_hash,
                              result.dev_node_id, result.home_id,
                              result.device_key)) {
        ajp1_memzero(&result, sizeof(result));
        dev_fail(dev, AJP1_PE_INTERNAL);
        return AJP1_OK;
    }
    dev_clear_secrets(dev);
    dev->state = AJP1_PD_DONE;
    dev->stat_ok++;
    if (dev->cfg.on_paired)
        dev->cfg.on_paired(dev->cfg.user, &result);
    ajp1_memzero(&result, sizeof(result));
    return AJP1_OK;
}

enum ajp1_err ajp1_pair_dev_rx(struct ajp1_pair_dev *dev,
                               const uint8_t *frame, size_t len,
                               uint64_t now_ms)
{
    if (!dev || !frame || !dev->cfg.send)
        return AJP1_ERR_ARG;
    struct ajp1_hdr hdr;
    enum ajp1_err e = ajp1_frame_parse(frame, len, &hdr);
    if (e != AJP1_OK)
        return e;
    if (hdr.type != AJP1_FT_PAIR)
        return AJP1_ERR_TYPE;
    /* 配对期 peer_id 恒为本设备临时 MAC（§7.2），不符即串扰忽略 */
    if (memcmp(hdr.peer_id, dev->cfg.dev_mac, 6) != 0)
        return AJP1_OK;
    uint8_t subtype = frame[AJP1_HDR_LEN];

    if ((dev->state == AJP1_PD_WAIT_M2 || dev->state == AJP1_PD_WAIT_M4) &&
        now_ms >= dev->deadline_ms) {
        dev_fail(dev, AJP1_PE_INTERNAL); /* 超时，见 tick 注释 */
        return AJP1_OK;
    }
    switch (subtype) {
    case AJP1_PAIR_M2:
        if (dev->state == AJP1_PD_WAIT_M2)
            return dev_rx_m2(dev, &hdr, frame, len, now_ms);
        return AJP1_OK;
    case AJP1_PAIR_FINISH_HUB:
        if (dev->state == AJP1_PD_WAIT_M4)
            return dev_rx_m4(dev, frame, len);
        return AJP1_OK;
    case AJP1_PAIR_ERROR:
        /* 未认证错误只终止当次握手。载荷哈希只在能匹配时
         * 校验、不匹配也不计数（§7.2）——此处不校验，
         * 直接中止并把错误码报给应用。 */
        if (dev->state == AJP1_PD_WAIT_M2 ||
            dev->state == AJP1_PD_WAIT_M4) {
            uint8_t code = hdr.len >= 2 ? frame[AJP1_HDR_LEN + 1]
                                        : AJP1_PE_INTERNAL;
            dev_fail(dev, code);
        }
        return AJP1_OK;
    default:
        return AJP1_OK; /* M1/M1b/M2b/M3 方向不对，忽略 */
    }
}

void ajp1_pair_dev_tick(struct ajp1_pair_dev *dev, uint64_t now_ms)
{
    if (!dev)
        return;
    if ((dev->state == AJP1_PD_WAIT_M2 || dev->state == AJP1_PD_WAIT_M4) &&
        now_ms >= dev->deadline_ms) {
        /* 握手超时中止。线级错误码表无超时码，on_failed 以
         * 0x06（内部错误）报告——实现选择，见报告疑问。 */
        dev_fail(dev, AJP1_PE_INTERNAL);
    }
}
