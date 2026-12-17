/*
 * AJP1 配对网关侧状态机（线级 v0.4 §7）：L2 SPAKE2+ 四步握手。
 *
 * 安全边界（§7.2 Pair_Error 四条 + DoS 边界）：只有密码学
 * 验证过的失败计入退避（M3 AEAD 打开失败/Finished 不匹配，
 * 错码落在这里）；未认证 Pair_Error 只终止当次握手、不计
 * 退避不落盘，同 (MAC,level) 10 分钟内中止超 5 次后新 M1
 * 延迟响应 60 秒（静默、不产生锁定事件）。退避按
 * (MAC,level)：连续失败前 2 次只计数，第 3 次起锁定
 * 1/5/15/30/60 分钟自动释放，永不永久锁；锁定期新 M1 拒
 * 0x05 不计数；锁定/解除经 audit（事件 31）。级别策略、
 * 窗口关闭、格式、点校验失败均不计数。
 *
 * 窗口语义：窗内可连配多台（成功不关窗）；到期只拒新 M1，
 * 不打断进行中握手（30 秒单步超时回收并发槽）；手动关窗
 * 立即中止握手并清零短码与临时材料。
 *
 * 全局限速（ajp1_pair_ratelimit.c）：M1 廉价检查通过后、
 * 密码学前过准入闸门（令牌桶+窗口预算+并发槽+优先道），
 * 超限静默丢弃。同 MAC 重发 M1 不预清旧握手——未认证帧
 * 不该能杀握手，新 M1 准入后才替换，拒准入时旧握手保留。
 */
#include "ajp1_pair_internal.h"

void ajp1_pair_hub_init(struct ajp1_pair_hub *hub,
                        const struct ajp1_pair_hub_cfg *cfg)
{
    memset(hub, 0, sizeof(*hub));
    if (cfg)
        hub->cfg = *cfg;
    hub->state = AJP1_PH_IDLE;
}

bool ajp1_pair_hub_open_window(struct ajp1_pair_hub *hub,
                               const char code[AJP1_PAIR_CODE_LEN],
                               uint64_t now_ms, uint32_t window_ms)
{
    if (!hub || !code || !pair_code_valid(code) || window_ms == 0)
        return false;
    if (window_ms > AJP1_PAIR_WINDOW_MAX_MS)
        window_ms = AJP1_PAIR_WINDOW_MAX_MS; /* §7.1 窗口 ≤5 分钟 */
    memcpy(hub->code, code, AJP1_PAIR_CODE_LEN);
    hub->code_set = true;
    hub->window_open = true;
    hub->window_deadline_ms = now_ms + window_ms;
    pair_rl_window_open(hub); /* 单窗口握手预算重置 */
    return true;
}

/* 清零当前握手的全部临时密钥材料（§7.4 第 6 步）并回 IDLE。 */
static void hub_clear_handshake(struct ajp1_pair_hub *hub)
{
    ajp1_memzero(&hub->spake, sizeof(hub->spake));
    ajp1_memzero(hub->shared, sizeof(hub->shared));
    ajp1_memzero(hub->k_handshake, sizeof(hub->k_handshake));
    ajp1_memzero(hub->fk_dev, sizeof(hub->fk_dev));
    ajp1_memzero(hub->fk_hub, sizeof(hub->fk_hub));
    ajp1_memzero(hub->transcript, sizeof(hub->transcript));
    ajp1_memzero(hub->transcript_hash, sizeof(hub->transcript_hash));
    ajp1_memzero(hub->m1_hash4, sizeof(hub->m1_hash4));
    hub->transcript_len = 0;
    hub->state = AJP1_PH_IDLE;
}

void ajp1_pair_hub_close_window(struct ajp1_pair_hub *hub)
{
    if (!hub)
        return;
    /* 立即清临时状态（短码+握手材料）；抗滥用状态保留，
     * 关窗重开不能洗掉退避/限速记录。 */
    hub->window_open = false;
    hub->code_set = false;
    ajp1_memzero(hub->code, sizeof(hub->code));
    if (hub->state != AJP1_PH_IDLE)
        hub_clear_handshake(hub);
}

/* ---------------- M1 处理 ---------------- */

static void hub_send_error(struct ajp1_pair_hub *hub, const uint8_t mac[6],
                           uint8_t error_code, const uint8_t hash4[4])
{
    pair_send_error(hub->cfg.send, hub->cfg.user, mac, AJP1_FL_DOWN,
                    hub->cfg.hub_boot, error_code, hash4);
}

static enum ajp1_err hub_rx_m1(struct ajp1_pair_hub *hub,
                               const struct ajp1_hdr *hdr,
                               const uint8_t *frame, size_t len,
                               uint64_t now_ms, bool slot_busy_other)
{
    const uint8_t *payload = frame + AJP1_HDR_LEN;
    /* M1 阶段 transcript 尚不存在：错误载荷哈希用
     * SHA256(M1 payload)[:4]（§7.2 哈希规则）。 */
    uint8_t hash[32];
    ajp1_sha256(payload, hdr->len, hash);
    const uint8_t *hash4 = hash;

    /* 窗口检查（含到期惰性关闭） */
    if (hub->window_open && now_ms >= hub->window_deadline_ms)
        ajp1_pair_hub_close_window(hub);
    if (!hub->window_open || !hub->code_set) {
        hub_send_error(hub, hdr->peer_id, AJP1_PE_WINDOW_CLOSED, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }

    /* 格式与声明级别：载荷尾字节为 level，长度决定套件形态 */
    uint8_t level = 0;
    if (hdr->seq != 0 || (hdr->flags & AJP1_FL_DOWN)) {
        hub_send_error(hub, hdr->peer_id, AJP1_PE_FORMAT, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    if (hdr->len == PAIR_M1_L2_LEN && payload[PAIR_M1_L2_LEN - 1] == 2)
        level = AJP1_PAIR_LEVEL_L2;
    else if (hdr->len == PAIR_M1_L13_LEN &&
             (payload[PAIR_M1_L13_LEN - 1] == 1 ||
              payload[PAIR_M1_L13_LEN - 1] == 3))
        level = payload[PAIR_M1_L13_LEN - 1];
    else {
        hub_send_error(hub, hdr->peer_id, AJP1_PE_FORMAT, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }

    /* 退避锁定 / 未认证延迟（只查不建条目） */
    struct ajp1_pair_backoff_entry *e =
        pair_backoff_find(hub, hdr->peer_id, level);
    if (e && e->locked_until_ms > now_ms) {
        hub_send_error(hub, hdr->peer_id, AJP1_PE_RATE_LIMITED, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    if (e && e->delay_until_ms > now_ms)
        return AJP1_OK; /* 延迟响应：静默丢弃，到期后正常处理 */

    /* 最低级别策略（§7.1）：不在掩码内一律 0x0F，不计数 */
    if (!(hub->cfg.allowed_levels & AJP1_PAIR_ALLOW(level))) {
        hub_send_error(hub, hdr->peer_id, AJP1_PE_LEVEL_REJECTED, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    if (level == AJP1_PAIR_LEVEL_L1) {
        /* 本期 L1 证书验证未实现（③b 范围）：策略允许也以
         * 0x01 拒绝。注意不计退避——这不是验证过的失败，
         * 计数会把合法 L1 设备锁在门外。 */
        hub_send_error(hub, hdr->peer_id, AJP1_PE_CERT_INVALID, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    if (level == AJP1_PAIR_LEVEL_L3) {
        /* L3 实验级本期不实现；策略显式放行时以内部错误拒绝
         * （不是策略拒绝，故不用 0x0F），同样不计数。 */
        hub_send_error(hub, hdr->peer_id, AJP1_PE_INTERNAL, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    if (!hub->cfg.allocate) {
        hub_send_error(hub, hdr->peer_id, AJP1_PE_INTERNAL, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }

    /* 全局准入闸门：廉价检查已过，此后是昂贵密码学。
     * 超限静默丢弃；旧握手准入后才清（重启/抢占）。 */
    if (pair_rl_admit(hub, hdr->peer_id, now_ms, slot_busy_other) ==
        PAIR_ADMIT_DENY)
        return AJP1_OK;
    if (hub->state == AJP1_PH_WAIT_M3)
        hub_clear_handshake(hub);

    /* L2：pA 群成员检查。点无效是格式问题，不计退避。 */
    const uint8_t *pa = payload + 1;
    if (!ajp1_p256_point_valid(pa)) {
        hub_send_error(hub, hdr->peer_id, AJP1_PE_FORMAT, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }

    /* verifier 侧由操作者输入的短码当场派生 (w0,w1)，不落盘
     * （§7.4 第 1 步）；用后随 spake ctx 一并清零。 */
    uint8_t w0[32], w1[32], scalar[32], hub_rand[AJP1_PAIR_RAND_LEN];
    bool ok = ajp1_spake2p_w0w1(hub->code, hdr->peer_id,
                                hub->cfg.hub_node_id, w0, w1) &&
              pair_scalar(hub->cfg.fixed_scalar, hub->cfg.rand,
                          hub->cfg.user, scalar) &&
              pair_random(hub->cfg.fixed_rand, hub->cfg.rand,
                          hub->cfg.user, hub_rand, sizeof(hub_rand)) &&
              ajp1_spake2p_start(&hub->spake, false, w0, w1, scalar);
    ajp1_memzero(w0, sizeof(w0));
    ajp1_memzero(w1, sizeof(w1));
    ajp1_memzero(scalar, sizeof(scalar));
    if (!ok) {
        hub_clear_handshake(hub);
        hub_send_error(hub, hdr->peer_id, AJP1_PE_INTERNAL, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }

    /* M2 字段：pB || hub_rand || hub_pubkey || schema || accepted */
    uint8_t m2[AJP1_HDR_LEN + PAIR_M2_LEN];
    struct ajp1_hdr m2_hdr;
    pair_hdr(&m2_hdr, AJP1_FL_DOWN, hdr->peer_id, hub->cfg.hub_boot, 0,
             PAIR_M2_LEN);
    ajp1_hdr_encode(&m2_hdr, m2);
    uint8_t *f = m2 + AJP1_HDR_LEN;
    *f++ = AJP1_PAIR_M2;
    memcpy(f, hub->spake.share, AJP1_P256_POINT_LEN);
    f += AJP1_P256_POINT_LEN;
    memcpy(f, hub_rand, AJP1_PAIR_RAND_LEN);
    f += AJP1_PAIR_RAND_LEN;
    if (!ajp1_ed25519_pubkey(hub->cfg.hub_ed_priv, f)) {
        hub_clear_handshake(hub);
        hub_send_error(hub, hdr->peer_id, AJP1_PE_INTERNAL, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    f += AJP1_ED25519_PUB_LEN;
    *f++ = AJP1_PAIR_SCHEMA_VERSION;
    *f++ = AJP1_PAIR_LEVEL_L2; /* accepted_level 必须等于声明级别 */

    /* transcript = PREFIX || LP(M1 整帧) || LP(M2头||0x02||字段)。
     * L2 无 M1b/M2b，transcript-so-far 即完整 transcript，
     * M2 签名输入 = SHA256(transcript) = TH（§7.4 第 2 步）。 */
    pair_prefix(hub->transcript, level, hdr->peer_id, hub->cfg.hub_node_id);
    hub->transcript_len = PAIR_PREFIX_LEN;
    ok = pair_lp_append(hub->transcript, &hub->transcript_len,
                        AJP1_TRANSCRIPT_MAX, frame, len) &&
         pair_lp_append(hub->transcript, &hub->transcript_len,
                        AJP1_TRANSCRIPT_MAX, m2,
                        AJP1_HDR_LEN + 1 + PAIR_M2_FIELDS) &&
         ajp1_sha256(hub->transcript, hub->transcript_len,
                     hub->transcript_hash) &&
         ajp1_ed25519_sign(hub->cfg.hub_ed_priv, hub->transcript_hash, 32,
                           f) &&
         ajp1_spake2p_finish(&hub->spake, pa, hdr->peer_id,
                             hub->cfg.hub_node_id, hub->shared) &&
         ajp1_pair_derive_keys(hub->shared, hub->transcript_hash,
                               hub->k_handshake, hub->fk_dev, hub->fk_hub);
    if (!ok) {
        hub_clear_handshake(hub);
        hub_send_error(hub, hdr->peer_id, AJP1_PE_INTERNAL, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }

    memcpy(hub->dev_mac, hdr->peer_id, 6);
    hub->level = level;
    memcpy(hub->m1_hash4, hash4, 4);
    hub->handshake_start_ms = now_ms;
    hub->deadline_ms = now_ms + AJP1_PAIR_TIMEOUT_MS;
    hub->state = AJP1_PH_WAIT_M3;
    hub->stat_started++;
    if (!hub->cfg.send(hub->cfg.user, hub->dev_mac, m2, sizeof(m2))) {
        hub_clear_handshake(hub);
        hub->stat_fail_other++;
    }
    return AJP1_OK;
}

/* ---------------- M3 处理 ---------------- */

static enum ajp1_err hub_rx_m3(struct ajp1_pair_hub *hub,
                               const uint8_t *frame, size_t len,
                               uint64_t now_ms)
{
    /* 已建 transcript：错误载荷哈希 = TH[:4] */
    uint8_t mac[6];
    memcpy(mac, hub->dev_mac, 6);
    uint8_t hash4[4];
    memcpy(hash4, hub->transcript_hash, 4);

    uint8_t pt[16];
    uint8_t subtype = 0;
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr)); /* finish_open 失败时不写 hdr_out */
    enum ajp1_err e = ajp1_pair_finish_open(hub->k_handshake, frame, len,
                                            &subtype, pt, sizeof(pt),
                                            &hdr);
    uint8_t expect[16];
    bool fin_ok = e == AJP1_OK && hdr.len == PAIR_M3_LEN &&
                  hdr.boot == 0 && hdr.seq == 0 &&
                  !(hdr.flags & AJP1_FL_DOWN) &&
                  ajp1_pair_finished(hub->fk_dev, hub->transcript_hash,
                                     expect) &&
                  ajp1_ct_equal(pt, expect, 16);
    ajp1_memzero(expect, sizeof(expect));
    ajp1_memzero(pt, sizeof(pt));
    if (!fin_ok) {
        /* AEAD 打开失败或 Finished 不匹配 = 密码学验证过的
         * 失败（错码落在这里）：计退避 + 审计 + 0x02。
         * 例外：帧头 boot/seq/dir/len 形态不对的 M3 是格式
         * 问题（攻击者可伪造），不计数、回 0x0C。 */
        bool format_bad = hdr.len != PAIR_M3_LEN || hdr.boot != 0 ||
                          hdr.seq != 0 || (hdr.flags & AJP1_FL_DOWN);
        if (e == AJP1_OK && format_bad) {
            hub_clear_handshake(hub);
            hub_send_error(hub, mac, AJP1_PE_FORMAT, hash4);
            hub->stat_fail_other++;
        } else if (e == AJP1_ERR_CRYPTO || e == AJP1_OK) {
            /* e==OK 且形态对但 Finished 不符；e==CRYPTO 为 AEAD 失败。
             * AEAD 失败时 hdr 已解析（finish_open 先 parse 后解密），
             * 但形态字段不可信，一律按验证失败计数——真设备错码
             * 与伪造帧在此不可区分，退避正是为前者设的。 */
            pair_backoff_crypto_fail(hub, mac, hub->level, now_ms);
            hub_clear_handshake(hub);
            hub_send_error(hub, mac, AJP1_PE_SPAKE_FAIL, hash4);
        } else {
            hub_clear_handshake(hub);
            hub->stat_fail_other++;
        }
        return AJP1_OK;
    }

    /* M3 验证通过：分配 node_id/epoch/home，发 M4 */
    uint8_t dev_node[6], home_id[AJP1_HOME_ID_LEN];
    uint16_t epoch = 0;
    if (!hub->cfg.allocate(hub->cfg.user, mac, dev_node, &epoch, home_id)) {
        hub_clear_handshake(hub);
        hub_send_error(hub, mac, AJP1_PE_INTERNAL, hash4);
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    struct ajp1_pair_result result;
    memset(&result, 0, sizeof(result));
    result.level = hub->level;
    memcpy(result.dev_mac, mac, 6);
    memcpy(result.dev_node_id, dev_node, 6);
    memcpy(result.home_id, home_id, AJP1_HOME_ID_LEN);
    result.key_epoch = epoch;
    memcpy(result.hub_node_id, hub->cfg.hub_node_id, 6);
    /* 设备 schema 能力不在 M1 中传输，网关侧 neg_schema 只能
     * 填自身 schema；设备侧取 min 后持久化（§7.3，见报告疑问）。 */
    result.neg_schema = AJP1_PAIR_SCHEMA_VERSION;
    bool ok = ajp1_ed25519_pubkey(hub->cfg.hub_ed_priv, result.hub_pubkey) &&
              ajp1_pair_device_key(hub->shared, hub->transcript_hash,
                                   dev_node, home_id, result.device_key);
    uint8_t fin_hub[16];
    ok = ok && ajp1_pair_finished(hub->fk_hub, hub->transcript_hash,
                                  fin_hub);
    uint8_t m4_pt[AJP1_HOME_ID_LEN + 6 + 2 + 16];
    memcpy(m4_pt, home_id, AJP1_HOME_ID_LEN);
    memcpy(m4_pt + 16, dev_node, 6);
    m4_pt[22] = (uint8_t)(epoch >> 8);
    m4_pt[23] = (uint8_t)(epoch & 0xFFu);
    memcpy(m4_pt + 24, fin_hub, 16);
    ajp1_memzero(fin_hub, sizeof(fin_hub));

    uint8_t m4[AJP1_HDR_LEN + PAIR_M4_LEN + AJP1_TAG_LEN];
    struct ajp1_hdr m4_hdr;
    pair_hdr(&m4_hdr, AJP1_FL_DOWN, mac, 0, 1, PAIR_M4_LEN);
    size_t m4_len = ok ? ajp1_pair_finish_seal(hub->k_handshake, &m4_hdr,
                                               AJP1_PAIR_FINISH_HUB, m4_pt,
                                               sizeof(m4_pt), m4, sizeof(m4))
                       : 0;
    ajp1_memzero(m4_pt, sizeof(m4_pt));
    uint8_t level = hub->level;
    hub_clear_handshake(hub);
    if (m4_len == 0 ||
        !hub->cfg.send(hub->cfg.user, mac, m4, m4_len)) {
        /* M4 没发出去：设备不知道 node_id，本次不算配对成功。
         * allocate 已消费的分配由注册表侧负责回收/复用。 */
        ajp1_memzero(&result, sizeof(result));
        hub->stat_fail_other++;
        return AJP1_OK;
    }
    pair_backoff_success(hub, mac, level);
    hub->stat_ok++;
    if (hub->cfg.on_paired)
        hub->cfg.on_paired(hub->cfg.user, &result);
    ajp1_memzero(&result, sizeof(result));
    return AJP1_OK;
}

/* ---------------- 入口与 tick ---------------- */

enum ajp1_err ajp1_pair_hub_rx(struct ajp1_pair_hub *hub,
                               const uint8_t *frame, size_t len,
                               uint64_t now_ms)
{
    if (!hub || !frame || !hub->cfg.send)
        return AJP1_ERR_ARG;
    struct ajp1_hdr hdr;
    enum ajp1_err e = ajp1_frame_parse(frame, len, &hdr);
    if (e != AJP1_OK)
        return e;
    if (hdr.type != AJP1_FT_PAIR)
        return AJP1_ERR_TYPE;
    uint8_t subtype = frame[AJP1_HDR_LEN];

    switch (subtype) {
    case AJP1_PAIR_M1: {
        /* 并发上限 1：异 MAC 占槽时未获优先资格者廉价检查
         * 前静默丢弃并记录重试；获资格者进 hub_rx_m1。 */
        bool busy_other = hub->state == AJP1_PH_WAIT_M3 &&
                          memcmp(hdr.peer_id, hub->dev_mac, 6) != 0;
        if (busy_other &&
            !pair_rl_qualified(hub, hdr.peer_id, now_ms)) {
            (void)pair_rl_admit(hub, hdr.peer_id, now_ms, true);
            return AJP1_OK;
        }
        return hub_rx_m1(hub, &hdr, frame, len, now_ms, busy_other);
    }
    case AJP1_PAIR_FINISH_DEV:
        if (hub->state != AJP1_PH_WAIT_M3 ||
            memcmp(hdr.peer_id, hub->dev_mac, 6) != 0)
            return AJP1_OK; /* stray M3：忽略，不计数 */
        if (now_ms >= hub->deadline_ms) {
            hub_clear_handshake(hub);
            hub->stat_fail_other++;
            return AJP1_OK;
        }
        return hub_rx_m3(hub, frame, len, now_ms);
    case AJP1_PAIR_ERROR:
        /* 未认证 Pair_Error：只终止其对应的当次握手，不计
         * 退避、不审计；仅累计 DoS 延迟计数（§7.2）。全局
         * 中止速率超限时忽略该帧、握手继续（防洪泛杀合法
         * 握手，见 ajp1_pair_ratelimit.c）。 */
        if (hub->state == AJP1_PH_WAIT_M3 &&
            memcmp(hdr.peer_id, hub->dev_mac, 6) == 0 &&
            pair_rl_abort_admit(hub, now_ms)) {
            uint8_t mac[6], level = hub->level;
            memcpy(mac, hub->dev_mac, 6);
            hub_clear_handshake(hub);
            pair_unauth_abort(hub, mac, level, now_ms);
            hub->stat_fail_other++;
        }
        return AJP1_OK;
    default:
        /* M1b/M2/M2b/M4 方向不对或本期不处理：忽略 */
        return AJP1_OK;
    }
}

void ajp1_pair_hub_tick(struct ajp1_pair_hub *hub, uint64_t now_ms)
{
    if (!hub)
        return;
    if (hub->window_open && now_ms >= hub->window_deadline_ms) {
        /* 到期只关窗清码，不打断进行中的握手 */
        hub->window_open = false;
        hub->code_set = false;
        ajp1_memzero(hub->code, sizeof(hub->code));
    }
    if (hub->state == AJP1_PH_WAIT_M3 && now_ms >= hub->deadline_ms) {
        hub_clear_handshake(hub); /* 超时中止，清零临时材料 */
        hub->stat_fail_other++;
    }
}
