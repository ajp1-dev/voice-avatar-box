/*
 * AJP1 网关调度实现（线级 v0.4 §5/§6/§8/§9/§10 + 设计 §3）：
 * 收帧分发、ACK 发送、配对接线（allocate/audit/on_paired）。
 * Data/Probe/Discover 上行在 ajp1_gateway_data.c，信标/命令
 * 下行/tick/吊销在 ajp1_gateway_cmd.c。
 *
 * 收帧顺序写死：frame_parse -> 按 type 分发；Data/Probe 为
 * peer_id 查表（未知不碰 AES）-> AEAD 解密 -> boot 基线判定
 * （只认已认证帧）-> 重放窗口 -> CBOR 校验 -> 事件出口 -> ACK。
 */
#include "ajp1_gateway.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_gateway_internal.h"
#include "ajp1_keys.h"
#include "ajp1_replay.h"

/* ACK delivery_status（§9） */
#define ACK_RECEIVED 0u
#define ACK_STORED   1u
#define ACK_REJECTED 2u
#define ERR_BOOT_ROLLBACK 0x08u

#define ROLLBACK_NOTIFY_INTERVAL_MS (5u * 60u * 1000u)
#define ROLLBACK_GEN32_INTERVAL_MS  (60u * 60u * 1000u)
#define NEVER_MS UINT64_MAX

/* ---------------- 共享小工具（internal 头声明） ---------------- */

void ajp1_gw_session_ctx_epoch(struct ajp1_gateway *gw,
                               const struct ajp1_device_record *rec,
                               uint16_t key_epoch,
                               struct ajp1_session_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->device_key, rec->device_key, AJP1_DEVICE_KEY_LEN);
    memcpy(ctx->home_id, gw->registry->home_id, AJP1_HOME_ID_LEN);
    memcpy(ctx->hub_node, gw->cfg.hub_node_id, 6);
    memcpy(ctx->dev_node, rec->node_id, 6);
    ctx->key_epoch = key_epoch;
}

void ajp1_gw_session_ctx(struct ajp1_gateway *gw,
                         const struct ajp1_device_record *rec,
                         struct ajp1_session_ctx *ctx)
{
    ajp1_gw_session_ctx_epoch(gw, rec, rec->key_epoch, ctx);
}

bool ajp1_gw_persist_now(struct ajp1_gateway *gw)
{
    return gw->cfg.persist_registry_now &&
           gw->cfg.persist_registry_now(gw->cfg.user);
}

bool ajp1_gw_next_down_seq_ex(struct ajp1_gateway *gw,
                              struct ajp1_device_record *rec,
                              bool allow_freeze_bypass,
                              uint32_t *seq_out, bool *wrap_flag_out)
{
    struct ajp1_send_check chk = ajp1_wrap_sender_check(
        rec->epoch_start_available, rec->epoch_start_hub_counter,
        gw->cfg.hub_boot_counter);
    if (!chk.allowed)
        return false; /* 禁发（§4.1 自检），不消耗 seq */
    uint16_t hub_boot = (uint16_t)gw->cfg.hub_boot_counter;
    if (rec->down_boot != hub_boot) {
        rec->down_boot = hub_boot;
        rec->down_seq = 0; /* 新 hub_boot 世代 seq 归零（§4.2） */
        rec->epoch_start_down_seq = 0;
        rec->down_seq_exhausted = false;
    }
    if (rec->down_seq_exhausted)
        return false; /* seq 空间耗尽，待 hub 重启（correlation
                         跨 Rekey 不重置，§4.2，不得回绕复用） */
    /* 冻结线（§4.2）：本 epoch 内下行帧数到线停发旧 epoch
     * 一切加密帧；Rekey 请求是唯一例外（逃生通道）。 */
    if (!allow_freeze_bypass &&
        (uint32_t)(rec->down_seq - rec->epoch_start_down_seq) >=
            AJP1_SEQ_FREEZE)
        return false;
    *seq_out = rec->down_seq;
    if (rec->down_seq == 0xFFFFFFFFu)
        rec->down_seq_exhausted = true; /* 末号已分配，不回绕 */
    else
        rec->down_seq++;
    *wrap_flag_out = chk.wrap_flag;
    return true;
}

bool ajp1_gw_next_down_seq(struct ajp1_gateway *gw,
                           struct ajp1_device_record *rec,
                           uint32_t *seq_out, bool *wrap_flag_out)
{
    return ajp1_gw_next_down_seq_ex(gw, rec, false, seq_out,
                                    wrap_flag_out);
}

bool ajp1_gw_mac_usable(const uint8_t mac[6])
{
    static const uint8_t zero[6] = {0};
    static const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    return memcmp(mac, zero, 6) != 0 && memcmp(mac, ff, 6) != 0;
}

bool ajp1_gw_send_ack(struct ajp1_gateway *gw,
                      struct ajp1_device_record *rec,
                      const uint8_t dest_mac[6],
                      const uint8_t *via_relay_node,
                      uint32_t ack_seq, uint16_t ack_boot,
                      uint8_t status, uint8_t error_code,
                      uint8_t new_channel, uint8_t level,
                      uint64_t now_ms, bool allow_rekey_piggyback)
{
    uint32_t seq;
    bool wrap;
    if (!ajp1_gw_next_down_seq(gw, rec, &seq, &wrap)) {
        gw->stat.tx_blocked++; /* WRAP 自检禁发（§4.1） */
        return false;
    }
    /* Class B 路径（§8.6 第 5 条）：待换钥时 ACK 捎带 0x45
     * 请求（节流在 piggyback 内）；pending_cmd 内部 level 与
     * ACK 帧头 level 独立（§9）。 */
    uint8_t pending[AJP1_REKEY_REQ_CBOR_LEN];
    size_t pending_len = 0;
    if (allow_rekey_piggyback)
        pending_len = ajp1_gw_rekey_piggyback(gw, rec, now_ms,
                                               pending);
    uint8_t pt[12 + AJP1_REKEY_REQ_CBOR_LEN];
    pt[0] = (uint8_t)(ack_seq >> 24);
    pt[1] = (uint8_t)(ack_seq >> 16);
    pt[2] = (uint8_t)(ack_seq >> 8);
    pt[3] = (uint8_t)ack_seq;
    pt[4] = (uint8_t)(ack_boot >> 8);
    pt[5] = (uint8_t)ack_boot;
    pt[6] = status;
    pt[7] = error_code;
    pt[8] = (uint8_t)(rec->key_epoch >> 8);
    pt[9] = (uint8_t)rec->key_epoch;
    pt[10] = new_channel;
    pt[11] = (uint8_t)pending_len; /* pending_cmd_len（§9） */
    if (pending_len > 0)
        memcpy(pt + 12, pending, pending_len);
    struct ajp1_session_ctx ctx;
    ajp1_gw_session_ctx(gw, rec, &ctx);
    uint8_t key[AJP1_AES_KEY_LEN];
    uint16_t hub_boot = (uint16_t)gw->cfg.hub_boot_counter;
    if (!ajp1_session_key(&ctx, AJP1_DIR_DOWN, hub_boot, key))
        return false;
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_ACK;
    /* 经中继投递的内层 ACK 置 bit6（§11.2）；直连/中继切换
     * 重发必须分配新 hub_seq——本函数每次都新分配，天然满足 */
    hdr.flags = (uint8_t)(((level & 3u) << 1) | AJP1_FL_DOWN |
                          (wrap ? AJP1_FL_WRAP : 0) |
                          (via_relay_node ? AJP1_FL_RELAYED : 0));
    hdr.ttl = 1;
    memcpy(hdr.peer_id, rec->node_id, 6);
    hdr.boot = hub_boot;
    hdr.seq = seq;
    hdr.len = (uint16_t)(12 + pending_len);
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_frame_seal(key, &hdr, pt, 12 + pending_len,
                               frame, sizeof(frame));
    ajp1_memzero(key, sizeof(key));
    ajp1_memzero(&ctx, sizeof(ctx));
    if (n == 0 || !gw->cfg.send)
        return false;
    if (via_relay_node) {
        if (!ajp1_gw_relay_deliver(gw, via_relay_node, frame, n, level))
            return false;
    } else if (!gw->cfg.send(gw->cfg.user, dest_mac, frame, n)) {
        return false;
    }
    gw->stat.tx_ack++;
    if (pending_len > 0)
        ajp1_gw_rekey_piggyback_sent(gw, rec, seq, now_ms);
    return true;
}

/* §4.1 试解限流槽（与 0x08 通知限流共用 rollback_limit） */
bool ajp1_gw_trial_allowed(struct ajp1_gateway *gw,
                           const uint8_t node_id[6], uint64_t now_ms)
{
    size_t slot = AJP1_REGISTRY_MAX_DEVICES;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        if (gw->rollback_limit[i].used &&
            memcmp(gw->rollback_limit[i].node_id, node_id, 6) == 0) {
            slot = i;
            break;
        }
        if (!gw->rollback_limit[i].used &&
            slot == AJP1_REGISTRY_MAX_DEVICES)
            slot = i;
    }
    if (slot == AJP1_REGISTRY_MAX_DEVICES)
        return false; /* 槽满（设备数上限内不可达），fail-closed */
    if (!gw->rollback_limit[slot].used) {
        gw->rollback_limit[slot].used = true;
        memcpy(gw->rollback_limit[slot].node_id, node_id, 6);
        gw->rollback_limit[slot].last_notify_ms = NEVER_MS;
        gw->rollback_limit[slot].last_gen32_ms = NEVER_MS;
        gw->rollback_limit[slot].last_trial_ms = NEVER_MS;
    }
    uint64_t last = gw->rollback_limit[slot].last_trial_ms;
    if (last != NEVER_MS && now_ms >= last && now_ms - last < 10000u)
        return false;
    gw->rollback_limit[slot].last_trial_ms = now_ms;
    return true;
}

void ajp1_gw_emit_gen(struct ajp1_gateway *gw, uint8_t event,
                      const uint8_t node_id[6], uint16_t observed_boot,
                      uint8_t level, bool locked, uint32_t lock_ms)
{
    if (!gw->cfg.on_gen_event)
        return;
    struct ajp1_gateway_gen_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.event = event;
    memcpy(ev.node_id, node_id, 6);
    ev.observed_boot = observed_boot;
    ev.level = level;
    ev.locked = locked;
    ev.lock_ms = lock_ms;
    gw->cfg.on_gen_event(gw->cfg.user, &ev);
}

void ajp1_gw_dirty(struct ajp1_gateway *gw)
{
    if (gw->cfg.on_registry_dirty)
        gw->cfg.on_registry_dirty(gw->cfg.user);
}

/* ---------------- 配对接线（pair cfg 回调，user=gw） ---------------- */

static bool gw_pair_allocate(void *user, const uint8_t dev_mac[6],
                             uint8_t dev_node_id[6], uint16_t *key_epoch,
                             uint8_t home_id[AJP1_HOME_ID_LEN])
{
    struct ajp1_gateway *gw = user;
    struct ajp1_registry *reg = gw->registry;
    /* 同 MAC 重配对：node_id 永不改变（§2.2），epoch 递增。 */
    struct ajp1_device_record *existing =
        ajp1_registry_find_mac(reg, dev_mac);
    if (existing) {
        if (existing->key_epoch == 0xFFFFu)
            return false; /* epoch 耗尽，须恢复出厂重配（§4.1） */
        memcpy(dev_node_id, existing->node_id, 6);
        *key_epoch = (uint16_t)(existing->key_epoch + 1u);
    } else {
        if (ajp1_registry_count(reg) >= AJP1_REGISTRY_MAX_DEVICES)
            return false; /* 表满在发 M4 前拒绝，不留半截配对 */
        if (!ajp1_registry_allocate_node_id(reg, gw->cfg.hub_node_id,
                                            dev_mac, dev_node_id))
            return false;
        *key_epoch = 0;
    }
    if (!reg->home_id_set) {
        /* 首次建家随机生成 128 位 home_id，不得由 MAC 派生。 */
        if (!gw->cfg.rand ||
            !gw->cfg.rand(gw->cfg.user, reg->home_id, AJP1_HOME_ID_LEN))
            return false;
        reg->home_id_set = true;
    }
    memcpy(home_id, reg->home_id, AJP1_HOME_ID_LEN);
    return true;
}

static void gw_pair_audit(void *user, const uint8_t dev_mac[6],
                          uint8_t level, bool locked, uint32_t lock_ms)
{
    struct ajp1_gateway *gw = user;
    /* 事件 31 = pair_attempt_blocked，锁定与解除都上送（§7.2
     * 第 4 条）；level 带配对级别。 */
    ajp1_gw_emit_gen(gw, 31, dev_mac, 0, level, locked, lock_ms);
}

static void gw_pair_on_paired(void *user,
                              const struct ajp1_pair_result *result)
{
    struct ajp1_gateway *gw = user;
    struct ajp1_registry *reg = gw->registry;
    struct ajp1_device_record rec;
    memset(&rec, 0, sizeof(rec));
    /* 重配对保留房间/能力/类型（配对结果不带这三项，能力由
     * Discover/首条 Data 的 cap map 更新）。 */
    struct ajp1_device_record *old =
        ajp1_registry_find(reg, result->dev_node_id);
    rec.room = old ? old->room : 4; /* 默认"其他" */
    if (old) {
        rec.caps = old->caps;
        rec.device_type = old->device_type;
        rec.route_valid = old->route_valid;
        memcpy(rec.route_relay_node, old->route_relay_node, 6);
    }
    rec.used = true;
    memcpy(rec.node_id, result->dev_node_id, 6);
    memcpy(rec.mac, result->dev_mac, 6);
    memcpy(rec.device_key, result->device_key, 32);
    rec.key_epoch = result->key_epoch;
    rec.neg_schema = result->neg_schema;
    rec.pair_level = result->level;
    /* 新 epoch：重放窗口/boot 基线/down_seq 全部重置（§4.1/§4.3） */
    ajp1_replay_reset(&rec.replay_up, 0);
    memset(&rec.baseline_up, 0, sizeof(rec.baseline_up));
    rec.down_seq = 0;
    rec.down_boot = (uint16_t)gw->cfg.hub_boot_counter;
    rec.epoch_start_hub_counter = gw->cfg.hub_boot_counter;
    rec.epoch_start_available = true;
    rec.online = true;
    if (!reg->home_id_set) {
        memcpy(reg->home_id, result->home_id, AJP1_HOME_ID_LEN);
        reg->home_id_set = true;
    }
    struct ajp1_device_record *stored = ajp1_registry_upsert(reg, &rec);
    ajp1_memzero(&rec, sizeof(rec));
    if (stored)
        ajp1_gw_dirty(gw);
    /* upsert 失败仅当表满，allocate 已预检，正常不可达。 */
}

/* pair cfg 单 user=gw；平台 send/rand 期望 cfg.user，经包装转发。 */
static bool gw_pair_send(void *user, const uint8_t mac[6],
                         const uint8_t *frame, size_t len)
{
    struct ajp1_gateway *gw = user;
    return gw->cfg.send && gw->cfg.send(gw->cfg.user, mac, frame, len);
}

static bool gw_pair_rand(void *user, uint8_t *out, size_t len)
{
    struct ajp1_gateway *gw = user;
    return gw->cfg.rand && gw->cfg.rand(gw->cfg.user, out, len);
}

void ajp1_gateway_init(struct ajp1_gateway *gw,
                       const struct ajp1_gateway_cfg *cfg,
                       struct ajp1_registry *registry)
{
    memset(gw, 0, sizeof(*gw));
    gw->cfg = *cfg;
    gw->registry = registry;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        gw->rollback_limit[i].last_notify_ms = NEVER_MS;
        gw->rollback_limit[i].last_gen32_ms = NEVER_MS;
        gw->rollback_limit[i].last_trial_ms = NEVER_MS;
    }
    struct ajp1_pair_hub_cfg pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    memcpy(pcfg.hub_node_id, cfg->hub_node_id, 6);
    memcpy(pcfg.hub_mac, cfg->hub_mac, 6);
    memcpy(pcfg.hub_ed_priv, cfg->hub_ed_priv, 32);
    pcfg.hub_boot = (uint16_t)cfg->hub_boot_counter;
    pcfg.allowed_levels = AJP1_PAIR_ALLOW_DEFAULT;
    pcfg.send = gw_pair_send;
    pcfg.rand = gw_pair_rand;
    pcfg.user = gw;
    pcfg.allocate = gw_pair_allocate;
    pcfg.audit = gw_pair_audit;
    pcfg.on_paired = gw_pair_on_paired;
    ajp1_pair_hub_init(&gw->pair, &pcfg);
}

/* ---------------- 上行认证公共段（Data/Probe） ---------------- */

void ajp1_gateway_rx(struct ajp1_gateway *gw, const uint8_t *frame,
                     size_t len, const uint8_t src_mac[6], uint64_t now_ms)
{
    if (!gw || !frame)
        return;
    static const uint8_t zero_mac[6] = {0};
    if (!src_mac)
        src_mac = zero_mac;
    gw->stat.rx_total++;
    struct ajp1_hdr hdr;
    if (ajp1_frame_parse(frame, len, &hdr) != AJP1_OK) {
        gw->stat.rx_bad_frame++;
        return;
    }
    switch (hdr.type) {
    case AJP1_FT_DATA:
        if (hdr.flags & AJP1_FL_DOWN) {
            gw->stat.rx_bad_frame++; /* 下行 Data 不该从空口进来 */
            return;
        }
        ajp1_gw_rx_data(gw, frame, len, &hdr, src_mac, NULL, now_ms);
        break;
    case AJP1_FT_PROBE:
        ajp1_gw_rx_probe(gw, frame, len, &hdr, src_mac, NULL, now_ms);
        break;
    case AJP1_FT_DISCOVER:
        ajp1_gw_rx_discover(gw, frame, &hdr);
        break;
    case AJP1_FT_PAIR:
        (void)ajp1_pair_hub_rx(&gw->pair, frame, len, now_ms);
        /* 全局限速计数镜像进 gateway stat（hub/status 上报） */
        gw->stat.pair_rate_limited = gw->pair.stat_rate_limited;
        gw->stat.pair_busy_dropped = gw->pair.stat_busy_dropped;
        gw->stat.pair_budget_dropped = gw->pair.stat_budget_dropped;
        gw->stat.pair_abort_limited = gw->pair.stat_abort_limited;
        gw->stat.pair_priority_admitted =
            gw->pair.stat_priority_admitted;
        break;
    case AJP1_FT_RELAY:
        ajp1_gw_rx_relay(gw, frame, len, &hdr, src_mac, now_ms);
        break;
    default: /* Beacon/ACK 上行方向错误 */
        gw->stat.rx_bad_frame++;
        break;
    }
}
