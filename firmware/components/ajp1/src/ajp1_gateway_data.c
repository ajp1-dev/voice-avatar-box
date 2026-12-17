/*
 * AJP1 网关上行处理（线级 v0.4 §6/§8/§10 + 设计 §3）：Data/Probe
 * 公共认证段（查表 -> §4.1 试解限流 -> AEAD -> boot 基线判定 ->
 * 重放窗口）、CBOR 校验与事件出口、0x08 回滚路径、Discover。
 * 收帧分发/配对接线在 ajp1_gateway.c，信标/命令在
 * ajp1_gateway_cmd.c。
 */
#include "ajp1_gateway.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_gateway_internal.h"
#include "ajp1_keys.h"
#include "ajp1_replay.h"

#define ACK_RECEIVED 0u
#define ACK_STORED   1u
#define ACK_REJECTED 2u
#define ERR_BOOT_ROLLBACK 0x08u

#define ROLLBACK_NOTIFY_INTERVAL_MS (5u * 60u * 1000u)
#define ROLLBACK_GEN32_INTERVAL_MS  (60u * 60u * 1000u)
#define NEVER_MS UINT64_MAX

/* 下行路由学习（§11.3）：内层帧认证成功（AEAD+重放窗口
 * 已过）才动路由——重放的旧内层帧在窗口处被拒，不会把
 * 路由劫持到攻击者选的中继。直连听到清除路由。 */
static void route_update(struct ajp1_device_record *rec,
                         const uint8_t *via_relay_node)
{
    if (via_relay_node) {
        rec->route_valid = true;
        memcpy(rec->route_relay_node, via_relay_node, 6);
    } else {
        rec->route_valid = false;
        memset(rec->route_relay_node, 0, 6);
    }
}


/* 0x08 路径（§4.1 boot 回滚触发性恢复）：定向通知 ACK REJECTED
 * 0x08 限流 1 条/5 分钟/设备，事件 32 限流 1 条/小时/设备带
 * observed_boot。不更新基线、不建窗口、不开配对窗口。 */
static void gw_rollback_path(struct ajp1_gateway *gw,
                             struct ajp1_device_record *rec,
                             const struct ajp1_hdr *hdr,
                             const uint8_t src_mac[6],
                             const uint8_t *via_relay_node,
                             uint64_t now_ms)
{
    gw->stat.rx_rollback++;
    /* 找/建限流槽 */
    size_t slot = AJP1_REGISTRY_MAX_DEVICES;
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        if (gw->rollback_limit[i].used &&
            memcmp(gw->rollback_limit[i].node_id, rec->node_id, 6) == 0) {
            slot = i;
            break;
        }
        if (!gw->rollback_limit[i].used && slot == AJP1_REGISTRY_MAX_DEVICES)
            slot = i;
    }
    if (slot == AJP1_REGISTRY_MAX_DEVICES)
        return; /* 槽满（设备数上限内不可达），静默丢弃 */
    if (!gw->rollback_limit[slot].used) {
        gw->rollback_limit[slot].used = true;
        memcpy(gw->rollback_limit[slot].node_id, rec->node_id, 6);
        gw->rollback_limit[slot].last_notify_ms = NEVER_MS;
        gw->rollback_limit[slot].last_gen32_ms = NEVER_MS;
        gw->rollback_limit[slot].last_trial_ms = NEVER_MS;
    }
    uint64_t last_notify = gw->rollback_limit[slot].last_notify_ms;
    if (last_notify == NEVER_MS ||
        (now_ms >= last_notify &&
         now_ms - last_notify >= ROLLBACK_NOTIFY_INTERVAL_MS)) {
        const uint8_t *dest = ajp1_gw_mac_usable(src_mac) ? src_mac : rec->mac;
        if (ajp1_gw_send_ack(gw, rec, dest, via_relay_node, hdr->seq,
                             hdr->boot, ACK_REJECTED, ERR_BOOT_ROLLBACK, 0,
                             (uint8_t)AJP1_FLAGS_LEVEL(hdr->flags),
                             now_ms, false)) {
            gw->rollback_limit[slot].last_notify_ms = now_ms;
            gw->stat.tx_notify08++;
        }
        /* 发送失败/WRAP 禁发不占限流，下一帧被拒时再试（§4.1） */
    }
    uint64_t last_gen = gw->rollback_limit[slot].last_gen32_ms;
    if (last_gen == NEVER_MS ||
        (now_ms >= last_gen &&
         now_ms - last_gen >= ROLLBACK_GEN32_INTERVAL_MS)) {
        gw->rollback_limit[slot].last_gen32_ms = now_ms;
        ajp1_gw_emit_gen(gw, 32, rec->node_id, hdr->boot,
                         (uint8_t)AJP1_FLAGS_LEVEL(hdr->flags),
                         false, 0);
    }
}

/*
 * Data/Probe 公共认证段：查表 -> 多 epoch 试解 -> boot 判定 ->
 * 重放窗口。试解顺序（§8.6 第 6 条）：待换钥期间新 epoch_new
 * -> 当前（旧）epoch -> 更旧保留 epoch；确认后当前 -> 旧保留。
 * 成功返回记录并填明文/命中 epoch/命中类别；失败已计数
 * （含 0x08 路径）返回 NULL。基线/窗口在 CBOR 校验前推进
 * （顺序写死，坏 CBOR 帧同样消耗重放槽位），调用方处理完
 * 后统一 ajp1_gw_dirty；0x45 回复落盘失败时由 pre_auth
 * 快照回滚窗口标记（见 ajp1_gateway_rekey.c）。
 */
enum gw_epoch_kind { GW_EPOCH_CUR, GW_EPOCH_PEND, GW_EPOCH_OLD };

static struct ajp1_device_record *gw_authenticate(
    struct ajp1_gateway *gw, const uint8_t *frame, size_t len,
    const struct ajp1_hdr *hdr, const uint8_t src_mac[6],
    const uint8_t *via_relay_node, uint64_t now_ms, uint8_t *pt_out,
    uint16_t *epoch_out, enum gw_epoch_kind *kind_out)
{
    struct ajp1_device_record *rec =
        ajp1_registry_find(gw->registry, hdr->peer_id);
    if (!rec) {
        gw->stat.rx_unknown_peer++; /* 查不到不碰 AES */
        return NULL;
    }
    /* §4.1 试解限流：boot 已倒退的帧先试解 AEAD 才判回滚，未认证
     * 输入不得无节制逼出 AES 运算——每设备 10 秒最多试解 1 次，
     * 窗口内直接丢弃（合法回滚设备下一帧仍可触发，通知限流另算）。 */
    if (rec->baseline_up.established &&
        hdr->boot < rec->baseline_up.last_boot &&
        !(hdr->flags & AJP1_FL_WRAP) &&
        !ajp1_gw_trial_allowed(gw, rec->node_id, now_ms)) {
        gw->stat.rx_rollback++;
        return NULL;
    }
    struct {
        uint16_t epoch;
        enum gw_epoch_kind kind;
        struct ajp1_replay_window *replay;
        struct ajp1_boot_baseline *baseline;
    } cand[3];
    size_t ncand = 0;
    if (rec->rekey.pending) {
        cand[ncand].epoch = rec->rekey.epoch_new;
        cand[ncand].kind = GW_EPOCH_PEND;
        cand[ncand].replay = &rec->rekey.pend_replay_up;
        cand[ncand].baseline = &rec->rekey.pend_baseline_up;
        ncand++;
    }
    cand[ncand].epoch = rec->key_epoch;
    cand[ncand].kind = GW_EPOCH_CUR;
    cand[ncand].replay = &rec->replay_up;
    cand[ncand].baseline = &rec->baseline_up;
    ncand++;
    if (rec->old_epoch_retained) {
        cand[ncand].epoch = rec->old_epoch;
        cand[ncand].kind = GW_EPOCH_OLD;
        cand[ncand].replay = &rec->old_replay_up;
        cand[ncand].baseline = &rec->old_baseline_up;
        ncand++;
    }
    for (size_t i = 0; i < ncand; i++) {
        struct ajp1_session_ctx ctx;
        ajp1_gw_session_ctx_epoch(gw, rec, cand[i].epoch, &ctx);
        uint8_t key[AJP1_AES_KEY_LEN];
        bool key_ok = ajp1_session_key(&ctx, AJP1_DIR_UP, hdr->boot,
                                       key);
        ajp1_memzero(&ctx, sizeof(ctx));
        struct ajp1_hdr opened;
        enum ajp1_err e = key_ok
            ? ajp1_frame_open(key, frame, len, pt_out,
                              AJP1_MAX_PAYLOAD, &opened)
            : AJP1_ERR_CRYPTO;
        ajp1_memzero(key, sizeof(key));
        if (e != AJP1_OK)
            continue; /* 试下一把钥（§8.6 第 6 条顺序） */
        /* 已认证：链路 MAC 以本帧源为准（BLE 地址轮换不影响身份） */
        if (ajp1_gw_mac_usable(src_mac))
            memcpy(rec->mac, src_mac, 6);
        if (cand[i].kind == GW_EPOCH_OLD) {
            /* 保留旧 epoch 不得触发回绕重建（§4.1）：boot 只
             * 前进更新基线/重置窗口，倒退一律拒绝不通知。 */
            if (cand[i].baseline->established &&
                hdr->boot < cand[i].baseline->last_boot) {
                gw->stat.rx_rollback++;
                ajp1_gw_dirty(gw);
                return NULL;
            }
            if (!cand[i].baseline->established) {
                cand[i].baseline->established = true;
                cand[i].baseline->guard_boot = hdr->boot;
                cand[i].baseline->wrapped = false;
            }
            cand[i].baseline->last_boot = hdr->boot;
        } else {
            enum ajp1_boot_verdict verdict = ajp1_boot_judge(
                cand[i].baseline, true, hdr->boot,
                (hdr->flags & AJP1_FL_WRAP) != 0);
            if (verdict == AJP1_BOOT_ROLLBACK ||
                verdict == AJP1_BOOT_SECOND_WRAP ||
                verdict == AJP1_BOOT_POST_WRAP_HIGH) {
                if (cand[i].kind == GW_EPOCH_CUR)
                    gw_rollback_path(gw, rec, hdr, src_mac,
                                     via_relay_node, now_ms);
                else
                    gw->stat.rx_rollback++; /* pend 回滚不发通知，
                                               避免错 epoch 定向帧 */
                return NULL;
            }
            ajp1_boot_baseline_apply(cand[i].baseline, verdict,
                                     hdr->boot);
            if (verdict == AJP1_BOOT_WRAP_REBUILD)
                ajp1_replay_reset(cand[i].replay, hdr->boot);
        }
        if (!cand[i].replay->established ||
            cand[i].replay->boot != hdr->boot)
            ajp1_replay_reset(cand[i].replay, hdr->boot);
        enum ajp1_replay_verdict rv = ajp1_replay_check_and_mark(
            cand[i].replay, hdr->boot, hdr->seq);
        if (rv != AJP1_REPLAY_ACCEPT) {
            gw->stat.rx_replay++; /* 重复/超窗幂等丢弃 */
            ajp1_gw_dirty(gw);    /* 基线可能已推进 */
            return NULL;
        }
        rec->last_seen_ms = now_ms;
        rec->online = true;
        *epoch_out = cand[i].epoch;
        *kind_out = cand[i].kind;
        return rec;
    }
    gw->stat.rx_aead_fail++; /* 两/三把钥都解不开（§4.3 丢弃计数） */
    return NULL;
}

/* ---------------- Data 上行 ---------------- */

void ajp1_gw_rx_data(struct ajp1_gateway *gw, const uint8_t *frame,
                       size_t len, const struct ajp1_hdr *hdr,
                       const uint8_t src_mac[6],
                       const uint8_t *via_relay_node, uint64_t now_ms)
{
    uint8_t pt[AJP1_MAX_PAYLOAD];
    /* 认证前快照：0x45 回复落盘失败时回滚窗口标记 */
    struct ajp1_device_record pre_auth;
    struct ajp1_device_record *known =
        ajp1_registry_find(gw->registry, hdr->peer_id);
    memset(&pre_auth, 0, sizeof(pre_auth));
    if (known)
        pre_auth = *known;
    uint16_t frame_epoch = 0;
    enum gw_epoch_kind kind = GW_EPOCH_CUR;
    struct ajp1_device_record *rec = gw_authenticate(
        gw, frame, len, hdr, src_mac, via_relay_node, now_ms, pt,
        &frame_epoch, &kind);
    if (!rec) {
        ajp1_memzero(&pre_auth, sizeof(pre_auth));
        return;
    }
    route_update(rec, via_relay_node);
    /* 此后无论 CBOR 好坏，基线/窗口已推进，处理完统一 dirty。 */
    struct ajp1_cbor_node nodes[96];
    size_t used = 0;
    int64_t dev_type, event, level;
    bool ok = ajp1_cbor_decode(pt, hdr->len, nodes, 96, &used) == AJP1_OK &&
              nodes[0].type == AJP1_CBOR_MAP &&
              ajp1_gw_node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 0), 6, &dev_type) &&
              ajp1_gw_node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 1), 0xFF, &event) &&
              ajp1_gw_node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 3), 3, &level);
    /* 事件枚举：设备上报 0-29；命令区上行仅 0x45 Rekey 回复
     * 合法（§8.2 双向控制事件），其余 0x40-0x46 与 30-32
     * 网关生成事件不上空口。level 必须与 flags 一致（§8.1）。 */
    if (ok && ((event > 29 && event != AJP1_CMD_REKEY) ||
               level != AJP1_FLAGS_LEVEL(hdr->flags)))
        ok = false;
    if (ok && event == AJP1_CMD_REKEY) {
        ajp1_gw_rekey_rx_reply(gw, rec, &pre_auth, frame_epoch, hdr,
                               pt, hdr->len, src_mac, via_relay_node,
                               now_ms);
        ajp1_memzero(&pre_auth, sizeof(pre_auth));
        ajp1_gw_dirty(gw);
        return;
    }
    ajp1_memzero(&pre_auth, sizeof(pre_auth));
    long data_idx = ok ? ajp1_cbor_map_get(nodes, 0, 2) : -1;
    if (ok && data_idx >= 0 && nodes[data_idx].type != AJP1_CBOR_MAP)
        ok = false;
    if (ok) {
        uint32_t need = ajp1_gw_required_data_mask((uint8_t)event);
        for (int k = 0; k < 32 && need; k++) {
            if (!(need & (1u << k)))
                continue;
            if (data_idx < 0 ||
                ajp1_cbor_map_get(nodes, (size_t)data_idx, k) < 0)
                ok = false;
        }
    }
    /* cap map 更新记录能力（类型错整包丢弃） */
    long cap_idx = ok ? ajp1_cbor_map_get(nodes, 0, 4) : -1;
    struct ajp1_caps caps = rec->caps;
    if (ok && cap_idx >= 0 && !ajp1_gw_parse_cap_map(nodes, cap_idx, &caps))
        ok = false;
    /* command_result 字段类型（对账必需，§8.3 键 20/21/22） */
    const uint8_t *correlation = NULL;
    int64_t cmd_status = 0, cmd_error = 0;
    if (ok && event == 27) {
        long c = ajp1_cbor_map_get(nodes, (size_t)data_idx, 20);
        long s = ajp1_cbor_map_get(nodes, (size_t)data_idx, 21);
        long e = ajp1_cbor_map_get(nodes, (size_t)data_idx, 22);
        if (nodes[c].type != AJP1_CBOR_BYTES || nodes[c].len != 6 ||
            !ajp1_gw_node_uint(nodes, s, 1, &cmd_status) ||
            (e >= 0 && !ajp1_gw_node_uint(nodes, e, 0xFF, &cmd_error)))
            ok = false;
        else
            correlation = nodes[c].bytes;
    }
    if (!ok) {
        gw->stat.rx_bad_cbor++;
        ajp1_gw_dirty(gw);
        ajp1_gw_rekey_maybe_trigger(gw, rec, now_ms);
        return;
    }
    /* 确认后首条新 epoch 业务帧：旧 epoch 保留窗口关闭 */
    if (kind == GW_EPOCH_CUR && rec->old_epoch_retained &&
        !rec->rekey.pending) {
        rec->old_epoch_retained = false;
        ajp1_memzero(rec->last_rekey_nonce,
                     sizeof(rec->last_rekey_nonce));
    }
    rec->caps = caps;
    rec->device_type = (uint8_t)dev_type;

    struct ajp1_gateway_event ev;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.node_id, rec->node_id, 6);
    ev.device_type = (uint8_t)dev_type;
    ev.event = (uint8_t)event;
    ev.level = (uint8_t)level;
    ev.boot = hdr->boot;
    ev.seq = hdr->seq;
    /* event_id 14B = node||epoch||boot||seq（§12） */
    memcpy(ev.event_id, rec->node_id, 6);
    ev.event_id[6] = (uint8_t)(frame_epoch >> 8);
    ev.event_id[7] = (uint8_t)frame_epoch;
    ev.event_id[8] = (uint8_t)(hdr->boot >> 8);
    ev.event_id[9] = (uint8_t)hdr->boot;
    ev.event_id[10] = (uint8_t)(hdr->seq >> 24);
    ev.event_id[11] = (uint8_t)(hdr->seq >> 16);
    ev.event_id[12] = (uint8_t)(hdr->seq >> 8);
    ev.event_id[13] = (uint8_t)hdr->seq;
    ev.cbor = pt;
    ev.cbor_len = hdr->len;

    bool stored = gw->cfg.store_event &&
                  gw->cfg.store_event(gw->cfg.user, &ev);
    if (gw->cfg.on_event)
        gw->cfg.on_event(gw->cfg.user, &ev);
    gw->stat.rx_event_ok++;

    if (event == 27) {
        for (size_t i = 0; i < AJP1_GATEWAY_CMD_QUEUE; i++) {
            struct ajp1_gateway_cmd *cmd = &gw->cmds[i];
            if (cmd->used &&
                memcmp(cmd->node_id, rec->node_id, 6) == 0 &&
                memcmp(cmd->correlation, correlation, 6) == 0) {
                uint8_t corr[6];
                memcpy(corr, cmd->correlation, 6);
                cmd->used = false;
                if (gw->cfg.on_command_done)
                    gw->cfg.on_command_done(gw->cfg.user, rec->node_id,
                                            corr, (uint8_t)cmd_status,
                                            (uint8_t)cmd_error);
                break;
            }
        }
    }

    if (hdr->flags & AJP1_FL_ACK_REQ) {
        const uint8_t *dest = ajp1_gw_mac_usable(src_mac) ? src_mac : rec->mac;
        (void)ajp1_gw_send_ack(gw, rec, dest, via_relay_node, hdr->seq,
                               hdr->boot,
                               stored ? ACK_STORED : ACK_RECEIVED, 0, 0,
                               (uint8_t)level, now_ms, true);
    }
    ajp1_gw_dirty(gw);
    /* 预防性触发在 ACK 之后（请求帧不抢占本帧确认顺序） */
    ajp1_gw_rekey_maybe_trigger(gw, rec, now_ms);
}

/* ---------------- Probe（§10） ---------------- */

void ajp1_gw_rx_probe(struct ajp1_gateway *gw, const uint8_t *frame,
                        size_t len, const struct ajp1_hdr *hdr,
                        const uint8_t src_mac[6],
                        const uint8_t *via_relay_node, uint64_t now_ms)
{
    uint8_t pt[AJP1_MAX_PAYLOAD];
    uint16_t frame_epoch = 0;
    enum gw_epoch_kind kind = GW_EPOCH_CUR;
    struct ajp1_device_record *rec = gw_authenticate(
        gw, frame, len, hdr, src_mac, via_relay_node, now_ms, pt,
        &frame_epoch, &kind);
    if (!rec)
        return;
    route_update(rec, via_relay_node);
    if (kind == GW_EPOCH_CUR && rec->old_epoch_retained &&
        !rec->rekey.pending) {
        rec->old_epoch_retained = false;
        ajp1_memzero(rec->last_rekey_nonce,
                     sizeof(rec->last_rekey_nonce));
    }
    if (hdr->len != 6 || memcmp(pt, gw->cfg.hub_node_id, 6) != 0) {
        gw->stat.rx_bad_frame++; /* target_hub 不符，静默丢弃 */
        ajp1_gw_dirty(gw);
        return;
    }
    gw->stat.rx_probe++;
    const uint8_t *dest = ajp1_gw_mac_usable(src_mac) ? src_mac : rec->mac;
    (void)ajp1_gw_send_ack(gw, rec, dest, via_relay_node, hdr->seq,
                           hdr->boot, ACK_RECEIVED, 0, gw->cfg.channel,
                           0, now_ms, true);
    ajp1_gw_dirty(gw);
    ajp1_gw_rekey_maybe_trigger(gw, rec, now_ms);
}

/* ---------------- 收帧分发 ---------------- */

