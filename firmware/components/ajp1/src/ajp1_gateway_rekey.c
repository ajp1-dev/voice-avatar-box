/*
 * AJP1 网关侧 Rekey 状态机（线级 v0.4 §8.6）：待换钥事务
 * 同步落盘后发请求（旧 epoch/旧 seq）、同一 nonce 退避重发、
 * Class B ACK 捎带 pending_cmd、回复验 HMAC 后确认闭环
 * （新 epoch ACK + 命令对账）、预防性触发扫描（boot/seq/
 * hub_boot/下行 seq 阈值）。上行双 epoch 试解在
 * ajp1_gateway_data.c，设备侧状态机在 ajp1_rekey_dev.c。
 *
 * 状态：REKEY_IDLE（无事务）-> REKEY_PENDING（事务持久化）
 * -> REKEY_CONFIRMED（key_epoch 推进、旧 epoch 保留窗口至
 * 首条新 epoch 业务帧）。确认前不把新 epoch 用于业务帧、
 * 不丢旧 epoch 恢复能力（§8.6 第 4 条）。
 */
#include "ajp1_gateway.h"

#include <string.h>

#include "ajp1_crypto.h"
#include "ajp1_gateway_internal.h"
#include "ajp1_keys.h"
#include "ajp1_rekey.h"

#define REKEY_RESEND_MIN_MS 5000u   /* 手动加入/捎带最小间隔 */
#define REKEY_ATTEMPT_THROTTLE_MS 60000u /* 发起失败重试节流 */
#define ACK_RECEIVED 0u

static void fill_correlation(uint16_t hub_boot, uint32_t seq,
                             uint8_t out[6])
{
    out[0] = (uint8_t)(hub_boot >> 8);
    out[1] = (uint8_t)hub_boot;
    out[2] = (uint8_t)(seq >> 24);
    out[3] = (uint8_t)(seq >> 16);
    out[4] = (uint8_t)(seq >> 8);
    out[5] = (uint8_t)seq;
}

static void schedule_next(struct ajp1_device_record *rec, uint64_t now_ms)
{
    rec->rekey.last_send_ms = now_ms;
    rec->rekey.next_retry_ms =
        now_ms + ajp1_rekey_backoff_ms(rec->rekey.attempts);
}

/* 发送一次请求帧（事务须已持久化）。发送失败也消耗 down_seq
 * 并按退避排下一次——事务不丢，tick 继续重发同一 nonce。 */
static bool send_request(struct ajp1_gateway *gw,
                         struct ajp1_device_record *rec,
                         uint64_t now_ms)
{
    uint16_t hub_boot = (uint16_t)gw->cfg.hub_boot_counter;
    struct ajp1_session_ctx ctx;
    ajp1_gw_session_ctx(gw, rec, &ctx); /* 旧 epoch */
    uint8_t cbor[AJP1_REKEY_REQ_CBOR_LEN];
    size_t cbor_len = ajp1_rekey_build_request(
        &ctx, hub_boot, rec->device_type, rec->rekey.epoch_new,
        rec->rekey.nonce, cbor);
    ajp1_memzero(&ctx, sizeof(ctx));
    if (cbor_len == 0)
        return false;
    uint32_t seq;
    bool wrap;
    if (!ajp1_gw_next_down_seq_ex(gw, rec, true, &seq, &wrap)) {
        gw->stat.tx_blocked++;
        rec->rekey.next_retry_ms = now_ms + 60000u;
        ajp1_gw_dirty(gw);
        return false;
    }
    fill_correlation(hub_boot, seq, rec->rekey.correlation);
    rec->rekey.correlation_valid = true;
    if (rec->rekey.attempts < 0xFFu)
        rec->rekey.attempts++;
    schedule_next(rec, now_ms);

    struct ajp1_session_ctx kctx;
    ajp1_gw_session_ctx(gw, rec, &kctx);
    uint8_t key[AJP1_AES_KEY_LEN];
    bool key_ok = ajp1_session_key(&kctx, AJP1_DIR_DOWN, hub_boot, key);
    ajp1_memzero(&kctx, sizeof(kctx));
    if (!key_ok) {
        ajp1_gw_dirty(gw);
        return false;
    }
    const uint8_t *via_relay = ajp1_gw_route_for(gw, rec);
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_DATA;
    hdr.flags = (uint8_t)(AJP1_FL_DOWN | (wrap ? AJP1_FL_WRAP : 0) |
                          (via_relay ? AJP1_FL_RELAYED : 0));
    hdr.ttl = 1;
    memcpy(hdr.peer_id, rec->node_id, 6);
    hdr.boot = hub_boot;
    hdr.seq = seq;
    hdr.len = (uint16_t)cbor_len;
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_frame_seal(key, &hdr, cbor, cbor_len,
                               frame, sizeof(frame));
    ajp1_memzero(key, sizeof(key));
    bool sent = false;
    if (n > 0 && gw->cfg.send) {
        sent = via_relay
                   ? ajp1_gw_relay_deliver(gw, via_relay, frame, n, 0)
                   : gw->cfg.send(gw->cfg.user, rec->mac, frame, n);
    }
    if (sent) {
        gw->stat.tx_rekey_req++;
        gw->stat.tx_cmd++;
    }
    ajp1_gw_dirty(gw); /* down_seq/退避推进，节流落盘即可 */
    return sent;
}

static bool start_internal(struct ajp1_gateway *gw,
                           struct ajp1_device_record *rec,
                           uint64_t now_ms, bool preventive,
                           uint8_t correlation_out[6])
{
    if (rec->rekey.pending) {
        /* 加入已有事务：节流外立即重发同一 nonce（手动命令
         * 不等退避到期），correlation 取最近一次请求帧。 */
        bool due = rec->rekey.attempts == 0 ||
                   now_ms < rec->rekey.last_send_ms ||
                   now_ms - rec->rekey.last_send_ms >=
                       REKEY_RESEND_MIN_MS;
        if (due)
            (void)send_request(gw, rec, now_ms);
        if (correlation_out) {
            if (rec->rekey.correlation_valid)
                memcpy(correlation_out, rec->rekey.correlation, 6);
            else
                memset(correlation_out, 0, 6);
        }
        return true;
    }
    if (rec->key_epoch == 0xFFFFu)
        goto fail; /* epoch 耗尽须恢复出厂重配（§4.1） */
    if (!gw->cfg.persist_registry_now || !gw->cfg.rand) {
        gw->stat.rekey_persist_fail++;
        goto fail;
    }
    {
        struct ajp1_device_record saved = *rec;
        /* 新事务取代更旧的保留窗口（只保留一代旧 epoch） */
        rec->old_epoch_retained = false;
        memset(&rec->rekey, 0, sizeof(rec->rekey));
        rec->rekey.pending = true;
        rec->rekey.epoch_new = (uint16_t)(rec->key_epoch + 1u);
        rec->rekey.started_ms = now_ms;
        rec->rekey.next_retry_ms = now_ms;
        ajp1_replay_reset(&rec->rekey.pend_replay_up, 0);
        if (!gw->cfg.rand(gw->cfg.user, rec->rekey.nonce,
                          AJP1_REKEY_NONCE_LEN) ||
            !ajp1_gw_persist_now(gw)) {
            /* 事务未落盘 = 没发过请求（§8.6 第 1 条），回滚 */
            *rec = saved;
            gw->stat.rekey_persist_fail++;
            ajp1_memzero(&saved, sizeof(saved));
            goto fail;
        }
        ajp1_memzero(&saved, sizeof(saved));
    }
    rec->rekey_attempt_failed = false;
    gw->stat.rekey_started++;
    if (preventive)
        gw->stat.rekey_triggered++;
    (void)send_request(gw, rec, now_ms);
    if (correlation_out) {
        if (rec->rekey.correlation_valid)
            memcpy(correlation_out, rec->rekey.correlation, 6);
        else
            memset(correlation_out, 0, 6);
    }
    return true;
fail:
    rec->rekey_attempt_failed = true;
    rec->last_rekey_attempt_ms = now_ms;
    return false;
}

bool ajp1_gateway_rekey_start(struct ajp1_gateway *gw,
                              const uint8_t node_id[6],
                              uint64_t now_ms,
                              uint8_t correlation_out[6])
{
    if (!gw || !node_id)
        return false;
    struct ajp1_device_record *rec =
        ajp1_registry_find(gw->registry, node_id);
    if (!rec)
        return false;
    return start_internal(gw, rec, now_ms, false, correlation_out);
}

void ajp1_gw_rekey_maybe_trigger(struct ajp1_gateway *gw,
                                 struct ajp1_device_record *rec,
                                 uint64_t now_ms)
{
    if (rec->rekey.pending)
        return;
    struct ajp1_rekey_trigger_in in;
    memset(&in, 0, sizeof(in));
    in.baseline_established = rec->baseline_up.established;
    in.guard_boot = rec->baseline_up.guard_boot;
    in.last_boot = rec->baseline_up.last_boot;
    in.wrapped = rec->baseline_up.wrapped;
    in.seq_established = rec->replay_up.established &&
                         rec->baseline_up.established &&
                         rec->replay_up.boot == rec->baseline_up.last_boot;
    in.seq_highest = rec->replay_up.highest;
    in.hub_boot_counter = gw->cfg.hub_boot_counter;
    in.epoch_start_available = rec->epoch_start_available;
    in.epoch_start_hub_counter = rec->epoch_start_hub_counter;
    in.down_seq = rec->down_seq;
    in.epoch_start_down_seq = rec->epoch_start_down_seq;
    if (!ajp1_rekey_trigger_needed(&in))
        return;
    if (rec->rekey_attempt_failed &&
        now_ms >= rec->last_rekey_attempt_ms &&
        now_ms - rec->last_rekey_attempt_ms <
            REKEY_ATTEMPT_THROTTLE_MS)
        return; /* 发起失败节流，避免 tick 刷落盘/随机数 */
    if (rec->key_epoch == 0xFFFFu) {
        /* epoch 耗尽：上送 device_needs_repair 等人工重配 */
        rec->rekey_attempt_failed = true;
        rec->last_rekey_attempt_ms = now_ms;
        ajp1_gw_emit_gen(gw, 32, rec->node_id,
                         rec->baseline_up.last_boot, 0, false, 0);
        return;
    }
    (void)start_internal(gw, rec, now_ms, true, NULL);
}

void ajp1_gw_rekey_tick(struct ajp1_gateway *gw, uint64_t now_ms)
{
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        struct ajp1_device_record *rec = &gw->registry->devices[i];
        if (!rec->used)
            continue;
        if (rec->rekey.pending) {
            uint64_t next = rec->rekey.next_retry_ms;
            /* 到期重发；next 远在未来（>最大退避+余量）视为
             * 时钟重置（重启后 monotonic 归零），立即重发。 */
            if (now_ms >= next || next - now_ms > 3660000ull)
                (void)send_request(gw, rec, now_ms);
        } else {
            ajp1_gw_rekey_maybe_trigger(gw, rec, now_ms);
        }
    }
}

size_t ajp1_gw_rekey_piggyback(struct ajp1_gateway *gw,
                               struct ajp1_device_record *rec,
                               uint64_t now_ms,
                               uint8_t out[AJP1_REKEY_REQ_CBOR_LEN])
{
    if (!rec->rekey.pending)
        return 0;
    if (rec->rekey.attempts > 0 && now_ms >= rec->rekey.last_send_ms &&
        now_ms - rec->rekey.last_send_ms < REKEY_RESEND_MIN_MS)
        return 0; /* 刚发过独立请求，不重复捎带 */
    struct ajp1_session_ctx ctx;
    ajp1_gw_session_ctx(gw, rec, &ctx);
    size_t n = ajp1_rekey_build_request(
        &ctx, (uint16_t)gw->cfg.hub_boot_counter, rec->device_type,
        rec->rekey.epoch_new, rec->rekey.nonce, out);
    ajp1_memzero(&ctx, sizeof(ctx));
    return n;
}

void ajp1_gw_rekey_piggyback_sent(struct ajp1_gateway *gw,
                                  struct ajp1_device_record *rec,
                                  uint32_t ack_seq, uint64_t now_ms)
{
    if (!rec->rekey.pending)
        return;
    fill_correlation((uint16_t)gw->cfg.hub_boot_counter, ack_seq,
                     rec->rekey.correlation);
    rec->rekey.correlation_valid = true;
    if (rec->rekey.attempts < 0xFFu)
        rec->rekey.attempts++;
    schedule_next(rec, now_ms);
    gw->stat.tx_rekey_req++;
    ajp1_gw_dirty(gw);
}

/* 收敛对账：本设备全部 is_rekey 命令槽以 status 完成。 */
static void complete_slots(struct ajp1_gateway *gw,
                           const uint8_t node_id[6], uint8_t status,
                           uint8_t error_code)
{
    for (size_t i = 0; i < AJP1_GATEWAY_CMD_QUEUE; i++) {
        struct ajp1_gateway_cmd *cmd = &gw->cmds[i];
        if (!cmd->used || !cmd->is_rekey ||
            memcmp(cmd->node_id, node_id, 6) != 0)
            continue;
        uint8_t corr[6];
        memcpy(corr, cmd->correlation, 6);
        cmd->used = false;
        if (gw->cfg.on_command_done)
            gw->cfg.on_command_done(gw->cfg.user, node_id, corr,
                                    status, error_code);
    }
}

void ajp1_gw_rekey_rx_reply(struct ajp1_gateway *gw,
                            struct ajp1_device_record *rec,
                            const struct ajp1_device_record *pre_auth,
                            uint16_t frame_epoch,
                            const struct ajp1_hdr *hdr,
                            const uint8_t *pt, size_t pt_len,
                            const uint8_t src_mac[6],
                            const uint8_t *via_relay_node,
                            uint64_t now_ms)
{
    struct ajp1_rekey_msg msg;
    if (!ajp1_rekey_parse(pt, pt_len, false, &msg)) {
        gw->stat.rekey_rejected++;
        return;
    }
    const uint8_t *dest =
        ajp1_gw_mac_usable(src_mac) ? src_mac : rec->mac;
    if (rec->rekey.pending && msg.epoch_new == rec->rekey.epoch_new) {
        /* 收敛：新空间回复（frame_epoch=epoch_new）与旧空间
         * 自愈重发（frame_epoch=旧 epoch，§8.6 第 6 条）同路，
         * HMAC 一律按新 SessionKey_Up + 帧头 boot 验。 */
        struct ajp1_session_ctx ctx;
        ajp1_gw_session_ctx_epoch(gw, rec, msg.epoch_new, &ctx);
        bool ok = ajp1_rekey_verify_reply(&ctx, hdr->boot,
                                          rec->rekey.nonce, &msg);
        ajp1_memzero(&ctx, sizeof(ctx));
        if (!ok) {
            gw->stat.rekey_rejected++;
            return;
        }
        struct ajp1_device_record saved = *pre_auth;
        /* 确认闭环（§8.6 第 4 条）：推进 epoch，旧窗口保留 */
        rec->old_epoch = rec->key_epoch;
        rec->old_replay_up = rec->replay_up;
        rec->old_baseline_up = rec->baseline_up;
        rec->old_epoch_retained = true;
        memcpy(rec->last_rekey_nonce, rec->rekey.nonce, 16);
        rec->replay_up = rec->rekey.pend_replay_up;
        rec->baseline_up = rec->rekey.pend_baseline_up;
        rec->key_epoch = msg.epoch_new;
        rec->epoch_start_hub_counter = gw->cfg.hub_boot_counter;
        rec->epoch_start_available = true;
        rec->epoch_start_down_seq = rec->down_seq;
        memset(&rec->rekey, 0, sizeof(rec->rekey));
        if (!ajp1_gw_persist_now(gw)) {
            /* 未落盘不确认不 ACK；回滚含窗口标记，设备重发
             * 回复仍可收敛（敏感帧先落盘后动作，§4.3）。 */
            *rec = saved;
            gw->stat.rekey_persist_fail++;
            ajp1_memzero(&saved, sizeof(saved));
            return;
        }
        ajp1_memzero(&saved, sizeof(saved));
        gw->stat.rx_rekey_reply++;
        gw->stat.rekey_confirmed++;
        complete_slots(gw, rec->node_id, 0, 0);
        /* 新 SessionKey_Down 回 ACK，peer_epoch=新 epoch */
        (void)ajp1_gw_send_ack(gw, rec, dest, via_relay_node,
                               hdr->seq, hdr->boot, ACK_RECEIVED, 0,
                               0, 0, now_ms, false);
        ajp1_gw_dirty(gw);
        return;
    }
    if (!rec->rekey.pending && rec->old_epoch_retained &&
        msg.epoch_new == rec->key_epoch) {
        /* 确认后重复回复（确认 ACK 丢失）：复验 HMAC 后再
         * ACK 闭环，不重复推进状态。 */
        struct ajp1_session_ctx ctx;
        ajp1_gw_session_ctx_epoch(gw, rec, msg.epoch_new, &ctx);
        bool ok = ajp1_rekey_verify_reply(&ctx, hdr->boot,
                                          rec->last_rekey_nonce, &msg);
        ajp1_memzero(&ctx, sizeof(ctx));
        if (!ok) {
            gw->stat.rekey_rejected++;
            return;
        }
        if (!ajp1_gw_persist_now(gw)) {
            *rec = *pre_auth; /* 回滚窗口标记，重发可再收敛 */
            gw->stat.rekey_persist_fail++;
            return;
        }
        gw->stat.rx_rekey_reply++;
        (void)ajp1_gw_send_ack(gw, rec, dest, via_relay_node,
                               hdr->seq, hdr->boot, ACK_RECEIVED, 0,
                               0, 0, now_ms, false);
        ajp1_gw_dirty(gw);
        return;
    }
    if (!rec->rekey.pending && rec->key_epoch < 0xFFFFu &&
        msg.epoch_new == (uint16_t)(rec->key_epoch + 1u) &&
        frame_epoch == rec->key_epoch) {
        /* 事务丢失（§15.8）：回复不带 nonce，HMAC 无从复验，
         * 不凭 epoch_new 声明直接确认；新发起一轮同 epoch_new
         * 换钥（新 nonce），设备按同 epoch 新 nonce 重算回复
         * 收敛。发起失败节流防刷。 */
        gw->stat.rx_rekey_reply++;
        if (!rec->rekey_attempt_failed ||
            now_ms < rec->last_rekey_attempt_ms ||
            now_ms - rec->last_rekey_attempt_ms >=
                REKEY_ATTEMPT_THROTTLE_MS)
            (void)start_internal(gw, rec, now_ms, false, NULL);
        return;
    }
    gw->stat.rekey_rejected++;
}
