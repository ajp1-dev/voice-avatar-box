/* AJP1 设备侧下行处理（§8.6）：双钥试解、请求提交、旧空间
 * 自愈、ACK peer_epoch/pending_cmd 敏感帧先落盘后执行。 */
#include "ajp1_rekey.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_keys.h"
#include "ajp1_rekey_dev_internal.h"


/* 按四元组发新空间回复。同 boot 复用 (reply_seq,boot) 逐
 * 字节复现；冷启动后分配当前 seq、先落盘更新四元组再发送
 * （已分配 seq 即使未发送也不得重用，§8.6 第 3 条）。 */
bool ajp1_rkdev_send_reply_tuple(struct ajp1_rekey_dev *dev,
                                 const struct ajp1_rekey_dev *snapshot)
{
    uint16_t boot = (uint16_t)dev->boot_counter;
    bool ack_req = dev->tuple_ack_req;
    if (dev->tuple_boot_at_reply != boot) {
        dev->tuple_reply_seq = dev->up_seq++;
        dev->tuple_boot_at_reply = boot;
        dev->tuple_ack_req = true; /* 冷启动重发请求 ACK（向量 11） */
        ack_req = true;
        if (!ajp1_rkdev_persist(dev)) {
            *dev = *snapshot;
            return false;
        }
    }
    bool wrap = false;
    if (!ajp1_rkdev_sender_ok(dev, &wrap)) {
        dev->stat.tx_blocked++;
        return false;
    }
    struct ajp1_session_ctx ctx;
    ajp1_rkdev_ctx(dev, dev->tuple_epoch_new, &ctx);
    uint8_t cbor[AJP1_REKEY_REP_CBOR_LEN];
    size_t n = ajp1_rekey_build_reply(&ctx, boot, dev->cfg.device_type,
                                      dev->tuple_epoch_new,
                                      dev->tuple_nonce, cbor);
    ajp1_memzero(&ctx, sizeof(ctx));
    if (n == 0)
        return false;
    uint8_t flags = (uint8_t)((dev->cfg.sleep_flag ? AJP1_FL_SLEEP : 0) |
                              (ack_req ? AJP1_FL_ACK_REQ : 0) |
                              (wrap ? AJP1_FL_WRAP : 0));
    bool sent = ajp1_rkdev_seal_send(dev, AJP1_FT_DATA, flags,
                                     dev->tuple_epoch_new,
                                     dev->tuple_reply_seq, cbor, n);
    if (sent)
        dev->stat.rekey_reply_sent++;
    return sent;
}

/* 旧空间自愈重发（§8.6 第 6 条）：同一回复 CBOR（HMAC 按
 * 当前 boot 新钥重算）用旧 SessionKey_Up、旧计数空间递增
 * seq 发送。冻结线后旧空间重发停止，改新空间重算（§4.2）。 */
static bool send_reply_old_space(struct ajp1_rekey_dev *dev,
                                 const struct ajp1_rekey_dev *snapshot)
{
    if (dev->old_up_seq >= AJP1_SEQ_FREEZE)
        return ajp1_rkdev_send_reply_tuple(dev, snapshot);
    struct ajp1_send_check chk = ajp1_wrap_sender_check(
        dev->old_epoch_start_available, dev->old_epoch_start_counter,
        dev->boot_counter);
    if (!chk.allowed) /* 旧空间自检禁发：新空间回复收敛 */
        return ajp1_rkdev_send_reply_tuple(dev, snapshot);
    uint16_t boot = (uint16_t)dev->boot_counter;
    struct ajp1_session_ctx ctx;
    ajp1_rkdev_ctx(dev, dev->tuple_epoch_new, &ctx);
    uint8_t cbor[AJP1_REKEY_REP_CBOR_LEN];
    size_t n = ajp1_rekey_build_reply(&ctx, boot, dev->cfg.device_type,
                                      dev->tuple_epoch_new,
                                      dev->tuple_nonce, cbor);
    ajp1_memzero(&ctx, sizeof(ctx));
    if (n == 0)
        return false;
    uint32_t seq = dev->old_up_seq++;
    uint8_t flags = (uint8_t)((dev->cfg.sleep_flag ? AJP1_FL_SLEEP : 0) |
                              AJP1_FL_ACK_REQ |
                              (chk.wrap_flag ? AJP1_FL_WRAP : 0));
    bool sent = ajp1_rkdev_seal_send(dev, AJP1_FT_DATA, flags,
                                     dev->old_epoch, seq, cbor, n);
    if (sent)
        dev->stat.rekey_reply_sent++;
    return sent;
}

/* 处理已认证 Rekey 请求。frame_epoch 为试解命中的 epoch
 * （请求恒由旧 epoch 加密）；snapshot 为本帧处理前状态，
 * 落盘失败整体回滚（含重放窗口标记）。 */
void ajp1_rkdev_handle_request(struct ajp1_rekey_dev *dev,
                           const struct ajp1_rekey_msg *msg,
                           uint16_t frame_epoch, uint16_t hub_boot,
                           bool via_pending, uint64_t now_ms,
                           const struct ajp1_rekey_dev *snapshot)
{
    uint16_t local = dev->pairing.key_epoch;
    struct ajp1_session_ctx ctx;
    ajp1_rkdev_ctx(dev, frame_epoch, &ctx);
    bool hmac_ok = ajp1_rekey_verify_request(&ctx, hub_boot, msg);
    ajp1_memzero(&ctx, sizeof(ctx));
    if (!hmac_ok) {
        dev->stat.rekey_rejected++;
        *dev = *snapshot; /* 窗口标记回滚：坏请求不消耗槽位 */
        return;
    }
    if (msg->epoch_new > local && frame_epoch == local) {
        /* 原子提交（§8.6 第 2 条）：切换 epoch、保留旧 epoch
         * 窗口/计数、四元组同次落盘，落盘成功才回复。 */
        bool was_frozen = dev->up_seq >= AJP1_SEQ_FREEZE;
        dev->old_epoch = local;
        dev->old_replay_down = dev->replay_down;
        dev->old_baseline_down = dev->baseline_down;
        dev->old_up_seq = dev->up_seq;
        dev->old_epoch_start_counter = dev->epoch_start_counter;
        dev->old_epoch_start_available = dev->epoch_start_available;
        dev->old_retained = true;
        dev->pairing.key_epoch = msg->epoch_new;
        dev->state = AJP1_RK_PENDING;
        ajp1_replay_reset(&dev->replay_down, 0);
        memset(&dev->baseline_down, 0, sizeof(dev->baseline_down));
        dev->epoch_start_counter = dev->boot_counter;
        dev->epoch_start_available = true;
        dev->tuple_valid = true;
        dev->tuple_epoch_new = msg->epoch_new;
        memcpy(dev->tuple_nonce, msg->nonce, AJP1_REKEY_NONCE_LEN);
        dev->tuple_reply_seq = 0; /* 新空间 0 号（§8.6） */
        dev->tuple_boot_at_reply = (uint16_t)dev->boot_counter;
        dev->tuple_ack_req = via_pending;
        dev->up_seq = 1; /* 业务帧从 1 继续 */
        dev->frozen_req_seen = was_frozen;
        dev->frozen_first_req_ms = was_frozen ? now_ms : 0;
        if (!ajp1_rkdev_persist(dev)) {
            *dev = *snapshot;
            return;
        }
        dev->stat.rekey_committed++;
        ajp1_rkdev_notify_state(dev);
        struct ajp1_rekey_dev committed = *dev;
        (void)ajp1_rkdev_send_reply_tuple(dev, &committed);
        return;
    }
    if (msg->epoch_new == local && dev->tuple_valid &&
        dev->old_retained && frame_epoch == dev->old_epoch) {
        if (memcmp(msg->nonce, dev->tuple_nonce,
                   AJP1_REKEY_NONCE_LEN) == 0) {
            /* 重复请求：先落盘窗口再重传首回复（§4.3/§8.6-3） */
            if (!ajp1_rkdev_persist(dev)) {
                *dev = *snapshot;
                return;
            }
            struct ajp1_rekey_dev saved = *dev;
            (void)ajp1_rkdev_send_reply_tuple(dev, &saved);
            return;
        }
        /* 网关事务丢失后同 epoch_new 新 nonce 重发起：更新
         * 四元组、分配新回复 seq 落盘后回复收敛。 */
        memcpy(dev->tuple_nonce, msg->nonce, AJP1_REKEY_NONCE_LEN);
        dev->tuple_reply_seq = dev->up_seq++;
        dev->tuple_boot_at_reply = (uint16_t)dev->boot_counter;
        dev->tuple_ack_req = via_pending;
        if (!ajp1_rkdev_persist(dev)) {
            *dev = *snapshot;
            return;
        }
        struct ajp1_rekey_dev saved = *dev;
        (void)ajp1_rkdev_send_reply_tuple(dev, &saved);
        return;
    }
    dev->stat.rekey_rejected++;
    *dev = *snapshot;
}

/* data map 子树重编码（命令回调入参；深度<=2、值类型限
 * uint/bytes/bool，与 §8.6 命令 data 集一致）。 */
static bool authenticate_down(struct ajp1_rekey_dev *dev,
                              const uint8_t *frame, size_t len,
                              const struct ajp1_hdr *hdr, uint8_t *pt,
                              uint16_t *epoch_out)
{
    struct {
        uint16_t epoch;
        bool is_old;
        struct ajp1_replay_window *replay;
        struct ajp1_boot_baseline *baseline;
    } cand[2];
    size_t ncand = 0;
    cand[ncand].epoch = dev->pairing.key_epoch;
    cand[ncand].is_old = false;
    cand[ncand].replay = &dev->replay_down;
    cand[ncand].baseline = &dev->baseline_down;
    ncand++;
    if (dev->old_retained) {
        cand[ncand].epoch = dev->old_epoch;
        cand[ncand].is_old = true;
        cand[ncand].replay = &dev->old_replay_down;
        cand[ncand].baseline = &dev->old_baseline_down;
        ncand++;
    }
    for (size_t i = 0; i < ncand; i++) {
        struct ajp1_session_ctx ctx;
        ajp1_rkdev_ctx(dev, cand[i].epoch, &ctx);
        uint8_t key[AJP1_AES_KEY_LEN];
        bool key_ok = ajp1_session_key(&ctx, AJP1_DIR_DOWN, hdr->boot,
                                       key);
        ajp1_memzero(&ctx, sizeof(ctx));
        struct ajp1_hdr opened;
        enum ajp1_err e = key_ok
            ? ajp1_frame_open(key, frame, len, pt, AJP1_MAX_PAYLOAD,
                              &opened)
            : AJP1_ERR_CRYPTO;
        ajp1_memzero(key, sizeof(key));
        if (e != AJP1_OK)
            continue;
        if (cand[i].is_old) {
            if (cand[i].baseline->established &&
                hdr->boot < cand[i].baseline->last_boot) {
                dev->stat.rx_rollback++;
                return false;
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
                dev->stat.rx_rollback++;
                return false;
            }
            ajp1_boot_baseline_apply(cand[i].baseline, verdict,
                                     hdr->boot);
            if (verdict == AJP1_BOOT_WRAP_REBUILD)
                ajp1_replay_reset(cand[i].replay, hdr->boot);
        }
        if (!cand[i].replay->established ||
            cand[i].replay->boot != hdr->boot)
            ajp1_replay_reset(cand[i].replay, hdr->boot);
        if (ajp1_replay_check_and_mark(cand[i].replay, hdr->boot,
                                       hdr->seq) !=
            AJP1_REPLAY_ACCEPT) {
            dev->stat.rx_replay++;
            return false;
        }
        *epoch_out = cand[i].epoch;
        return true;
    }
    dev->stat.rx_aead_fail++;
    return false;
}

/* 确认闭环：删除旧 epoch 保留，进入 NEW_COMMITTED。 */
static void commit_confirmed(struct ajp1_rekey_dev *dev,
                             const struct ajp1_rekey_dev *snapshot)
{
    dev->old_retained = false;
    dev->state = AJP1_RK_NEW_COMMITTED;
    dev->frozen_req_seen = false;
    dev->frozen_first_req_ms = 0;
    dev->safety_fault = false; /* 收敛解除 24 小时故障 */
    if (!ajp1_rkdev_persist(dev)) {
        *dev = *snapshot;
        return;
    }
    ajp1_rkdev_notify_state(dev);
}

static void rx_ack(struct ajp1_rekey_dev *dev, const struct ajp1_hdr *hdr,
                   const uint8_t *pt, uint16_t frame_epoch,
                   uint64_t now_ms,
                   const struct ajp1_rekey_dev *snapshot)
{
    if (hdr->len < 12) {
        dev->stat.rx_bad_frame++;
        return;
    }
    uint32_t ack_seq = ((uint32_t)pt[0] << 24) | ((uint32_t)pt[1] << 16) |
                       ((uint32_t)pt[2] << 8) | pt[3];
    uint16_t ack_boot = (uint16_t)(((uint16_t)pt[4] << 8) | pt[5]);
    uint8_t status = pt[6], error = pt[7];
    uint16_t peer_epoch = (uint16_t)(((uint16_t)pt[8] << 8) | pt[9]);
    uint8_t new_channel = pt[10];
    size_t pending_len = pt[11];
    if (hdr->len != 12 + pending_len) {
        dev->stat.rx_bad_frame++;
        return;
    }
    /* 敏感帧立即落盘（§4.3）：带 pending_cmd 的 ACK 先把
     * 重放窗口落盘再动作，重启后重放必被窗口拒绝。 */
    if (pending_len > 0 && !ajp1_rkdev_persist(dev)) {
        *dev = *snapshot;
        return;
    }
    uint16_t local_before = dev->pairing.key_epoch;
    bool pending_was_rekey = false;
    if (pending_len > 0 && peer_epoch <= local_before) {
        struct ajp1_cbor_node nodes[24];
        size_t used = 0;
        int64_t event = -1, level = 0;
        if (ajp1_cbor_decode(pt + 12, pending_len, nodes, 24, &used) ==
                AJP1_OK &&
            nodes[0].type == AJP1_CBOR_MAP) {
            long e = ajp1_cbor_map_get(nodes, 0, 1);
            long l = ajp1_cbor_map_get(nodes, 0, 3);
            if (e >= 0 && nodes[e].type == AJP1_CBOR_UINT)
                event = nodes[e].i;
            if (l >= 0 && nodes[l].type == AJP1_CBOR_UINT)
                level = nodes[l].i;
        }
        if (event == AJP1_CMD_REKEY) {
            struct ajp1_rekey_msg msg;
            if (ajp1_rekey_parse(pt + 12, pending_len, true, &msg)) {
                pending_was_rekey = true;
                struct ajp1_rekey_dev snap2 = *dev;
                ajp1_rkdev_handle_request(dev, &msg, frame_epoch, hdr->boot,
                               true, now_ms, &snap2);
            } else {
                dev->stat.rekey_rejected++;
            }
        } else if (event >= 0x40 && event <= 0x46 &&
                   !dev->repairing && !dev->safety_fault) {
            struct ajp1_rekey_dev snap2 = *dev;
            ajp1_rkdev_execute_command(dev, (uint8_t)event, pt + 12, pending_len,
                            frame_epoch, hdr, (uint8_t)level, now_ms,
                            &snap2);
        } else {
            dev->stat.rx_bad_cbor++;
        }
    }
    /* peer_epoch 自检（§8.6 第 6 条/§9） */
    if (peer_epoch > local_before) {
        if (!dev->repairing) {
            dev->repairing = true;
            if (!ajp1_rkdev_persist(dev))
                *dev = *snapshot;
            else
                ajp1_rkdev_notify_state(dev);
        }
    } else if (!pending_was_rekey) {
        if (peer_epoch < dev->pairing.key_epoch && dev->old_retained &&
            dev->tuple_valid) {
            struct ajp1_rekey_dev snap2 = *dev;
            (void)send_reply_old_space(dev, &snap2);
        } else if (peer_epoch == dev->pairing.key_epoch &&
                   dev->state == AJP1_RK_PENDING) {
            struct ajp1_rekey_dev snap2 = *dev;
            commit_confirmed(dev, &snap2);
        }
    }
    /* 首条新 epoch 下行帧确认（ACK 形态） */
    if (frame_epoch == dev->pairing.key_epoch &&
        dev->state == AJP1_RK_PENDING && peer_epoch >= local_before &&
        !pending_was_rekey) {
        struct ajp1_rekey_dev snap2 = *dev;
        commit_confirmed(dev, &snap2);
    }
    dev->stat.rx_ok++;
    if (dev->cfg.on_ack)
        dev->cfg.on_ack(dev->cfg.user, ack_seq, ack_boot, status,
                        error, peer_epoch, new_channel);
}

void ajp1_rekey_dev_rx(struct ajp1_rekey_dev *dev, const uint8_t *frame,
                       size_t len, uint64_t now_ms)
{
    if (!dev || !frame)
        return;
    struct ajp1_hdr hdr;
    if (ajp1_frame_parse(frame, len, &hdr) != AJP1_OK ||
        memcmp(hdr.peer_id, dev->pairing.dev_node_id, 6) != 0 ||
        !(hdr.flags & AJP1_FL_DOWN) ||
        (hdr.type != AJP1_FT_DATA && hdr.type != AJP1_FT_ACK)) {
        dev->stat.rx_bad_frame++;
        return;
    }
    struct ajp1_rekey_dev snapshot = *dev;
    uint8_t pt[AJP1_MAX_PAYLOAD];
    uint16_t frame_epoch = 0;
    if (!authenticate_down(dev, frame, len, &hdr, pt, &frame_epoch)) {
        /* 认证/窗口拒绝：基线推进保留（与网关同口径），
         * 平台层周期落盘；敏感推进在各处理路径内落盘。 */
        return;
    }
    if (hdr.type == AJP1_FT_ACK) {
        rx_ack(dev, &hdr, pt, frame_epoch, now_ms, &snapshot);
        return;
    }
    /* 下行 Data 命令 */
    struct ajp1_cbor_node nodes[48];
    size_t used = 0;
    int64_t event = -1, level = -1;
    bool ok = ajp1_cbor_decode(pt, hdr.len, nodes, 48, &used) ==
                  AJP1_OK &&
              nodes[0].type == AJP1_CBOR_MAP;
    if (ok) {
        long e = ajp1_cbor_map_get(nodes, 0, 1);
        long l = ajp1_cbor_map_get(nodes, 0, 3);
        if (e >= 0 && nodes[e].type == AJP1_CBOR_UINT)
            event = nodes[e].i;
        if (l >= 0 && nodes[l].type == AJP1_CBOR_UINT)
            level = nodes[l].i;
        ok = event >= 0 && level >= 0 && level <= 3 &&
             level == AJP1_FLAGS_LEVEL(hdr.flags);
    }
    if (!ok) {
        dev->stat.rx_bad_cbor++;
        return;
    }
    if (event == AJP1_CMD_REKEY) {
        struct ajp1_rekey_msg msg;
        if (!ajp1_rekey_parse(pt, hdr.len, true, &msg)) {
            dev->stat.rekey_rejected++;
            *dev = snapshot;
            return;
        }
        ajp1_rkdev_handle_request(dev, &msg, frame_epoch, hdr.boot, false,
                       now_ms, &snapshot);
        dev->stat.rx_ok++;
        return;
    }
    if (event < 0x40 || event > 0x46) {
        dev->stat.rx_bad_cbor++; /* 上行事件/未知命令下行非法 */
        return;
    }
    /* 首条新 epoch 下行帧：先确认闭环再执行命令 */
    if (frame_epoch == dev->pairing.key_epoch &&
        dev->state == AJP1_RK_PENDING) {
        struct ajp1_rekey_dev snap2 = *dev;
        commit_confirmed(dev, &snap2);
        if (dev->state == AJP1_RK_PENDING)
            return; /* 落盘失败回滚，不执行命令 */
    }
    if (dev->repairing || dev->safety_fault)
        return;
    ajp1_rkdev_execute_command(dev, (uint8_t)event, pt, hdr.len, frame_epoch,
                    &hdr, (uint8_t)level, now_ms, &snapshot);
    dev->stat.rx_ok++;
}
