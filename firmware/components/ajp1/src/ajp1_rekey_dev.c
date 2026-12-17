/*
 * AJP1 设备侧 Rekey 状态机上行侧（线级 v0.4 §8.6/§4.1/§4.2）：
 * 初始化/冷启动世代切换、业务事件与 Probe 发送（冻结线/
 * REPAIRING/安全故障/WRAP 自检禁发）、24 小时安全故障 tick。
 * 下行处理在 ajp1_rekey_dev_rx.c，序列化在
 * ajp1_rekey_dev_ser.c。参考设备复用本状态机。
 */
#include "ajp1_rekey.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_keys.h"
#include "ajp1_rekey_dev_internal.h"

void ajp1_rkdev_ctx(const struct ajp1_rekey_dev *dev, uint16_t epoch,
                    struct ajp1_session_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->device_key, dev->pairing.device_key, 32);
    memcpy(ctx->home_id, dev->pairing.home_id, AJP1_HOME_ID_LEN);
    memcpy(ctx->hub_node, dev->pairing.hub_node_id, 6);
    memcpy(ctx->dev_node, dev->pairing.dev_node_id, 6);
    ctx->key_epoch = epoch;
}

void ajp1_rkdev_notify_state(struct ajp1_rekey_dev *dev)
{
    if (dev->cfg.on_state)
        dev->cfg.on_state(dev->cfg.user, dev->state,
                          dev->pairing.key_epoch, dev->repairing,
                          dev->safety_fault);
}

bool ajp1_rkdev_persist(struct ajp1_rekey_dev *dev)
{
    if (dev->cfg.persist && dev->cfg.persist(dev->cfg.user))
        return true;
    dev->stat.persist_fail++;
    return false;
}

bool ajp1_rkdev_sender_ok(const struct ajp1_rekey_dev *dev,
                          bool *wrap_flag_out)
{
    struct ajp1_send_check chk = ajp1_wrap_sender_check(
        dev->epoch_start_available, dev->epoch_start_counter,
        dev->boot_counter);
    if (chk.allowed && wrap_flag_out)
        *wrap_flag_out = chk.wrap_flag;
    return chk.allowed;
}

bool ajp1_rkdev_seal_send(struct ajp1_rekey_dev *dev, uint8_t type,
                          uint8_t flags, uint16_t epoch, uint32_t seq,
                          const uint8_t *pt, size_t pt_len)
{
    struct ajp1_session_ctx ctx;
    ajp1_rkdev_ctx(dev, epoch, &ctx);
    uint8_t key[AJP1_AES_KEY_LEN];
    uint16_t boot = (uint16_t)dev->boot_counter;
    bool key_ok = ajp1_session_key(&ctx, AJP1_DIR_UP, boot, key);
    ajp1_memzero(&ctx, sizeof(ctx));
    if (!key_ok)
        return false;
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = type;
    hdr.flags = flags;
    hdr.ttl = 1;
    memcpy(hdr.peer_id, dev->pairing.dev_node_id, 6);
    hdr.boot = boot;
    hdr.seq = seq;
    hdr.len = (uint16_t)pt_len;
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_frame_seal(key, &hdr, pt, pt_len,
                               frame, sizeof(frame));
    ajp1_memzero(key, sizeof(key));
    if (n == 0 || !dev->cfg.send)
        return false;
    return dev->cfg.send(dev->cfg.user, dev->pairing.hub_mac,
                         frame, n);
}

void ajp1_rekey_dev_init(struct ajp1_rekey_dev *dev,
                         const struct ajp1_rekey_dev_cfg *cfg,
                         const struct ajp1_pairing_record *pairing,
                         uint32_t boot_counter)
{
    memset(dev, 0, sizeof(*dev));
    dev->cfg = *cfg;
    dev->pairing = *pairing;
    dev->state = AJP1_RK_OLD_ACTIVE;
    dev->boot_counter = boot_counter;
    dev->epoch_start_counter = boot_counter;
    dev->epoch_start_available = true;
    ajp1_replay_reset(&dev->replay_down, 0);
    ajp1_replay_reset(&dev->old_replay_down, 0);
}

void ajp1_rekey_dev_cold_boot(struct ajp1_rekey_dev *dev,
                              uint32_t boot_counter)
{
    if (boot_counter == dev->boot_counter)
        return; /* 深睡唤醒续用，不走冷启动切换 */
    dev->boot_counter = boot_counter;
    dev->up_seq = 0;     /* 新 boot 世代 seq 归零（§4.1） */
    dev->old_up_seq = 0; /* 旧空间冷启动后从 0 起算（§8.6 第 6 条） */
}

/* 上行发送公共门控：REPAIRING/安全故障/冻结线/WRAP 自检。
 * 冻结线后停发旧 epoch 一切加密帧含 Probe（§4.2）；新 epoch
 * seq 空间独立，提交后 up_seq 已重置不受旧冻结影响。 */
static bool tx_gate(struct ajp1_rekey_dev *dev, bool *wrap_out)
{
    if (dev->repairing || dev->safety_fault ||
        dev->up_seq >= AJP1_SEQ_FREEZE ||
        !ajp1_rkdev_sender_ok(dev, wrap_out)) {
        dev->stat.tx_blocked++;
        return false;
    }
    return true;
}

bool ajp1_rekey_dev_send_event(struct ajp1_rekey_dev *dev, uint8_t event,
                               const uint8_t *data_cbor, size_t data_len,
                               uint8_t level, bool ack_req,
                               uint64_t now_ms, uint32_t *seq_out)
{
    (void)now_ms;
    if (!dev || event > 29 || level > 3 ||
        data_len > AJP1_MAX_PAYLOAD - 16 ||
        (data_len > 0 && !data_cbor))
        return false;
    if (data_len > 0) {
        struct ajp1_cbor_node nodes[48];
        size_t used = 0;
        if (ajp1_cbor_decode(data_cbor, data_len, nodes, 48, &used) !=
                AJP1_OK ||
            nodes[0].type != AJP1_CBOR_MAP)
            return false;
    }
    bool wrap = false;
    if (!tx_gate(dev, &wrap))
        return false;
    uint8_t pt[AJP1_MAX_PAYLOAD];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, pt, sizeof(pt));
    ajp1_cbor_put_map_hdr(&w, data_len > 0 ? 4 : 3);
    ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, dev->cfg.device_type);
    ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, event);
    if (data_len > 0) {
        ajp1_cbor_put_uint(&w, 2);
        if (w.len + data_len > w.cap)
            w.err = true;
        else {
            memcpy(w.buf + w.len, data_cbor, data_len);
            w.len += data_len;
        }
    }
    ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, level);
    size_t pt_len = ajp1_cbor_writer_finish(&w);
    if (pt_len == 0)
        return false;
    uint32_t seq = dev->up_seq++; /* 发送失败也消耗，防 Nonce 复用 */
    uint8_t flags = (uint8_t)((dev->cfg.sleep_flag ? AJP1_FL_SLEEP : 0) |
                              ((level & 3u) << 1) |
                              (ack_req ? AJP1_FL_ACK_REQ : 0) |
                              (wrap ? AJP1_FL_WRAP : 0));
    bool sent = ajp1_rkdev_seal_send(dev, AJP1_FT_DATA, flags,
                                     dev->pairing.key_epoch, seq,
                                     pt, pt_len);
    if (sent)
        dev->stat.tx_event++;
    if (seq_out)
        *seq_out = seq;
    return sent;
}

bool ajp1_rekey_dev_send_probe(struct ajp1_rekey_dev *dev,
                               uint64_t now_ms)
{
    (void)now_ms;
    if (!dev)
        return false;
    bool wrap = false;
    if (!tx_gate(dev, &wrap))
        return false;
    uint32_t seq = dev->up_seq++;
    uint8_t flags = (uint8_t)((dev->cfg.sleep_flag ? AJP1_FL_SLEEP : 0) |
                              AJP1_FL_ACK_REQ |
                              (wrap ? AJP1_FL_WRAP : 0));
    return ajp1_rkdev_seal_send(dev, AJP1_FT_PROBE, flags,
                                dev->pairing.key_epoch, seq,
                                dev->pairing.hub_node_id, 6);
}

void ajp1_rekey_dev_tick(struct ajp1_rekey_dev *dev, uint64_t now_ms)
{
    if (!dev || !dev->frozen_req_seen ||
        dev->state != AJP1_RK_PENDING || dev->safety_fault)
        return;
    if (now_ms < dev->frozen_first_req_ms) {
        /* 时钟重置（monotonic 归零）：重新起算，不误判故障。
         * 平台层周期落盘会保存新锚点。 */
        dev->frozen_first_req_ms = now_ms;
        return;
    }
    if (now_ms - dev->frozen_first_req_ms >= AJP1_REKEY_FAULT_MS) {
        /* 冻结线后已收到已认证请求满 24 小时未收敛（§4.2）：
         * 进安全故障停发业务；Rekey 回复重传仍允许以便收敛
         * 后自动解除（见 rx 路径）。纯静默不计数不故障。 */
        dev->safety_fault = true;
        (void)ajp1_rkdev_persist(dev);
        ajp1_rkdev_notify_state(dev);
    }
}
