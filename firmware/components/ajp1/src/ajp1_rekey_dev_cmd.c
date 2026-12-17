/*
 * AJP1 设备侧下行命令执行（线级 v0.4 §8.3/§8.6）：普通命令
 * 去重环、command_result(27) 回执、pending_cmd 内嵌命令
 * 分发（0x45 转 Rekey 请求处理）。敏感帧先落盘口径在
 * ajp1_rekey_dev_rx.c 的 ACK 路径统一执行。
 */
#include "ajp1_rekey_dev_internal.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_frame.h"

static bool reencode_node(const struct ajp1_cbor_node *nodes, size_t idx,
                          struct ajp1_cbor_writer *w, size_t *next)
{
    const struct ajp1_cbor_node *n = &nodes[idx];
    size_t cur = idx + 1;
    switch (n->type) {
    case AJP1_CBOR_UINT:
        ajp1_cbor_put_uint(w, (uint64_t)n->i);
        break;
    case AJP1_CBOR_BYTES:
        ajp1_cbor_put_bytes(w, n->bytes, n->len);
        break;
    case AJP1_CBOR_BOOL:
        ajp1_cbor_put_bool(w, n->i != 0);
        break;
    case AJP1_CBOR_MAP:
        ajp1_cbor_put_map_hdr(w, n->count);
        for (uint32_t i = 0; i < n->count * 2; i++) {
            size_t nx;
            if (!reencode_node(nodes, cur, w, &nx))
                return false;
            cur = nx;
        }
        break;
    default:
        return false;
    }
    *next = cur;
    return !w->err;
}

/* 执行下行命令并回 command_result。去重记录+窗口先落盘
 * 后执行（§4.3）；correlation 为承载帧 hub_boot||hub_seq。 */
void ajp1_rkdev_execute_command(struct ajp1_rekey_dev *dev, uint8_t cmd_event,
                            const uint8_t *pt, size_t pt_len,
                            uint16_t frame_epoch,
                            const struct ajp1_hdr *hdr, uint8_t level,
                            uint64_t now_ms,
                            const struct ajp1_rekey_dev *snapshot)
{
    struct ajp1_cbor_node nodes[48];
    size_t used = 0;
    if (ajp1_cbor_decode(pt, pt_len, nodes, 48, &used) != AJP1_OK ||
        nodes[0].type != AJP1_CBOR_MAP) {
        dev->stat.rx_bad_cbor++;
        return;
    }
    long data_idx = ajp1_cbor_map_get(nodes, 0, 2);
    uint8_t data_buf[128];
    size_t data_len = 0;
    if (data_idx >= 0) {
        struct ajp1_cbor_writer w;
        ajp1_cbor_writer_init(&w, data_buf, sizeof(data_buf));
        size_t next;
        if (nodes[data_idx].type != AJP1_CBOR_MAP ||
            !reencode_node(nodes, (size_t)data_idx, &w, &next)) {
            dev->stat.rx_bad_cbor++;
            return;
        }
        data_len = ajp1_cbor_writer_finish(&w);
        if (data_len == 0) {
            dev->stat.rx_bad_cbor++;
            return;
        }
    }
    /* 去重（300 秒内同 message_id 不重复执行） */
    for (size_t i = 0; i < AJP1_REKEY_DEV_CMD_DEDUP; i++) {
        const struct ajp1_rekey_dev_cmd_seen *e = &dev->cmd_seen[i];
        if (e->used && e->epoch == frame_epoch &&
            e->hub_boot == hdr->boot && e->hub_seq == hdr->seq &&
            now_ms >= e->seen_ms && now_ms - e->seen_ms < CMD_DEDUP_MS) {
            dev->stat.rx_cmd_dup++;
            return;
        }
    }
    struct ajp1_rekey_dev_cmd_seen *slot =
        &dev->cmd_seen[dev->cmd_seen_head];
    slot->used = true;
    slot->epoch = frame_epoch;
    slot->hub_boot = hdr->boot;
    slot->hub_seq = hdr->seq;
    slot->seen_ms = now_ms;
    dev->cmd_seen_head = (uint8_t)((dev->cmd_seen_head + 1) %
                                   AJP1_REKEY_DEV_CMD_DEDUP);
    if (!ajp1_rkdev_persist(dev)) {
        *dev = *snapshot;
        return;
    }
    uint8_t correlation[6] = {
        (uint8_t)(hdr->boot >> 8), (uint8_t)hdr->boot,
        (uint8_t)(hdr->seq >> 24), (uint8_t)(hdr->seq >> 16),
        (uint8_t)(hdr->seq >> 8),  (uint8_t)hdr->seq,
    };
    bool ok = dev->cfg.on_command &&
              dev->cfg.on_command(dev->cfg.user, cmd_event,
                                  data_len ? data_buf : NULL, data_len,
                                  correlation, level);
    dev->stat.rx_cmd++;
    /* command_result(27) 对账（§8.6/§9 correlation） */
    uint8_t result[64];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, result, sizeof(result));
    ajp1_cbor_put_map_hdr(&w, 3);
    ajp1_cbor_put_uint(&w, 20);
    ajp1_cbor_put_bytes(&w, correlation, 6);
    ajp1_cbor_put_uint(&w, 21);
    ajp1_cbor_put_uint(&w, ok ? 0 : 1);
    ajp1_cbor_put_uint(&w, 22);
    ajp1_cbor_put_uint(&w, ok ? 0 : 0x06);
    size_t rlen = ajp1_cbor_writer_finish(&w);
    if (rlen > 0)
        (void)ajp1_rekey_dev_send_event(dev, 27, result, rlen, 0,
                                        false, now_ms, NULL);
}

/* 下行认证：新 epoch -> 旧 epoch 试解（§8.6 第 6 条），
 * boot 基线/重放窗口按命中 epoch 推进。成功填 pt/epoch。 */
