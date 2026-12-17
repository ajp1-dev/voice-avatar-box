/*
 * AJP1 网关下行侧（线级 v0.4 §5/§8.6/§13）：信标构造发送、命令
 * 下行与对账队列过期、配对窗口透传、本地吊销。收帧分发在
 * ajp1_gateway.c，共享小工具见 ajp1_gateway_internal.h。
 */
#include "ajp1_gateway.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"
#include "ajp1_gateway_internal.h"
#include "ajp1_keys.h"

bool ajp1_gateway_open_pair_window(struct ajp1_gateway *gw,
                                   const char code[AJP1_PAIR_CODE_LEN],
                                   uint64_t now_ms, uint32_t window_ms)
{
    if (!gw)
        return false;
    return ajp1_pair_hub_open_window(&gw->pair, code, now_ms, window_ms);
}

void ajp1_gateway_close_pair_window(struct ajp1_gateway *gw)
{
    if (gw)
        ajp1_pair_hub_close_window(&gw->pair);
}

/* 信标（§5 L2 形态）：凭证 = hub Ed25519 公钥 32B，载荷
 * channel || pair_window || hub_caps，广播发送。 */
bool ajp1_gateway_send_beacon(struct ajp1_gateway *gw)
{
    if (!gw || !gw->cfg.send)
        return false;
    uint8_t pubkey[AJP1_ED25519_PUB_LEN];
    if (!ajp1_ed25519_pubkey(gw->cfg.hub_ed_priv, pubkey))
        return false;
    uint8_t payload3[3] = {
        gw->cfg.channel,
        gw->pair.window_open ? 1 : 0,
        gw->cfg.hub_caps,
    };
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_BEACON;
    hdr.flags = 0;
    hdr.ttl = 1;
    memcpy(hdr.peer_id, gw->cfg.hub_node_id, 6);
    hdr.boot = (uint16_t)gw->cfg.hub_boot_counter;
    hdr.seq = gw->beacon_seq;
    hdr.len = 3 + AJP1_ED25519_PUB_LEN;
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_beacon_sign(gw->cfg.hub_ed_priv, &hdr, payload3,
                                pubkey, sizeof(pubkey),
                                frame, sizeof(frame));
    if (n == 0)
        return false;
    static const uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF,
                                         0xFF, 0xFF, 0xFF};
    if (!gw->cfg.send(gw->cfg.user, broadcast, frame, n))
        return false; /* 同一信标可原样重发，seq 不递增 */
    gw->beacon_seq++;
    gw->stat.tx_beacon++;
    return true;
}

bool ajp1_gateway_send_command(struct ajp1_gateway *gw,
                               const uint8_t node_id[6], uint8_t cmd_event,
                               const uint8_t *data_cbor, size_t data_len,
                               uint8_t level, uint64_t now_ms,
                               uint32_t ttl_ms,
                               uint8_t correlation_out[6])
{
    if (!gw || !node_id || level > 3)
        return false;
    if (cmd_event < 0x40 || cmd_event > 0x46)
        return false;
    if (cmd_event == AJP1_CMD_REKEY) {
        /* Rekey（§8.6）：data/level 由状态机定，调用方不得
         * 自带；登记对账槽后发起/加入事务，收敛时整组完成，
         * 过期口径与其它命令一致。 */
        if (data_len > 0 || level != 0)
            return false;
        struct ajp1_device_record *rrec =
            ajp1_registry_find(gw->registry, node_id);
        if (!rrec)
            return false;
        struct ajp1_gateway_cmd *rslot = NULL;
        for (size_t i = 0; i < AJP1_GATEWAY_CMD_QUEUE; i++)
            if (!gw->cmds[i].used) {
                rslot = &gw->cmds[i];
                break;
            }
        if (!rslot)
            return false; /* 对账队列满，不发起事务 */
        uint8_t corr[6];
        if (!ajp1_gateway_rekey_start(gw, node_id, now_ms, corr))
            return false;
        rslot->used = true;
        rslot->is_rekey = true;
        memcpy(rslot->node_id, node_id, 6);
        memcpy(rslot->correlation, corr, 6);
        rslot->expires_ms = now_ms + ttl_ms;
        if (correlation_out)
            memcpy(correlation_out, corr, 6);
        return true;
    }
    if (data_len > AJP1_GATEWAY_CMD_DATA_MAX ||
        (data_len > 0 && !data_cbor))
        return false;
    if (data_len > 0) {
        /* data 必须是 CBOR map（§8.6），组帧前先验 */
        struct ajp1_cbor_node nodes[48];
        size_t used = 0;
        if (ajp1_cbor_decode(data_cbor, data_len, nodes, 48, &used) !=
                AJP1_OK ||
            nodes[0].type != AJP1_CBOR_MAP)
            return false;
    }
    struct ajp1_device_record *rec =
        ajp1_registry_find(gw->registry, node_id);
    if (!rec)
        return false;
    struct ajp1_gateway_cmd *slot = NULL;
    for (size_t i = 0; i < AJP1_GATEWAY_CMD_QUEUE; i++)
        if (!gw->cmds[i].used) {
            slot = &gw->cmds[i];
            break;
        }
    if (!slot)
        return false; /* 对账队列满，不消耗 down_seq */

    /* 顶层 CBOR {0:device_type, 1:cmd, 2:data?, 3:level}（§8.6） */
    uint8_t pt[AJP1_GATEWAY_CMD_DATA_MAX + 16];
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, pt, sizeof(pt));
    ajp1_cbor_put_map_hdr(&w, data_len > 0 ? 4 : 3);
    ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, rec->device_type);
    ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, cmd_event);
    if (data_len > 0) {
        ajp1_cbor_put_uint(&w, 2);
        if (w.len + data_len > w.cap) {
            w.err = true;
        } else {
            memcpy(w.buf + w.len, data_cbor, data_len);
            w.len += data_len;
        }
    }
    ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, level);
    size_t pt_len = ajp1_cbor_writer_finish(&w);
    if (pt_len == 0)
        return false;

    uint32_t seq;
    bool wrap;
    if (!ajp1_gw_next_down_seq(gw, rec, &seq, &wrap))
        return false; /* WRAP 自检禁发 */
    struct ajp1_session_ctx ctx;
    ajp1_gw_session_ctx(gw, rec, &ctx);
    uint8_t key[AJP1_AES_KEY_LEN];
    uint16_t hub_boot = (uint16_t)gw->cfg.hub_boot_counter;
    bool key_ok = ajp1_session_key(&ctx, AJP1_DIR_DOWN, hub_boot, key);
    ajp1_memzero(&ctx, sizeof(ctx));
    if (!key_ok)
        return false;
    /* 下行路由（§11.3）：门控开且已学习经中继路由时内层
     * 置 bit6 并封装投递；否则直连。每次下发新分配 seq，
     * 直连/中继切换重发天然满足新 hub_seq 铁律（§11.2）。 */
    const uint8_t *via_relay = ajp1_gw_route_for(gw, rec);
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_DATA;
    hdr.flags = (uint8_t)(((level & 3u) << 1) | AJP1_FL_DOWN |
                          (wrap ? AJP1_FL_WRAP : 0) |
                          (via_relay ? AJP1_FL_RELAYED : 0));
    hdr.ttl = 1;
    memcpy(hdr.peer_id, rec->node_id, 6);
    hdr.boot = hub_boot;
    hdr.seq = seq;
    hdr.len = (uint16_t)pt_len;
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_frame_seal(key, &hdr, pt, pt_len,
                               frame, sizeof(frame));
    ajp1_memzero(key, sizeof(key));
    if (n == 0 || !gw->cfg.send)
        return false; /* seq 已消耗（防 Nonce 复用），不登记对账 */
    if (via_relay) {
        if (!ajp1_gw_relay_deliver(gw, via_relay, frame, n, level))
            return false;
    } else if (!gw->cfg.send(gw->cfg.user, rec->mac, frame, n)) {
        return false;
    }

    /* correlation = hub_boot(2B BE) || hub_seq(4B BE)（§9） */
    slot->used = true;
    slot->is_rekey = false;
    memcpy(slot->node_id, rec->node_id, 6);
    slot->correlation[0] = (uint8_t)(hub_boot >> 8);
    slot->correlation[1] = (uint8_t)hub_boot;
    slot->correlation[2] = (uint8_t)(seq >> 24);
    slot->correlation[3] = (uint8_t)(seq >> 16);
    slot->correlation[4] = (uint8_t)(seq >> 8);
    slot->correlation[5] = (uint8_t)seq;
    slot->expires_ms = now_ms + ttl_ms;
    if (correlation_out)
        memcpy(correlation_out, slot->correlation, 6);
    gw->stat.tx_cmd++;
    ajp1_gw_dirty(gw); /* down_seq 已推进 */
    return true;
}

void ajp1_gateway_tick(struct ajp1_gateway *gw, uint64_t now_ms)
{
    if (!gw)
        return;
    ajp1_pair_hub_tick(&gw->pair, now_ms);
    ajp1_gw_rekey_tick(gw, now_ms);
    for (size_t i = 0; i < AJP1_GATEWAY_CMD_QUEUE; i++) {
        struct ajp1_gateway_cmd *cmd = &gw->cmds[i];
        if (!cmd->used || now_ms < cmd->expires_ms)
            continue;
        uint8_t node_id[6], corr[6];
        memcpy(node_id, cmd->node_id, 6);
        memcpy(corr, cmd->correlation, 6);
        cmd->used = false;
        if (gw->cfg.on_command_done)
            /* status=2 过期，error_code=0x0D 命令已过期（§9） */
            gw->cfg.on_command_done(gw->cfg.user, node_id, corr, 2, 0x0D);
    }
}

bool ajp1_gateway_revoke(struct ajp1_gateway *gw,
                         const uint8_t node_id[6])
{
    if (!gw || !node_id)
        return false;
    if (!ajp1_registry_revoke(gw->registry, node_id))
        return false;
    /* 该设备未决命令立即以失败收尾，不等过期 */
    for (size_t i = 0; i < AJP1_GATEWAY_CMD_QUEUE; i++) {
        struct ajp1_gateway_cmd *cmd = &gw->cmds[i];
        if (cmd->used && memcmp(cmd->node_id, node_id, 6) == 0) {
            uint8_t corr[6];
            memcpy(corr, cmd->correlation, 6);
            cmd->used = false;
            if (gw->cfg.on_command_done)
                /* status=1 失败，error_code=0x07 设备已被吊销（§9） */
                gw->cfg.on_command_done(gw->cfg.user, node_id, corr,
                                        1, 0x07);
        }
    }
    for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
        if (gw->rollback_limit[i].used &&
            memcmp(gw->rollback_limit[i].node_id, node_id, 6) == 0)
            gw->rollback_limit[i].used = false;
        /* 被吊销者若是中继，清掉指向它的下行路由（§11.2） */
        struct ajp1_device_record *r = &gw->registry->devices[i];
        if (r->used && r->route_valid &&
            memcmp(r->route_relay_node, node_id, 6) == 0) {
            r->route_valid = false;
            memset(r->route_relay_node, 0, 6);
        }
    }
    ajp1_gw_emit_gen(gw, 30, node_id, 0, 0, false, 0);
    ajp1_gw_dirty(gw);
    return true;
}
