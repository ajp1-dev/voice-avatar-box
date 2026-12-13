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

static bool mac_usable(const uint8_t mac[6])
{
    static const uint8_t zero[6] = {0};
    static const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    return memcmp(mac, zero, 6) != 0 && memcmp(mac, ff, 6) != 0;
}

/* 0x08 路径（§4.1 boot 回滚触发性恢复）：定向通知 ACK REJECTED
 * 0x08 限流 1 条/5 分钟/设备，事件 32 限流 1 条/小时/设备带
 * observed_boot。不更新基线、不建窗口、不开配对窗口。 */
static void gw_rollback_path(struct ajp1_gateway *gw,
                             struct ajp1_device_record *rec,
                             const struct ajp1_hdr *hdr,
                             const uint8_t src_mac[6], uint64_t now_ms)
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
        const uint8_t *dest = mac_usable(src_mac) ? src_mac : rec->mac;
        if (ajp1_gw_send_ack(gw, rec, dest, hdr->seq, hdr->boot,
                             ACK_REJECTED, ERR_BOOT_ROLLBACK, 0,
                             (uint8_t)AJP1_FLAGS_LEVEL(hdr->flags))) {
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
 * Data/Probe 公共认证段：查表 -> AEAD -> boot 判定 -> 重放窗口。
 * 成功返回记录并填明文；失败已计数（含 0x08 路径）返回 NULL。
 * 注意：基线/窗口在 CBOR 校验前推进（顺序写死，坏 CBOR 帧同样
 * 消耗重放槽位），调用方在处理完后统一 ajp1_gw_dirty。
 */
static struct ajp1_device_record *gw_authenticate(
    struct ajp1_gateway *gw, const uint8_t *frame, size_t len,
    const struct ajp1_hdr *hdr, const uint8_t src_mac[6],
    uint64_t now_ms, uint8_t *pt_out)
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
        !(hdr->flags & AJP1_FL_WRAP)) {
        for (size_t i = 0; i < AJP1_REGISTRY_MAX_DEVICES; i++) {
            if (gw->rollback_limit[i].used &&
                memcmp(gw->rollback_limit[i].node_id, rec->node_id, 6) == 0) {
                if (gw->rollback_limit[i].last_trial_ms != NEVER_MS &&
                    now_ms - gw->rollback_limit[i].last_trial_ms < 10000u) {
                    gw->stat.rx_rollback++;
                    return NULL;
                }
                gw->rollback_limit[i].last_trial_ms = now_ms;
                break;
            }
        }
    }
    struct ajp1_session_ctx ctx;
    ajp1_gw_session_ctx(gw, rec, &ctx);
    uint8_t key[AJP1_AES_KEY_LEN];
    bool key_ok = ajp1_session_key(&ctx, AJP1_DIR_UP, hdr->boot, key);
    ajp1_memzero(&ctx, sizeof(ctx));
    struct ajp1_hdr opened;
    enum ajp1_err e = key_ok ? ajp1_frame_open(key, frame, len, pt_out,
                                               AJP1_MAX_PAYLOAD, &opened)
                             : AJP1_ERR_CRYPTO;
    ajp1_memzero(key, sizeof(key));
    if (e != AJP1_OK) {
        gw->stat.rx_aead_fail++;
        return NULL;
    }
    /* 已认证：链路 MAC 以本帧源为准（BLE 地址轮换不影响身份） */
    if (mac_usable(src_mac))
        memcpy(rec->mac, src_mac, 6);
    enum ajp1_boot_verdict verdict = ajp1_boot_judge(
        &rec->baseline_up, true, hdr->boot,
        (hdr->flags & AJP1_FL_WRAP) != 0);
    if (verdict == AJP1_BOOT_ROLLBACK ||
        verdict == AJP1_BOOT_SECOND_WRAP ||
        verdict == AJP1_BOOT_POST_WRAP_HIGH) {
        gw_rollback_path(gw, rec, hdr, src_mac, now_ms);
        return NULL;
    }
    ajp1_boot_baseline_apply(&rec->baseline_up, verdict, hdr->boot);
    if (verdict == AJP1_BOOT_WRAP_REBUILD ||
        !rec->replay_up.established ||
        rec->replay_up.boot != hdr->boot)
        ajp1_replay_reset(&rec->replay_up, hdr->boot);
    enum ajp1_replay_verdict rv =
        ajp1_replay_check_and_mark(&rec->replay_up, hdr->boot, hdr->seq);
    if (rv != AJP1_REPLAY_ACCEPT) {
        gw->stat.rx_replay++; /* 重复/超窗幂等丢弃 */
        ajp1_gw_dirty(gw);    /* 基线可能已推进 */
        return NULL;
    }
    rec->last_seen_ms = now_ms;
    rec->online = true;
    return rec;
}

/* ---------------- CBOR 校验辅助 ---------------- */

/* cap map（§6/§8.3）：{0:ble,1:battery,2:relay,3:local_alarm,
 * 4:schema_version}，键可缺省（保留原值），类型错返回 false。 */
static bool parse_cap_map(const struct ajp1_cbor_node *nodes, long map_idx,
                          struct ajp1_caps *caps)
{
    if (map_idx < 0 || nodes[map_idx].type != AJP1_CBOR_MAP)
        return false;
    static const struct { int64_t key; size_t off; } bool_keys[4] = {
        {0, offsetof(struct ajp1_caps, ble)},
        {1, offsetof(struct ajp1_caps, battery)},
        {2, offsetof(struct ajp1_caps, relay)},
        {3, offsetof(struct ajp1_caps, local_alarm)},
    };
    for (int i = 0; i < 4; i++) {
        long v = ajp1_cbor_map_get(nodes, (size_t)map_idx, bool_keys[i].key);
        if (v < 0)
            continue;
        if (nodes[v].type != AJP1_CBOR_BOOL)
            return false;
        *(bool *)((uint8_t *)caps + bool_keys[i].off) = nodes[v].i != 0;
    }
    long schema = ajp1_cbor_map_get(nodes, (size_t)map_idx, 4);
    if (schema >= 0) {
        if (nodes[schema].type != AJP1_CBOR_UINT || nodes[schema].i > 255)
            return false;
        caps->schema_version = (uint8_t)nodes[schema].i;
    }
    return true;
}

static bool node_uint(const struct ajp1_cbor_node *nodes, long idx,
                      int64_t max, int64_t *out)
{
    if (idx < 0 || nodes[idx].type != AJP1_CBOR_UINT ||
        nodes[idx].i > max)
        return false;
    *out = nodes[idx].i;
    return true;
}

/* §8.3 每事件必填 data 键位掩码（键号 <32）。 */
static uint32_t required_data_mask(uint8_t event)
{
    /* 键号：0 room 1 conf 3 slot 4 mode 5 temperature 6 humidity
     * 7 value 8 alarm 10 state 11 bri 13 planned_time 14 tz_offset
     * 17 bat 20 correlation 21 status 24 event_id 25 cancel_reason */
    switch (event) {
    case 0: case 1: case 4: case 12: case 13: case 23:
        return 1u << 0;                              /* room */
    case 2: case 3:
        return (1u << 0) | (1u << 1);                /* room, conf */
    case 5: case 6: case 7:
        return 1u << 10;                             /* state */
    case 8:
        return (1u << 0) | (1u << 5);                /* room, temp */
    case 9:
        return (1u << 0) | (1u << 6);                /* room, humidity */
    case 10: case 11:
        return (1u << 0) | (1u << 7) | (1u << 8);    /* room,value,alarm */
    case 14: case 16: case 17: case 20: case 21:
        return 1u << 3;                              /* slot */
    case 15:
        return (1u << 3) | (1u << 13) | (1u << 14);  /* missed（网关生成） */
    case 19:
        return (1u << 24) | (1u << 25);              /* cancel */
    case 22:
        return 1u << 17;                             /* bat */
    case 27:
        return (1u << 20) | (1u << 21);              /* command_result */
    case 28:
        return (1u << 3) | (1u << 4);                /* slot, mode */
    case 29:
        return 1u << 11;                             /* bri */
    default: /* 18 sos / 24 online / 25 offline / 26 heartbeat */
        return 0;
    }
}

/* ---------------- Data 上行 ---------------- */

void ajp1_gw_rx_data(struct ajp1_gateway *gw, const uint8_t *frame,
                       size_t len, const struct ajp1_hdr *hdr,
                       const uint8_t src_mac[6], uint64_t now_ms)
{
    uint8_t pt[AJP1_MAX_PAYLOAD];
    struct ajp1_device_record *rec =
        gw_authenticate(gw, frame, len, hdr, src_mac, now_ms, pt);
    if (!rec)
        return;
    /* 此后无论 CBOR 好坏，基线/窗口已推进，处理完统一 dirty。 */
    struct ajp1_cbor_node nodes[96];
    size_t used = 0;
    int64_t dev_type, event, level;
    bool ok = ajp1_cbor_decode(pt, hdr->len, nodes, 96, &used) == AJP1_OK &&
              nodes[0].type == AJP1_CBOR_MAP &&
              node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 0), 6, &dev_type) &&
              node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 1), 0xFF, &event) &&
              node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 3), 3, &level);
    /* 事件枚举：设备上报 0-29；命令区 0x40-0x46 上行一律丢弃
     * （含 0x45 Rekey 回复，本期未接状态机）；30-32 网关生成
     * 不上空口。level 必须与 flags 一致（§8.1）。 */
    if (ok && (event > 29 || level != AJP1_FLAGS_LEVEL(hdr->flags)))
        ok = false;
    long data_idx = ok ? ajp1_cbor_map_get(nodes, 0, 2) : -1;
    if (ok && data_idx >= 0 && nodes[data_idx].type != AJP1_CBOR_MAP)
        ok = false;
    if (ok) {
        uint32_t need = required_data_mask((uint8_t)event);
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
    if (ok && cap_idx >= 0 && !parse_cap_map(nodes, cap_idx, &caps))
        ok = false;
    /* command_result 字段类型（对账必需，§8.3 键 20/21/22） */
    const uint8_t *correlation = NULL;
    int64_t cmd_status = 0, cmd_error = 0;
    if (ok && event == 27) {
        long c = ajp1_cbor_map_get(nodes, (size_t)data_idx, 20);
        long s = ajp1_cbor_map_get(nodes, (size_t)data_idx, 21);
        long e = ajp1_cbor_map_get(nodes, (size_t)data_idx, 22);
        if (nodes[c].type != AJP1_CBOR_BYTES || nodes[c].len != 6 ||
            !node_uint(nodes, s, 1, &cmd_status) ||
            (e >= 0 && !node_uint(nodes, e, 0xFF, &cmd_error)))
            ok = false;
        else
            correlation = nodes[c].bytes;
    }
    if (!ok) {
        gw->stat.rx_bad_cbor++;
        ajp1_gw_dirty(gw);
        return;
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
    ev.event_id[6] = (uint8_t)(rec->key_epoch >> 8);
    ev.event_id[7] = (uint8_t)rec->key_epoch;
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
        const uint8_t *dest = mac_usable(src_mac) ? src_mac : rec->mac;
        (void)ajp1_gw_send_ack(gw, rec, dest, hdr->seq, hdr->boot,
                               stored ? ACK_STORED : ACK_RECEIVED, 0, 0,
                               (uint8_t)level);
    }
    ajp1_gw_dirty(gw);
}

/* ---------------- Probe（§10） ---------------- */

void ajp1_gw_rx_probe(struct ajp1_gateway *gw, const uint8_t *frame,
                        size_t len, const struct ajp1_hdr *hdr,
                        const uint8_t src_mac[6], uint64_t now_ms)
{
    uint8_t pt[AJP1_MAX_PAYLOAD];
    struct ajp1_device_record *rec =
        gw_authenticate(gw, frame, len, hdr, src_mac, now_ms, pt);
    if (!rec)
        return;
    if (hdr->len != 6 || memcmp(pt, gw->cfg.hub_node_id, 6) != 0) {
        gw->stat.rx_bad_frame++; /* target_hub 不符，静默丢弃 */
        ajp1_gw_dirty(gw);
        return;
    }
    gw->stat.rx_probe++;
    const uint8_t *dest = mac_usable(src_mac) ? src_mac : rec->mac;
    (void)ajp1_gw_send_ack(gw, rec, dest, hdr->seq, hdr->boot,
                           ACK_RECEIVED, 0, gw->cfg.channel, 0);
    ajp1_gw_dirty(gw);
}

/* ---------------- Discover（§6） ---------------- */

void ajp1_gw_rx_discover(struct ajp1_gateway *gw, const uint8_t *frame,
                           const struct ajp1_hdr *hdr)
{
    struct ajp1_cbor_node nodes[48];
    size_t used = 0;
    int64_t dev_type, fw;
    bool ok = ajp1_cbor_decode(frame + AJP1_HDR_LEN, hdr->len, nodes, 48,
                               &used) == AJP1_OK &&
              nodes[0].type == AJP1_CBOR_MAP &&
              node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 0), 6, &dev_type) &&
              node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 2), 0xFFFF, &fw);
    long model_idx = ok ? ajp1_cbor_map_get(nodes, 0, 1) : -1;
    char model[17] = {0};
    if (ok) {
        if (model_idx < 0 || nodes[model_idx].type != AJP1_CBOR_TEXT ||
            nodes[model_idx].len > 16)
            ok = false;
        else {
            for (uint32_t i = 0; i < nodes[model_idx].len; i++) {
                uint8_t ch = nodes[model_idx].bytes[i];
                if (ch < 0x20 || ch > 0x7E)
                    ok = false;
                model[i] = (char)ch;
            }
        }
    }
    struct ajp1_caps caps;
    memset(&caps, 0, sizeof(caps));
    long cap_idx = ok ? ajp1_cbor_map_get(nodes, 0, 3) : -1;
    if (ok && (cap_idx < 0 || !parse_cap_map(nodes, cap_idx, &caps)))
        ok = false;
    if (!ok) {
        gw->stat.rx_bad_cbor++;
        return;
    }
    gw->stat.rx_discover++;
    if (gw->cfg.on_discover)
        gw->cfg.on_discover(gw->cfg.user, hdr->peer_id,
                            (uint8_t)dev_type, model, (uint16_t)fw, &caps);
}

/* ---------------- 收帧分发 ---------------- */

