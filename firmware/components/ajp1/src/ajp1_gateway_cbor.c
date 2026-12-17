/*
 * AJP1 网关 CBOR 校验辅助与 Discover 处理（线级 v0.4
 * §6/§8.3）：cap map 解析、必填 data 键掩码、发现帧回调。
 * Data/Probe 上行在 ajp1_gateway_data.c。
 */
#include "ajp1_gateway.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_gateway_internal.h"

/* ---------------- CBOR 校验辅助 ---------------- */

/* cap map（§6/§8.3）：{0:ble,1:battery,2:relay,3:local_alarm,
 * 4:schema_version}，键可缺省（保留原值），类型错返回 false。 */
bool ajp1_gw_parse_cap_map(const struct ajp1_cbor_node *nodes, long map_idx,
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

bool ajp1_gw_node_uint(const struct ajp1_cbor_node *nodes, long idx,
                      int64_t max, int64_t *out)
{
    if (idx < 0 || nodes[idx].type != AJP1_CBOR_UINT ||
        nodes[idx].i > max)
        return false;
    *out = nodes[idx].i;
    return true;
}

/* §8.3 每事件必填 data 键位掩码（键号 <32）。 */
uint32_t ajp1_gw_required_data_mask(uint8_t event)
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
              ajp1_gw_node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 0), 6, &dev_type) &&
              ajp1_gw_node_uint(nodes, ajp1_cbor_map_get(nodes, 0, 2), 0xFFFF, &fw);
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
    if (ok && (cap_idx < 0 || !ajp1_gw_parse_cap_map(nodes, cap_idx, &caps)))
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

