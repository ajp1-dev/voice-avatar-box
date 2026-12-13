/*
 * AJP1 帧头编解码与校验实现（线级 v0.4 §2）。
 * 校验口径：接收方对该帧类型不得置位的位必须拒绝（不是忽略）。
 */
#include "ajp1_frame.h"

#include <string.h>

void ajp1_hdr_encode(const struct ajp1_hdr *hdr, uint8_t out[AJP1_HDR_LEN])
{
    out[0] = AJP1_MAGIC;
    out[1] = (uint8_t)((AJP1_VERSION << 4) | (hdr->type & 0x0Fu));
    out[2] = hdr->flags;
    out[3] = hdr->ttl;
    memcpy(out + 4, hdr->peer_id, AJP1_NODE_ID_LEN);
    out[10] = (uint8_t)(hdr->boot >> 8);
    out[11] = (uint8_t)(hdr->boot & 0xFFu);
    out[12] = (uint8_t)(hdr->seq >> 24);
    out[13] = (uint8_t)(hdr->seq >> 16);
    out[14] = (uint8_t)(hdr->seq >> 8);
    out[15] = (uint8_t)(hdr->seq & 0xFFu);
    out[16] = (uint8_t)(hdr->len >> 8);
    out[17] = (uint8_t)(hdr->len & 0xFFu);
}

size_t ajp1_frame_trailer_len(uint8_t type, uint8_t pair_subtype)
{
    switch (type) {
    case AJP1_FT_BEACON:
        return AJP1_SIG_LEN;
    case AJP1_FT_DISCOVER:
        return 0;
    case AJP1_FT_PAIR:
        return (pair_subtype == AJP1_PAIR_FINISH_DEV ||
                pair_subtype == AJP1_PAIR_FINISH_HUB) ? AJP1_TAG_LEN : 0;
    default: /* Data/ACK/Probe/Relay 均为 AEAD 加密帧 */
        return AJP1_TAG_LEN;
    }
}

bool ajp1_len_allowed(uint8_t type, uint8_t pair_subtype, uint16_t len)
{
    switch (type) {
    case AJP1_FT_BEACON:
        /* 只许 35（L2/L3）或 123（L1），§2/§5 */
        return len == 35 || len == 123;
    case AJP1_FT_DISCOVER:
        return len >= 1 && len <= AJP1_MTU - AJP1_HDR_LEN; /* 1-232 */
    case AJP1_FT_PAIR:
        if (pair_subtype == AJP1_PAIR_FINISH_DEV ||
            pair_subtype == AJP1_PAIR_FINISH_HUB)
            return len >= 1 && len <= AJP1_MAX_PAYLOAD;    /* 1-216 */
        if (pair_subtype <= AJP1_PAIR_ERROR)
            return len >= 1 && len <= AJP1_MTU - AJP1_HDR_LEN;
        return false; /* 未知子类型 */
    case AJP1_FT_DATA:
    case AJP1_FT_ACK:
    case AJP1_FT_PROBE:
    case AJP1_FT_RELAY:
        /* Relay 外层 len = 内层整帧字节数且 <=216（§2）；
         * 内层帧自身合法性在拆封后另行 parse。 */
        return len <= AJP1_MAX_PAYLOAD;
    default:
        return false;
    }
}

bool ajp1_flags_allowed(uint8_t type, uint8_t flags)
{
    if (flags & AJP1_FL_RSVD)
        return false; /* bit7 非零一律拒收 */
    switch (type) {
    case AJP1_FT_BEACON:
        /* 全部固定 0：常电、level 00、无 ACK、上行占位、WRAP 0、bit6 0 */
        return flags == 0;
    case AJP1_FT_DISCOVER:
        /* bit0 按实际供电；其余全 0（dir 上行固定、WRAP 不适用） */
        return (flags & ~AJP1_FL_SLEEP) == 0;
    case AJP1_FT_PAIR:
        /* level 00、bit3 0、WRAP 0、bit6 0；dir 按发送方向；
         * 音箱方向（dir=1）bit0 填 0（音箱常电） */
        if (flags & (AJP1_FL_LEVEL | AJP1_FL_ACK_REQ |
                     AJP1_FL_WRAP | AJP1_FL_RELAYED))
            return false;
        if ((flags & AJP1_FL_DOWN) && (flags & AJP1_FL_SLEEP))
            return false;
        return true;
    case AJP1_FT_DATA:
        /* level/bit3/WRAP 按实情；bit6 只许下行由音箱置位 */
        if ((flags & AJP1_FL_RELAYED) && !(flags & AJP1_FL_DOWN))
            return false;
        return true;
    case AJP1_FT_ACK:
        /* bit0 0、bit3 0、dir 下行固定；level 继承被确认消息；
         * WRAP 按音箱回绕状态；bit6 按实际路径 */
        if (flags & (AJP1_FL_SLEEP | AJP1_FL_ACK_REQ))
            return false;
        if (!(flags & AJP1_FL_DOWN))
            return false;
        return true;
    case AJP1_FT_PROBE:
        /* level 00、bit3 1、dir 上行、bit6 0；WRAP 按设备回绕状态 */
        if (flags & (AJP1_FL_LEVEL | AJP1_FL_DOWN | AJP1_FL_RELAYED))
            return false;
        if (!(flags & AJP1_FL_ACK_REQ))
            return false;
        return true;
    case AJP1_FT_RELAY:
        /* bit3 0、bit6 0（经中继标志只在内层）；level=内层 level；
         * dir/WRAP 按外层发送方 */
        if (flags & (AJP1_FL_ACK_REQ | AJP1_FL_RELAYED))
            return false;
        return true;
    default:
        return false;
    }
}

enum ajp1_err ajp1_frame_parse(const uint8_t *buf, size_t total_len,
                               struct ajp1_hdr *hdr_out)
{
    if (!buf || !hdr_out)
        return AJP1_ERR_ARG;
    if (total_len < AJP1_HDR_LEN)
        return AJP1_ERR_TRUNCATED;
    if (total_len > AJP1_MTU)
        return AJP1_ERR_LEN; /* v1 MTU 250 写死，超限协议层拒绝 */
    if (buf[0] != AJP1_MAGIC)
        return AJP1_ERR_MAGIC;
    if ((buf[1] >> 4) != AJP1_VERSION)
        return AJP1_ERR_VERSION;

    struct ajp1_hdr h;
    h.type = (uint8_t)(buf[1] & 0x0Fu);
    if (h.type > AJP1_FT_RELAY)
        return AJP1_ERR_TYPE;
    h.flags = buf[2];
    h.ttl = buf[3];
    if (h.ttl != 1)
        return AJP1_ERR_TTL;
    memcpy(h.peer_id, buf + 4, AJP1_NODE_ID_LEN);
    h.boot = (uint16_t)((buf[10] << 8) | buf[11]);
    h.seq = ((uint32_t)buf[12] << 24) | ((uint32_t)buf[13] << 16) |
            ((uint32_t)buf[14] << 8) | (uint32_t)buf[15];
    h.len = (uint16_t)((buf[16] << 8) | buf[17]);

    /* Pair len 白名单依赖子类型；len==0 时无子类型可读，
     * 白名单本身要求 len>=1，先按未知子类型拒绝。 */
    uint8_t subtype = 0;
    if (h.type == AJP1_FT_PAIR) {
        if (h.len < 1 || total_len < AJP1_HDR_LEN + 1)
            return AJP1_ERR_LEN;
        subtype = buf[AJP1_HDR_LEN];
    }
    if (!ajp1_len_allowed(h.type, subtype, h.len))
        return AJP1_ERR_LEN;
    /* 总长必须与 len+尾随校验块严格一致：多一字节少一字节都拒，
     * 防止把尾随垃圾当下一帧或截断 Tag 蒙混。 */
    if (total_len != AJP1_HDR_LEN + h.len +
                         ajp1_frame_trailer_len(h.type, subtype))
        return AJP1_ERR_LEN;
    if (!ajp1_flags_allowed(h.type, h.flags))
        return AJP1_ERR_FLAGS;

    *hdr_out = h;
    return AJP1_OK;
}
