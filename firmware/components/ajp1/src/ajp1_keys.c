/*
 * AJP1 会话密钥派生与帧 seal/open 实现（线级 v0.4 §3/§5/§7.2）。
 */
#include "ajp1_keys.h"

#include <string.h>

bool ajp1_session_key(const struct ajp1_session_ctx *ctx,
                      uint8_t direction, uint16_t boot,
                      uint8_t out[AJP1_AES_KEY_LEN])
{
    if (!ctx || direction > 1)
        return false;
    /* Info 38B（§3.2）：protocol_id|version|home_id|hub|dev|dir|boot|epoch */
    uint8_t info[38];
    size_t o = 0;
    memcpy(info + o, "AJP1", 4);            o += 4;
    info[o++] = 0x01;
    memcpy(info + o, ctx->home_id, 16);     o += 16;
    memcpy(info + o, ctx->hub_node, 6);     o += 6;
    memcpy(info + o, ctx->dev_node, 6);     o += 6;
    info[o++] = direction;
    info[o++] = (uint8_t)(boot >> 8);
    info[o++] = (uint8_t)(boot & 0xFFu);
    info[o++] = (uint8_t)(ctx->key_epoch >> 8);
    info[o++] = (uint8_t)(ctx->key_epoch & 0xFFu);
    static const char salt[] = "AJP1-KDF-SALT-V1";
    return ajp1_hkdf_sha256(ctx->device_key, AJP1_DEVICE_KEY_LEN,
                            (const uint8_t *)salt, sizeof(salt) - 1,
                            info, sizeof(info), out, AJP1_AES_KEY_LEN);
}

void ajp1_frame_nonce(const struct ajp1_hdr *hdr,
                      uint8_t out[AJP1_NONCE_LEN])
{
    memcpy(out, hdr->peer_id, AJP1_NODE_ID_LEN);
    out[6] = (uint8_t)(hdr->boot >> 8);
    out[7] = (uint8_t)(hdr->boot & 0xFFu);
    out[8]  = (uint8_t)(hdr->seq >> 24);
    out[9]  = (uint8_t)(hdr->seq >> 16);
    out[10] = (uint8_t)(hdr->seq >> 8);
    out[11] = (uint8_t)(hdr->seq & 0xFFu);
}

size_t ajp1_frame_seal(const uint8_t key[AJP1_AES_KEY_LEN],
                       const struct ajp1_hdr *hdr,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *out, size_t out_cap)
{
    if (!key || !hdr || !out || (pt_len > 0 && !pt))
        return 0;
    if (hdr->len != pt_len || hdr->ttl != 1)
        return 0;
    if (!ajp1_len_allowed(hdr->type, 0, hdr->len) ||
        !ajp1_flags_allowed(hdr->type, hdr->flags))
        return 0;
    size_t total = AJP1_HDR_LEN + pt_len + AJP1_TAG_LEN;
    if (total > AJP1_MTU || out_cap < total)
        return 0;
    ajp1_hdr_encode(hdr, out);
    uint8_t nonce[AJP1_NONCE_LEN];
    ajp1_frame_nonce(hdr, nonce);
    if (!ajp1_aes128gcm_seal(key, nonce, out, AJP1_HDR_LEN,
                             pt, pt_len, out + AJP1_HDR_LEN,
                             out + AJP1_HDR_LEN + pt_len))
        return 0;
    return total;
}

enum ajp1_err ajp1_frame_open(const uint8_t key[AJP1_AES_KEY_LEN],
                              const uint8_t *frame, size_t total_len,
                              uint8_t *pt_out, size_t pt_cap,
                              struct ajp1_hdr *hdr_out)
{
    if (!key || !frame || !pt_out || !hdr_out)
        return AJP1_ERR_ARG;
    struct ajp1_hdr hdr;
    enum ajp1_err e = ajp1_frame_parse(frame, total_len, &hdr);
    if (e != AJP1_OK)
        return e;
    if (ajp1_frame_trailer_len(hdr.type, 0) != AJP1_TAG_LEN)
        return AJP1_ERR_TYPE; /* 明文帧不走 AEAD open */
    if (pt_cap < hdr.len)
        return AJP1_ERR_ARG;
    uint8_t nonce[AJP1_NONCE_LEN];
    ajp1_frame_nonce(&hdr, nonce);
    if (!ajp1_aes128gcm_open(key, nonce, frame, AJP1_HDR_LEN,
                             frame + AJP1_HDR_LEN, hdr.len,
                             frame + AJP1_HDR_LEN + hdr.len, pt_out))
        return AJP1_ERR_CRYPTO;
    *hdr_out = hdr;
    return AJP1_OK;
}

size_t ajp1_pair_finish_seal(const uint8_t k_hs[AJP1_AES_KEY_LEN],
                             const struct ajp1_hdr *hdr, uint8_t subtype,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *out, size_t out_cap)
{
    if (!k_hs || !hdr || !out || (pt_len > 0 && !pt))
        return 0;
    if (hdr->type != AJP1_FT_PAIR || hdr->ttl != 1)
        return 0;
    if (subtype != AJP1_PAIR_FINISH_DEV && subtype != AJP1_PAIR_FINISH_HUB)
        return 0;
    if (hdr->len != pt_len + 1 ||
        !ajp1_len_allowed(hdr->type, subtype, hdr->len) ||
        !ajp1_flags_allowed(hdr->type, hdr->flags))
        return 0;
    size_t total = AJP1_HDR_LEN + 1 + pt_len + AJP1_TAG_LEN;
    if (total > AJP1_MTU || out_cap < total)
        return 0;
    ajp1_hdr_encode(hdr, out);
    out[AJP1_HDR_LEN] = subtype;
    uint8_t nonce[AJP1_NONCE_LEN];
    ajp1_frame_nonce(hdr, nonce);
    /* AAD = 帧头 || 子类型（§7.2 例外） */
    if (!ajp1_aes128gcm_seal(k_hs, nonce, out, AJP1_HDR_LEN + 1,
                             pt, pt_len, out + AJP1_HDR_LEN + 1,
                             out + AJP1_HDR_LEN + 1 + pt_len))
        return 0;
    return total;
}

enum ajp1_err ajp1_pair_finish_open(const uint8_t k_hs[AJP1_AES_KEY_LEN],
                                    const uint8_t *frame, size_t total_len,
                                    uint8_t *subtype_out,
                                    uint8_t *pt_out, size_t pt_cap,
                                    struct ajp1_hdr *hdr_out)
{
    if (!k_hs || !frame || !subtype_out || !pt_out || !hdr_out)
        return AJP1_ERR_ARG;
    struct ajp1_hdr hdr;
    enum ajp1_err e = ajp1_frame_parse(frame, total_len, &hdr);
    if (e != AJP1_OK)
        return e;
    if (hdr.type != AJP1_FT_PAIR)
        return AJP1_ERR_TYPE;
    uint8_t subtype = frame[AJP1_HDR_LEN];
    if (subtype != AJP1_PAIR_FINISH_DEV && subtype != AJP1_PAIR_FINISH_HUB)
        return AJP1_ERR_TYPE;
    size_t pt_len = hdr.len - 1;
    if (pt_cap < pt_len)
        return AJP1_ERR_ARG;
    uint8_t nonce[AJP1_NONCE_LEN];
    ajp1_frame_nonce(&hdr, nonce);
    if (!ajp1_aes128gcm_open(k_hs, nonce, frame, AJP1_HDR_LEN + 1,
                             frame + AJP1_HDR_LEN + 1, pt_len,
                             frame + AJP1_HDR_LEN + 1 + pt_len, pt_out))
        return AJP1_ERR_CRYPTO;
    *subtype_out = subtype;
    *hdr_out = hdr;
    return AJP1_OK;
}

size_t ajp1_beacon_sign(const uint8_t hub_priv[32],
                        const struct ajp1_hdr *hdr,
                        const uint8_t payload3[3],
                        const uint8_t *credential, size_t credential_len,
                        uint8_t *out, size_t out_cap)
{
    if (!hub_priv || !hdr || !payload3 || !credential || !out)
        return 0;
    if (hdr->type != AJP1_FT_BEACON || hdr->ttl != 1 ||
        hdr->len != 3 + credential_len ||
        !ajp1_len_allowed(hdr->type, 0, hdr->len) ||
        !ajp1_flags_allowed(hdr->type, hdr->flags))
        return 0;
    size_t total = AJP1_HDR_LEN + hdr->len + AJP1_SIG_LEN;
    if (total > AJP1_MTU || out_cap < total)
        return 0;
    ajp1_hdr_encode(hdr, out);
    memcpy(out + AJP1_HDR_LEN, payload3, 3);
    memcpy(out + AJP1_HDR_LEN + 3, credential, credential_len);
    if (!ajp1_ed25519_sign(hub_priv, out, AJP1_HDR_LEN + hdr->len,
                           out + AJP1_HDR_LEN + hdr->len))
        return 0;
    return total;
}

enum ajp1_err ajp1_beacon_verify(const uint8_t hub_pub[AJP1_ED25519_PUB_LEN],
                                 const uint8_t *frame, size_t total_len,
                                 struct ajp1_hdr *hdr_out)
{
    if (!hub_pub || !frame || !hdr_out)
        return AJP1_ERR_ARG;
    struct ajp1_hdr hdr;
    enum ajp1_err e = ajp1_frame_parse(frame, total_len, &hdr);
    if (e != AJP1_OK)
        return e;
    if (hdr.type != AJP1_FT_BEACON)
        return AJP1_ERR_TYPE;
    if (!ajp1_ed25519_verify(hub_pub, frame, AJP1_HDR_LEN + hdr.len,
                             frame + AJP1_HDR_LEN + hdr.len))
        return AJP1_ERR_CRYPTO;
    *hdr_out = hdr;
    return AJP1_OK;
}
