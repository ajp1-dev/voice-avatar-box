/*
 * AJP1 Rekey 共用纯函数（线级 v0.4 §8.6）：请求/回复 CBOR
 * 构造与严格解析、HMAC16 计算/验证、退避表、预防性触发
 * 判定。网关状态机在 ajp1_gateway_rekey.c，设备状态机在
 * ajp1_rekey_dev.c。
 */
#include "ajp1_rekey.h"

#include <string.h>

#include "ajp1_cbor.h"
#include "ajp1_crypto.h"

uint32_t ajp1_rekey_backoff_ms(uint8_t sends_attempted)
{
    static const uint32_t minutes[] = {1, 5, 15, 30, 60};
    size_t idx = sends_attempted == 0 ? 0 : sends_attempted - 1;
    if (idx >= sizeof(minutes) / sizeof(minutes[0]))
        idx = sizeof(minutes) / sizeof(minutes[0]) - 1;
    return minutes[idx] * 60u * 1000u;
}

/* HMAC16：key 为对应方向/epoch/boot 的 SessionKey（16B）。 */
static bool rekey_hmac(const struct ajp1_session_ctx *ctx,
                       uint8_t direction, uint16_t boot,
                       const char *label, size_t label_len,
                       uint16_t epoch_new,
                       const uint8_t nonce[AJP1_REKEY_NONCE_LEN],
                       uint8_t out[16])
{
    uint8_t key[AJP1_AES_KEY_LEN];
    if (!ajp1_session_key(ctx, direction, boot, key))
        return false;
    uint8_t msg[5 + 2 + AJP1_REKEY_NONCE_LEN];
    memcpy(msg, label, label_len);
    msg[label_len] = (uint8_t)(epoch_new >> 8);
    msg[label_len + 1] = (uint8_t)epoch_new;
    memcpy(msg + label_len + 2, nonce, AJP1_REKEY_NONCE_LEN);
    uint8_t full[AJP1_SHA256_LEN];
    bool ok = ajp1_hmac_sha256(key, sizeof(key), msg,
                               label_len + 2 + AJP1_REKEY_NONCE_LEN,
                               full);
    ajp1_memzero(key, sizeof(key));
    if (ok)
        memcpy(out, full, 16); /* Truncate16（§8.6） */
    ajp1_memzero(full, sizeof(full));
    return ok;
}

size_t ajp1_rekey_build_request(const struct ajp1_session_ctx *ctx,
                                uint16_t hub_boot, uint8_t device_type,
                                uint16_t epoch_new,
                                const uint8_t nonce[AJP1_REKEY_NONCE_LEN],
                                uint8_t out[AJP1_REKEY_REQ_CBOR_LEN])
{
    if (!ctx || !nonce || !out || device_type > 6)
        return 0;
    uint8_t hmac[16];
    if (!rekey_hmac(ctx, AJP1_DIR_DOWN, hub_boot, "rk", 2,
                    epoch_new, nonce, hmac))
        return 0;
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, out, AJP1_REKEY_REQ_CBOR_LEN);
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, device_type);
    ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, AJP1_CMD_REKEY);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 3);
    ajp1_cbor_put_uint(&w, 26);
    ajp1_cbor_put_uint(&w, epoch_new);
    ajp1_cbor_put_uint(&w, 27);
    ajp1_cbor_put_bytes(&w, nonce, AJP1_REKEY_NONCE_LEN);
    ajp1_cbor_put_uint(&w, 28);
    ajp1_cbor_put_bytes(&w, hmac, 16);
    ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, 0); /* level 0（向量 7） */
    return ajp1_cbor_writer_finish(&w);
}

size_t ajp1_rekey_build_reply(const struct ajp1_session_ctx *ctx,
                              uint16_t dev_boot, uint8_t device_type,
                              uint16_t epoch_new,
                              const uint8_t nonce[AJP1_REKEY_NONCE_LEN],
                              uint8_t out[AJP1_REKEY_REP_CBOR_LEN])
{
    if (!ctx || !nonce || !out || device_type > 6)
        return 0;
    uint8_t hmac[16];
    if (!rekey_hmac(ctx, AJP1_DIR_UP, dev_boot, "rk-ok", 5,
                    epoch_new, nonce, hmac))
        return 0;
    struct ajp1_cbor_writer w;
    ajp1_cbor_writer_init(&w, out, AJP1_REKEY_REP_CBOR_LEN);
    ajp1_cbor_put_map_hdr(&w, 4);
    ajp1_cbor_put_uint(&w, 0);
    ajp1_cbor_put_uint(&w, device_type);
    ajp1_cbor_put_uint(&w, 1);
    ajp1_cbor_put_uint(&w, AJP1_CMD_REKEY);
    ajp1_cbor_put_uint(&w, 2);
    ajp1_cbor_put_map_hdr(&w, 2);
    ajp1_cbor_put_uint(&w, 26);
    ajp1_cbor_put_uint(&w, epoch_new);
    ajp1_cbor_put_uint(&w, 28);
    ajp1_cbor_put_bytes(&w, hmac, 16);
    ajp1_cbor_put_uint(&w, 3);
    ajp1_cbor_put_uint(&w, 0);
    size_t n = ajp1_cbor_writer_finish(&w);
    /* epoch_new>=256 时 CBOR 整数编码变长，长度可为 31/32；
     * 向量 7 epoch=1 为 32B。长度由调用方按返回值用。 */
    return n;
}

bool ajp1_rekey_parse(const uint8_t *cbor, size_t len, bool want_request,
                      struct ajp1_rekey_msg *out)
{
    if (!cbor || !out)
        return false;
    struct ajp1_cbor_node nodes[24];
    size_t used = 0;
    if (ajp1_cbor_decode(cbor, len, nodes, 24, &used) != AJP1_OK ||
        nodes[0].type != AJP1_CBOR_MAP || nodes[0].count != 4)
        return false;
    long t = ajp1_cbor_map_get(nodes, 0, 0);
    long e = ajp1_cbor_map_get(nodes, 0, 1);
    long d = ajp1_cbor_map_get(nodes, 0, 2);
    long l = ajp1_cbor_map_get(nodes, 0, 3);
    if (t < 0 || e < 0 || d < 0 || l < 0 ||
        nodes[t].type != AJP1_CBOR_UINT || nodes[t].i > 6 ||
        nodes[e].type != AJP1_CBOR_UINT || nodes[e].i != AJP1_CMD_REKEY ||
        nodes[l].type != AJP1_CBOR_UINT || nodes[l].i != 0 ||
        nodes[d].type != AJP1_CBOR_MAP ||
        nodes[d].count != (want_request ? 3u : 2u))
        return false;
    long epoch = ajp1_cbor_map_get(nodes, (size_t)d, 26);
    long nonce = ajp1_cbor_map_get(nodes, (size_t)d, 27);
    long hmac = ajp1_cbor_map_get(nodes, (size_t)d, 28);
    if (epoch < 0 || hmac < 0 ||
        nodes[epoch].type != AJP1_CBOR_UINT || nodes[epoch].i > 0xFFFF ||
        nodes[hmac].type != AJP1_CBOR_BYTES || nodes[hmac].len != 16)
        return false;
    if (want_request &&
        (nonce < 0 || nodes[nonce].type != AJP1_CBOR_BYTES ||
         nodes[nonce].len != AJP1_REKEY_NONCE_LEN))
        return false;
    if (!want_request && nonce >= 0)
        return false; /* 回复不带 nonce（§8.6） */
    memset(out, 0, sizeof(*out));
    out->device_type = (uint8_t)nodes[t].i;
    out->epoch_new = (uint16_t)nodes[epoch].i;
    out->has_nonce = want_request;
    if (want_request)
        memcpy(out->nonce, nodes[nonce].bytes, AJP1_REKEY_NONCE_LEN);
    memcpy(out->hmac, nodes[hmac].bytes, 16);
    return true;
}

bool ajp1_rekey_verify_request(const struct ajp1_session_ctx *ctx,
                               uint16_t hub_boot,
                               const struct ajp1_rekey_msg *msg)
{
    if (!ctx || !msg || !msg->has_nonce)
        return false;
    uint8_t expect[16];
    if (!rekey_hmac(ctx, AJP1_DIR_DOWN, hub_boot, "rk", 2,
                    msg->epoch_new, msg->nonce, expect))
        return false;
    bool ok = ajp1_ct_equal(expect, msg->hmac, 16);
    ajp1_memzero(expect, sizeof(expect));
    return ok;
}

bool ajp1_rekey_verify_reply(const struct ajp1_session_ctx *ctx,
                             uint16_t dev_boot,
                             const uint8_t nonce[AJP1_REKEY_NONCE_LEN],
                             const struct ajp1_rekey_msg *msg)
{
    if (!ctx || !nonce || !msg || msg->has_nonce)
        return false;
    uint8_t expect[16];
    if (!rekey_hmac(ctx, AJP1_DIR_UP, dev_boot, "rk-ok", 5,
                    msg->epoch_new, nonce, expect))
        return false;
    bool ok = ajp1_ct_equal(expect, msg->hmac, 16);
    ajp1_memzero(expect, sizeof(expect));
    return ok;
}

bool ajp1_rekey_trigger_needed(const struct ajp1_rekey_trigger_in *in)
{
    if (!in)
        return false;
    /* 设备 boot：已逼近回绕且本 epoch 无回绕资格/已回绕过 */
    if (in->baseline_established &&
        in->last_boot >= AJP1_BOOT_REKEY_TRIGGER &&
        (in->guard_boot < AJP1_BOOT_REKEY_TRIGGER || in->wrapped))
        return true;
    /* 设备 seq：当前世代逼近冻结线 */
    if (in->seq_established &&
        in->seq_highest >= AJP1_SEQ_REKEY_TRIGGER)
        return true;
    /* hub_boot 方向：同理按 epoch 起始 hub 计数判资格 */
    uint16_t hub_boot = (uint16_t)in->hub_boot_counter;
    if (hub_boot >= AJP1_BOOT_REKEY_TRIGGER &&
        in->epoch_start_available) {
        uint16_t start = (uint16_t)in->epoch_start_hub_counter;
        int64_t wraps = (int64_t)(in->hub_boot_counter >> 16) -
                        (int64_t)(in->epoch_start_hub_counter >> 16);
        if (start < AJP1_BOOT_REKEY_TRIGGER || wraps >= 1)
            return true;
    }
    /* 下行 seq：本 epoch 内帧数逼近冻结线（保守扩展） */
    if ((uint32_t)(in->down_seq - in->epoch_start_down_seq) >=
        AJP1_SEQ_REKEY_TRIGGER)
        return true;
    return false;
}
