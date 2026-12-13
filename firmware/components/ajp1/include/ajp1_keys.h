/*
 * AJP1 会话密钥派生与帧 seal/open（线级 v0.4 §3.2/§3.4/§5/§7.2）。
 *
 * Nonce 不传输：peer_id(6B)||boot(2B)||seq(4B) 隐式拼接；
 * AAD = 18B 帧头；Pair_Finish 例外 AAD = 帧头||子类型字节。
 */
#ifndef AJP1_KEYS_H
#define AJP1_KEYS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_crypto.h"
#include "ajp1_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_DEVICE_KEY_LEN 32u
#define AJP1_DIR_UP   0u
#define AJP1_DIR_DOWN 1u

/* 一对 (音箱, 设备) 的会话上下文。device_key 是配对产生的
 * 设备独立密钥（§3.1），每台独立，吊销只影响它自己。 */
struct ajp1_session_ctx {
    uint8_t  device_key[AJP1_DEVICE_KEY_LEN];
    uint8_t  home_id[AJP1_HOME_ID_LEN];
    uint8_t  hub_node[AJP1_NODE_ID_LEN];
    uint8_t  dev_node[AJP1_NODE_ID_LEN];
    uint16_t key_epoch;
};

/*
 * SessionKey 派生（§3.2）：HKDF-SHA256(DeviceKey, salt=
 * "AJP1-KDF-SALT-V1", info=38B, out=16B)。
 * direction: AJP1_DIR_UP/DOWN；boot 为发送方帧头 boot。
 * 中继外层同理：ctx 换成中继设备的（dev_node=relay_node）。
 */
bool ajp1_session_key(const struct ajp1_session_ctx *ctx,
                      uint8_t direction, uint16_t boot,
                      uint8_t out[AJP1_AES_KEY_LEN]);

/* Nonce = peer_id || boot || seq（§2）。 */
void ajp1_frame_nonce(const struct ajp1_hdr *hdr,
                      uint8_t out[AJP1_NONCE_LEN]);

/*
 * 加密组帧：out = 帧头 || ct || tag。hdr->len 必须等于 pt_len，
 * 且通过 len 白名单与 flags 规则自检，否则返回 0。
 * 成功返回整帧字节数。out_cap 不足返回 0。
 */
size_t ajp1_frame_seal(const uint8_t key[AJP1_AES_KEY_LEN],
                       const struct ajp1_hdr *hdr,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *out, size_t out_cap);

/*
 * 解密验帧：先 ajp1_frame_parse（长度/flags 规则），再 AEAD。
 * 成功 AJP1_OK，pt_out 写明文（长度 hdr_out->len），hdr_out
 * 写解析结果。AEAD 失败 AJP1_ERR_CRYPTO，pt_out 不得使用。
 * 防重放与 peer_id 查表由调用方在解密前后按设计顺序做：
 * 查表在解密前（不碰 AES 先丢），窗口判定在解密后（§4.1
 * 回绕判定只认已认证帧）。
 */
enum ajp1_err ajp1_frame_open(const uint8_t key[AJP1_AES_KEY_LEN],
                              const uint8_t *frame, size_t total_len,
                              uint8_t *pt_out, size_t pt_cap,
                              struct ajp1_hdr *hdr_out);

/*
 * Pair_Finish（M3/M4，§7.2）：帧 = 帧头 || 子类型(1B) || ct || tag，
 * hdr->len = 1 + pt_len，AAD = 帧头 || 子类型，Nonce 同帧规则
 * （peer_id=设备临时 MAC，boot=0，seq=0/1 由调用方填）。
 */
size_t ajp1_pair_finish_seal(const uint8_t k_hs[AJP1_AES_KEY_LEN],
                             const struct ajp1_hdr *hdr, uint8_t subtype,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *out, size_t out_cap);

enum ajp1_err ajp1_pair_finish_open(const uint8_t k_hs[AJP1_AES_KEY_LEN],
                                    const uint8_t *frame, size_t total_len,
                                    uint8_t *subtype_out,
                                    uint8_t *pt_out, size_t pt_cap,
                                    struct ajp1_hdr *hdr_out);

/*
 * 信标签名（§5）：signed_data = 帧头 || 载荷3B || 凭证，
 * 帧 = signed_data || Ed25519 签名64B。hdr->len = 3+凭证长
 * （35 或 123）。verify 只验签名与帧结构；凭证链、信道一致、
 * (hub_boot,beacon_seq) 单调由上层按 §5 三项校验做。
 */
size_t ajp1_beacon_sign(const uint8_t hub_priv[32],
                        const struct ajp1_hdr *hdr,
                        const uint8_t payload3[3],
                        const uint8_t *credential, size_t credential_len,
                        uint8_t *out, size_t out_cap);

enum ajp1_err ajp1_beacon_verify(const uint8_t hub_pub[AJP1_ED25519_PUB_LEN],
                                 const uint8_t *frame, size_t total_len,
                                 struct ajp1_hdr *hdr_out);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_KEYS_H */
