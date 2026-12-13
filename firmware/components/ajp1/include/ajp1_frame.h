/*
 * AJP1 线级帧头编解码与帧校验（线级规范 v0.4 冻结版 §2）。
 *
 * 核心层纪律（第③a期设计）：纯 C11、零平台依赖、零动态分配，
 * 调用方给缓冲。本文件只做字节层：不理解事件语义、不碰密钥。
 *
 * 帧格式（§2）：18B 帧头 + 载荷 + 16B AEAD Tag（Beacon 尾随
 * 64B Ed25519 签名，len 只含载荷+凭证，见 §5）。
 * 逐字段序列化，禁止把 C 结构体内存当无线报文（§2.3）。
 */
#ifndef AJP1_FRAME_H
#define AJP1_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_MAGIC        0x4Au
#define AJP1_VERSION      1u          /* ver_type 高 4 位 */
#define AJP1_HDR_LEN      18u
#define AJP1_TAG_LEN      16u         /* AEAD 认证标签 */
#define AJP1_SIG_LEN      64u         /* Beacon Ed25519 签名 */
#define AJP1_MTU          250u        /* v1 统一 MTU（§2） */
#define AJP1_MAX_PAYLOAD  216u        /* 250 - 18 - 16 */
#define AJP1_NODE_ID_LEN  6u
#define AJP1_HOME_ID_LEN  16u

/* 帧类型（ver_type 低 4 位，§2） */
enum ajp1_frame_type {
    AJP1_FT_BEACON   = 0,
    AJP1_FT_DISCOVER = 1,
    AJP1_FT_PAIR     = 2,
    AJP1_FT_DATA     = 3,
    AJP1_FT_ACK      = 4,
    AJP1_FT_PROBE    = 5,
    AJP1_FT_RELAY    = 6,
    /* 7-15 预留，接收方拒绝 */
};

/* flags 位（§2） */
#define AJP1_FL_SLEEP   0x01u  /* bit0 电源：0=常电 1=休眠 */
#define AJP1_FL_LEVEL   0x06u  /* bit1-2 告警级 L0-L3 */
#define AJP1_FL_ACK_REQ 0x08u  /* bit3 需 ACK */
#define AJP1_FL_DOWN    0x10u  /* bit4 方向：0=上行 1=下行 */
#define AJP1_FL_WRAP    0x20u  /* bit5 回绕指示 WRAP（§4.1） */
#define AJP1_FL_RELAYED 0x40u  /* bit6 经中继（仅下行 Data/ACK 内层） */
#define AJP1_FL_RSVD    0x80u  /* bit7 预留，必须填 0 */

#define AJP1_FLAGS_LEVEL(flags) (((flags) & AJP1_FL_LEVEL) >> 1)

/* Pair 子类型（§7.2）：载荷第 1 字节明文子类型 */
#define AJP1_PAIR_M1        0x00u
#define AJP1_PAIR_M1B       0x01u
#define AJP1_PAIR_M2        0x02u
#define AJP1_PAIR_M2B       0x03u
#define AJP1_PAIR_FINISH_DEV 0x04u  /* M3，AEAD 加密 */
#define AJP1_PAIR_FINISH_HUB 0x05u  /* M4，AEAD 加密 */
#define AJP1_PAIR_ERROR     0x06u

/* 错误码：核心层内部判定结果，与线级全局错误码表（§9）分开。
 * 上层把 AJP1_ERR_* 映射到投递/配对错误码（如格式错误 0x0C）。 */
enum ajp1_err {
    AJP1_OK = 0,
    AJP1_ERR_ARG,        /* 空指针/缓冲不足（调用方 bug） */
    AJP1_ERR_TRUNCATED,  /* 总长不足以容纳帧头+len+尾随校验块 */
    AJP1_ERR_MAGIC,      /* magic != 0x4A */
    AJP1_ERR_VERSION,    /* ver != 1 */
    AJP1_ERR_TYPE,       /* 帧类型 7-15 预留 */
    AJP1_ERR_TTL,        /* ttl != 1（原始帧与中继外层恒填 1，§2/§11.2） */
    AJP1_ERR_LEN,        /* len 不在 §2 白名单，或与总长不一致 */
    AJP1_ERR_FLAGS,      /* flags 该拒的位非零（§2 逐帧规则） */
    AJP1_ERR_CRYPTO,     /* AEAD/签名验证失败 */
    AJP1_ERR_CBOR,       /* CBOR 非法（见 ajp1_cbor.h） */
    AJP1_ERR_REPLAY,     /* 重放窗口拒绝（见 ajp1_replay.h） */
};

struct ajp1_hdr {
    uint8_t  type;                    /* enum ajp1_frame_type */
    uint8_t  flags;
    uint8_t  ttl;                     /* 恒 1 */
    uint8_t  peer_id[AJP1_NODE_ID_LEN];
    uint16_t boot;                    /* 发送方 boot_counter 低 16 位 */
    uint32_t seq;
    uint16_t len;                     /* 载荷字节数，不含帧头与 Tag/签名 */
};

/* 逐字段序列化帧头到 out[18]。不做语义校验（发送侧自检在上层）。 */
void ajp1_hdr_encode(const struct ajp1_hdr *hdr, uint8_t out[AJP1_HDR_LEN]);

/*
 * 解析并校验一整帧的帧头与长度/flags 规则。
 *   buf/total_len：完整空中帧字节。
 *   hdr_out：解析结果（校验失败时内容未定义）。
 * 校验顺序（设计 §3.1 写死）：总长下限 → magic → ver → type →
 * ttl → len 白名单与总长一致性 → flags 逐帧规则。
 * Pair 帧的 len 白名单依赖子类型字节，本函数读 buf[18]（len>=1
 * 由白名单保证先行检查）。peer_id 查表、防重放、AEAD 在上层。
 */
enum ajp1_err ajp1_frame_parse(const uint8_t *buf, size_t total_len,
                               struct ajp1_hdr *hdr_out);

/* 该帧类型尾随校验块长度：Beacon 64B 签名，其余加密帧 16B Tag，
 * Discover/Pair 明文子类型 0。pair_subtype 仅 type==PAIR 时用。 */
size_t ajp1_frame_trailer_len(uint8_t type, uint8_t pair_subtype);

/* len 白名单（§2 表）单独判定，供发送侧组帧前自检。 */
bool ajp1_len_allowed(uint8_t type, uint8_t pair_subtype, uint16_t len);

/* flags 逐帧规则（§2 表）单独判定：该拒的位非零返回 false。
 * 注意 Data/ACK 的告警级与 CBOR level 一致性不在此判（字节层
 * 不看载荷），由上层在解密后核对。 */
bool ajp1_flags_allowed(uint8_t type, uint8_t flags);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_FRAME_H */
