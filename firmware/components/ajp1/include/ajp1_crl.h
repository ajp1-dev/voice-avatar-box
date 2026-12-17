/*
 * AJP1 CRL 纯逻辑层（线级 v0.4 §13 全局证书吊销）。
 *
 * 范围：签名 CRL 解析/验签（Ed25519，核心层加密抽象）、
 * 单调版本防回滚、吊销查询、持久化回调注入。纯 C11、
 * 零平台依赖、零动态分配；条目表固定容量，调用方持有。
 *
 * 线序化（§13 冻结，向量 12 钉死）：
 *   blob = crl_body || signature(64B)
 *   crl_body = crl_version(4B BE) || issuer_key_id(4B) ||
 *              entry_count(2B BE) || entry[0] || ...
 *   段吊销   entry = {0: model_id bstr(4B),
 *                     1: serial_from bstr(8B),
 *                     2: serial_to bstr(8B)}   （CBOR map 头 0xA3）
 *   单台吊销 entry = {3: pubkey_sha256_16B bstr(16B)}（0xA1）
 *   signature = Ed25519_Sign(Root CA, crl_body)，只覆盖 body。
 * 验签对收到的 crl_body 原字节直接验，禁止解析后重序列化。
 * 新鲜度唯一依据 crl_version 单调递增（无 issued_at，
 * 不得用时间判断新旧）；issuer_key_id = SHA256(Root CA
 * 公钥)[:4]，与 L1 证书同一规则（§7.1）。
 *
 * 未接 L1 配对路径（有意为之）：L1 证书验证本身未实现
 * （ajp1_pair.c 对 L1 以 0x01 拒绝），注册表记录也不存
 * model_id/serial/设备公钥，现阶段没有可查询的证书身份，
 * 接了也是空转。将来接法：
 *   1. L1 落地时 M1b 证书解析后、M2 发出前调用
 *      ajp1_crl_is_revoked(crl, cert.model_id, cert.serial,
 *      cert.dev_pubkey)，命中回 Pair_Error 0x07
 *      (AJP1_PE_REVOKED) 并按密码学验证失败计退避
 *      （§7.2 第 1 条：证书链验证失败计数）；
 *   2. 注册表记录增存证书身份三字段，CRL 更新成功后
 *      扫描已配对设备，命中者当场 ajp1_gateway_revoke
 *      （事件 30，§13：不等下次固件更新）；
 *   3. Root CA 公钥预置与 CRL 下发通道（固件更新/独立
 *      更新）由平台层接，更新入口即 ajp1_crl_update，
 *      持久化回调落 NVS 双槽（防回滚跨重启成立）。
 */
#ifndef AJP1_CRL_H
#define AJP1_CRL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 条目上限：段吊销一条覆盖整批次，64 条足够商用批次 +
 * 单台吊销；超限 CRL 拒绝更新（fail-closed，不截断——
 * 截断会静默放行被截掉的吊销）。 */
#define AJP1_CRL_MAX_ENTRIES 64u
#define AJP1_CRL_HDR_LEN 10u /* version4 + issuer4 + count2 */
#define AJP1_CRL_BLOB_MAX \
    (AJP1_CRL_HDR_LEN + AJP1_CRL_MAX_ENTRIES * 27u + AJP1_ED25519_SIG_LEN)

enum ajp1_crl_entry_kind {
    AJP1_CRL_ENTRY_SEGMENT = 0, /* model_id + serial 段 */
    AJP1_CRL_ENTRY_PUBKEY = 1,  /* 单台：公钥 SHA256 前 16B */
};

struct ajp1_crl_entry {
    uint8_t kind;              /* enum ajp1_crl_entry_kind */
    uint8_t model_id[4];       /* 段吊销 */
    uint8_t serial_from[8];    /* 段吊销，含端点，大端比较 */
    uint8_t serial_to[8];
    uint8_t pubkey_sha256_16[16]; /* 单台吊销 */
};

enum ajp1_crl_result {
    AJP1_CRL_OK = 0,
    AJP1_CRL_ERR_FORMAT,          /* 长度/条目 CBOR 形态非法 */
    AJP1_CRL_ERR_ISSUER,          /* issuer_key_id 与预置 CA 不符 */
    AJP1_CRL_ERR_SIGNATURE,       /* Ed25519 验签失败 */
    AJP1_CRL_ERR_VERSION,         /* 版本未大于已存（防回滚） */
    AJP1_CRL_ERR_TOO_MANY,        /* 条目数超上限 */
    AJP1_CRL_ERR_STORE,           /* 持久化回调失败，未提交 */
};

struct ajp1_crl {
    uint8_t  ca_pubkey[AJP1_ED25519_PUB_LEN];
    uint8_t  issuer_key_id[4];    /* SHA256(ca_pubkey)[:4] */
    bool     loaded;              /* 已有生效 CRL */
    uint32_t version;             /* loaded 时为当前版本 */
    uint16_t entry_count;
    struct ajp1_crl_entry entries[AJP1_CRL_MAX_ENTRIES];
    /* 持久化回调（可为 NULL=仅内存，生产必须注入）：
     * update 验签通过后先 save 原始 blob，成功才提交内存
     * 状态——落盘失败拒绝更新，保证重启后不回滚到旧版。 */
    bool (*save)(void *user, const uint8_t *blob, size_t len);
    void *user;
};

/* 初始化：预置 Root CA 公钥，算 issuer_key_id。save 可为
 * NULL（仅内存模式，重启即忘，防回滚只在本次运行内）。 */
void ajp1_crl_init(struct ajp1_crl *crl,
                   const uint8_t ca_pubkey[AJP1_ED25519_PUB_LEN],
                   bool (*save)(void *user, const uint8_t *blob,
                                size_t len),
                   void *user);

/*
 * 更新 CRL：blob = crl_body || signature。
 * 校验序：结构长度 -> issuer -> 版本单调（须大于已存；
 * 未加载时任意版本可接受，含 0）-> 对 body 原字节验签
 * -> 条目严格解析（确定性 CBOR 子集：map 头/键序/bstr
 * 长度全钉死，多一字节少一字节都拒）-> 持久化 -> 提交。
 * 任一步失败不改变现有生效 CRL。
 */
enum ajp1_crl_result ajp1_crl_update(struct ajp1_crl *crl,
                                     const uint8_t *blob, size_t len);

/*
 * 启动恢复：把持久化读回的 blob 装入（验签/issuer/条目
 * 同 update，但版本只须不小于当前下限——恢复的正是已存
 * 版本本身）。不触发 save 回调。平台层启动时调用一次；
 * 失败表示存量损坏，按无 CRL 继续（本地吊销兜底，§13）
 * 并应告警，不得把损坏 blob 当生效 CRL。
 */
enum ajp1_crl_result ajp1_crl_restore(struct ajp1_crl *crl,
                                      const uint8_t *blob, size_t len);

/*
 * 吊销查询：model_id+serial 查段吊销（两者须同时非 NULL），
 * dev_pubkey 查单台吊销（算 SHA256 前 16B 比对）。任一
 * 命中返回 true。未加载 CRL 返回 false（无吊销信息；
 * 离线/未下发时按本地 CRL——即空表——校验，§13）。
 */
bool ajp1_crl_is_revoked(const struct ajp1_crl *crl,
                         const uint8_t *model_id,
                         const uint8_t *serial,
                         const uint8_t *dev_pubkey);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_CRL_H */
