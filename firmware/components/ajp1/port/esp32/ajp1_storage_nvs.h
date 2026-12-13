/*
 * AJP1 NVS 存储（线级 v0.4 §2.2/§3.1/§4.1/§7.3，第③b期）。
 *
 * 命名空间 "ajp1"，键：
 *   reg_slot0 / reg_slot1  注册表双槽 blob（ajp1_dual_slot 槽读写）
 *   boot_ctr               hub boot_counter（u32，独立键，§4.1）
 *   home_id                家庭标识 16B（首次随机生成，§3.2）
 *   root_key               网络根密钥 32B（首次随机生成，§3.1）
 *   hub_node               hub node_id 6B（首次由 MAC 派生后持久化）
 *
 * 纪律：
 *   - boot_counter 绝不进双槽结构（§4.1：回滚旧槽不得让计数倒退
 *     复用 Nonce）；每次冷启动 +1 并 commit 成功后才返回，读/写/
 *     commit 任一失败返回 false，上层必须进安全故障（不发加密帧）。
 *     音箱常电、不进 Deep Sleep，故不做 §4.1 的深睡续用例外——
 *     每次启动都 +1 是安全方向（新 boot 世代 seq 归零无复用）。
 *   - root_key 只留本机、永不外发（§3.1）；hub Ed25519 种子由
 *     HKDF-SHA256(root_key, salt=NULL, info="hub-ed25519") 派生
 *     32B。此派生式一旦上线不得更改，否则 hub 身份（公钥）变化、
 *     已配对设备全部失联。
 *   - hub_node_id 首次取 hub MAC（§2.2 默认分配）并立即持久化，
 *     此后只读持久化值：换网卡/改 MAC 不改变 node_id（§2.2
 *     "当作独立标识存储"）。
 *   - home_id 首次随机生成 128 位持久化，不得由 MAC 派生
 *     （§3.2/设计 §3.2）；恢复出厂（擦 NVS）即换新 home_id，
 *     旧设备需重配——这是预期语义，不是 bug。
 *   - 所有函数失败返回 false 且清零输出；随机生成失败绝不降级
 *     用弱随机凑数（§3 随机数纪律）。
 */
#ifndef AJP1_STORAGE_NVS_H
#define AJP1_STORAGE_NVS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_frame.h"    /* AJP1_HOME_ID_LEN */
#include "ajp1_registry.h" /* ajp1_slot_read_fn / write_fn 形态 */

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_STORAGE_NS "ajp1"

/* 双槽单槽容量：注册表 blob 上限 + 双槽 overhead，向上取整。 */
#define AJP1_STORAGE_SLOT_CAP \
    (AJP1_REGISTRY_BLOB_MAX + AJP1_SLOT_OVERHEAD)

/* 槽读写，签名满足 ajp1_slot_read_fn / ajp1_slot_write_fn
 * （user 忽略）。槽不存在/超容/读失败返回 false；写含 commit。 */
bool ajp1_storage_slot_read(void *user, int slot, uint8_t *buf,
                            size_t cap, size_t *len_out);
bool ajp1_storage_slot_write(void *user, int slot, const uint8_t *buf,
                             size_t len);

/*
 * boot_counter 冷启动自增：读旧值（键不存在视为 0）→ +1 →
 * 写回并 commit → 返回新值。u32 溢出（旧值 == UINT32_MAX）
 * 返回 false 进安全故障，绝不回绕复用（2^32 次冷启动在物理上
 * 不可达，走到这里说明存储已损坏）。
 */
bool ajp1_storage_boot_counter_next(uint32_t *out);

/* home_id 读取，首次随机生成并持久化。created_out 可为 NULL。 */
bool ajp1_storage_home_id(uint8_t home_id[AJP1_HOME_ID_LEN],
                          bool *created_out);

/*
 * hub 身份：读/生成 root_key 派生 Ed25519 种子，读/派生并
 * 持久化 hub_node_id。hub_mac 为当前链路 MAC（仅首次派生用）。
 * ed_priv_seed_out 为 32B 种子（ajp1_crypto.h 约定），调用方
 * 用完清零。任一步失败返回 false 并清零两个输出。
 */
bool ajp1_storage_hub_identity(const uint8_t hub_mac[6],
                               uint8_t hub_node_id[6],
                               uint8_t ed_priv_seed_out[32]);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_STORAGE_NVS_H */
