/*
 * AJP1 ESP32 平台层总头（第③b期）：加密 / ESP-NOW 传输 / NVS 存储
 * 三件注入的统一入口，elder 胶水（ajp1_bridge.c）只 include 本文件。
 *
 * 开关语义：本组件（ajp1）被 elder 无条件 REQUIRES，平台层代码
 * 始终参与编译；是否真正启动由 elder 的 CONFIG_ELDER_AJP1_ENABLE
 * 决定（默认关，关时无任何调用方，链接期 gc-sections 回收）。
 * 本层函数本身不读 Kconfig。
 */
#ifndef AJP1_PORT_ESP32_H
#define AJP1_PORT_ESP32_H

#include <stdbool.h>

#include "ajp1_storage_nvs.h"
#include "ajp1_transport_espnow.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 加密平台层一次性初始化：给 micro-ecc 注入 RNG（uECC_CONSTANT_TIME=0
 * 时上游要求必须有 RNG 做 Z 盲化，否则 P-256 秘密运算 fail-closed）。
 * 幂等，可重复调用；ajp1_bridge 启动时调一次。P-256 函数内部也会
 * 懒调用本函数兜底，避免漏初始化时静默失败。
 */
void ajp1_crypto_esp32_init(void);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_PORT_ESP32_H */
