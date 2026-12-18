/* elder_ota_guard.h —— OTA 防回滚（防降级）守卫，评估表 #23。
 *
 * 为什么放在 elder 组件而不是 xiaozhi/main/ota.cc：
 * ota.cc 是上游文件，sync_xiaozhi.py 同步上游时会静默覆盖（ajp1_mqtt 段
 * 已是此命运，靠注释警告）。判定逻辑与 NVS 水位放自研组件（merge 拷入、
 * sync 不碰），ota.cc 只留薄调用 + elder-ota-anti-rollback 标记，
 * merge_to_xiaozhi.py --check 守标记，同步冲掉当场红。
 *
 * 两个「回滚」不要混：
 *  - 防砖回滚（bootloader）：新镜像启动失败（PENDING_VERIFY 未标记有效）
 *    时 bootloader 自动切回旧分区启动 —— 本守卫**不碰**它，MarkCurrent-
 *    VersionValid 的既有语义不变；
 *  - 防降级回滚（本守卫）：拒绝把低于「已证明能启动的最高版本水位」
 *    的镜像装进 OTA 分区，堵 force=1 / 被劫持通道装旧版（已知漏洞版）。
 *
 * 水位语义：只在当前运行版本被标记有效（证明能启动）时抬升，单调只升
 * 不降，存 NVS（namespace elder_ota / key hwm），重启不倒退。装了新版
 * 但启动失败被防砖切回旧版时水位**不**抬升到失败版本 —— 否则一次坏
 * 镜像就能把设备锁死在「高于一切合法版本」的水位上（DoS 锁死）。
 *
 * 同版本策略（明确）：无 force 时同版本不升级（存量行为不变）；
 * force=1 只允许同版本重装（修分区损坏），**不得**绕过水位/当前版本
 * 向下装。手动 URL 升级（MCP self.upgrade_firmware，用户本地发起）
 * 同样只许 >= 当前版本且 >= 水位。
 *
 * 开发覆盖：Kconfig ELDER_OTA_ALLOW_DOWNGRADE / ELDER_OTA_ALLOW_
 * PLAINTEXT_HTTP 默认关；打开时日志明说，生产固件绝不能开。
 */
#ifndef ELDER_OTA_GUARD_H
#define ELDER_OTA_GUARD_H

#include <stdbool.h>
#include <stddef.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ELDER_OTA_ALLOW_NEWER = 0,     /* candidate > current 且 >= 水位 */
    ELDER_OTA_ALLOW_REINSTALL,     /* 同版本重装（force 或手动），不低于水位 */
    ELDER_OTA_ALLOW_DEV_OVERRIDE,  /* 开发覆盖开关打开（日志明说） */
    ELDER_OTA_REJECT_OLDER,        /* candidate < current */
    ELDER_OTA_REJECT_BELOW_HWM,    /* current <= candidate < 水位 */
    ELDER_OTA_REJECT_SAME_NO_FORCE,/* candidate == current 且无 force */
    ELDER_OTA_REJECT_MALFORMED,    /* 版本串非法（fail-closed） */
} elder_ota_decision_t;

/* 版本比较：点分十进制逐段比，缺段按 0（"1.0" == "1.0.0"）。
 * 任一非法（空、非数字段、段数 >4、单段 >99999、前导空白/符号）时
 * *ok=false 并返回 0。纯函数，主机可测。旧 ota.cc ParseVersion 用
 * std::stoi，非法串抛异常崩溃；这里 fail-closed 拒绝。 */
int elder_ota_version_cmp(const char *a, const char *b, bool *ok);

/* 纯判定。hwm 可为 NULL/空（尚无水位记录，如首装本特性）。
 * allow_downgrade 为开发覆盖（Kconfig 读点在 elder_ota_guard_check）。 */
elder_ota_decision_t elder_ota_guard_decide(const char *current,
                                            const char *candidate,
                                            const char *hwm,
                                            bool force,
                                            bool allow_downgrade);

/* URL 方案纯判定：只许 https://（大小写不敏感）；allow_plaintext 时
 * 亦许 http://（开发/LAN 覆盖）。证书校验本身由 esp-tls crt bundle
 * 做（net/esp/esp_ssl.cc），本函数只堵明文降级通道。 */
bool elder_ota_url_allowed(const char *url, bool allow_plaintext);

/* 读 NVS 水位 + Kconfig 覆盖开关做判定并打日志。true=可装。 */
bool elder_ota_guard_check(const char *current, const char *candidate,
                           bool force);

/* 当前运行版本已证明能启动时调用：水位抬升到 max(水位, current)
 * 并落盘。只升不降；current 非法或不高于水位时不写。 */
esp_err_t elder_ota_guard_note_valid(const char *current);

/* 读水位到 buf（无记录时 buf 置空串）。返回 ESP_OK 或 NVS 错误。 */
esp_err_t elder_ota_guard_hwm(char *buf, size_t len);

/* 带 Kconfig 覆盖的 URL 判定 + 日志。true=可走该 URL。 */
bool elder_ota_guard_url_ok(const char *url);

#ifdef __cplusplus
}
#endif

#endif /* ELDER_OTA_GUARD_H */
