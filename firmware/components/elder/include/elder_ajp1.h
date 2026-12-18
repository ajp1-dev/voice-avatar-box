/*
 * elder_ajp1.h —— AJP1 网关胶水对外接口（第③b期网关 + ③c MQTT 桥）。
 *
 * 开关语义：CONFIG_ELDER_AJP1_ENABLE 默认关。关时各函数都是
 * 空实现（start/open/revoke 返回 false、close 空操作），调用方可以
 * 无条件调用；elder_bridge.cc 的调用点另有 #if 守卫，关时
 * 连调用都不存在，固件行为零变化。
 *
 * 开时：elder_ajp1_start() 初始化 NVS 存储（boot_counter 自增
 * 提交、注册表双槽加载、home_id/hub 身份、离线队列恢复）、
 * 网关与 ESP-NOW 传输，并起 ajp1_bridge 任务跑收帧/tick/信标
 * 与 MQTT 桥（独立连接，凭据取 OTA 下发的 ajp1_mqtt 段；
 * 无凭据时桥不启动、事件入离线队列，本地网关照常）。
 */
#ifndef ELDER_AJP1_H
#define ELDER_AJP1_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 启动 AJP1 网关（幂等，重复调用直接返回 true）。
 * boot_counter 提交失败等安全故障时返回 false 且不启动任务
 * （线级 §4.1：计数不可靠时不发加密帧）。Wi-Fi 未启动不算
 * 失败：任务内周期重试 ESP-NOW 初始化，Wi-Fi 起来后自愈。
 */
bool elder_ajp1_start(void);

/*
 * 打开 L2 配对窗口（串口/管理面预留入口，暂无 UI；线级 §7.1
 * 要求音箱侧与设备侧窗口同时成立）。code 为 4 位 ASCII 数字
 * （不要求 NUL 结尾），seconds 为窗口时长（上限 300 秒，
 * 超过按上限截断）。
 * 返回 true 仅表示请求已排队给网关任务；码格式非法或网关
 * 未启动返回 false。配对结果看串口日志/事件出口。
 */
bool elder_ajp1_open_pair_window(const char code[4], uint32_t seconds);

/* 关闭配对窗口（排队执行；未启动时为空操作）。 */
void elder_ajp1_close_pair_window(void);

/*
 * 本地吊销一台已配对设备（线级 §13 家庭本地吊销）：排队给
 * 网关任务执行 ajp1_gateway_revoke——删记录抹 DeviceKey、
 * node_id 入墓碑、事件 30 上送、注册表立即落盘并触发
 * hub/devices 快照（与现有吊销路径一致）。node_id 为配对
 * 时分配的 6 字节设备标识。返回 true 仅表示请求已排队；
 * 设备不存在时任务内记日志、无事件。网关未启动或开关关
 * 时返回 false（空实现）。
 */
bool elder_ajp1_revoke_device(const uint8_t node_id[6]);

/*
 * 优雅关机最后一报：排队发 hub/status online:false（尽力发，
 * 不等 PUBACK；后端显式 online:false 才置离线，无 LWT 时
 * 这是主动离线的唯一信号）。重启/关机路径调用；未启动或
 * MQTT 未连接时为空操作。注：当前固件尚无调用点（重启路径
 * 未接），离线判定靠后端连接断开检测兜底。
 */
void elder_ajp1_publish_offline(void);

/*
 * L3 本地告警本地确认解除（评估表 #22）：网关收到 L3
 * 跌倒/SOS/烟气事件即触发本地告警（RGB 红快闪常驻），
 * 云端 cancel/sos_confirm 停不掉，只能经本接口本地解除。
 * source：1=机身按键、2=老人语音确认（AUTH_USER）。
 * UI（按键/语音入口）暂未接，本函数为预留接线点；返回
 * true 仅表示请求已排队。开关关/未启动返回 false。
 */
bool elder_ajp1_local_alarm_confirm(int source);

/* 本地 L3 告警是否鸣响中（查询镜像，UI/排障用）。 */
bool elder_ajp1_local_alarm_active(void);

#ifdef __cplusplus
}
#endif
#endif /* ELDER_AJP1_H */
