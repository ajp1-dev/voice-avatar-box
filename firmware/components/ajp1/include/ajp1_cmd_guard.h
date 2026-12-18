/*
 * AJP1 命令防护纯逻辑（评估表 #21/#22）：MQTT command_id 去重
 * 持久化 + L3 本地告警状态机。纯 C11、零平台依赖、零动态
 * 分配；NVS 落盘与声光输出由平台层（elder ajp1_bridge.c）
 * 经序列化/回调注入，本层可主机全覆盖测试。
 *
 * 去重（#21）：旧表仅 RAM 32 条，网关重启即清空——重订阅
 * 补发/后端 sent 重投可使同一命令（switch_set/remind/cancel
 * 等）重复执行，与线级 §4.3「已执行命令去重持久化 >=300 秒」
 * 口径有差距。本表容量 64、每条带 expires_at，平台层在执行
 * 前序列化落 NVS 并 commit 成功才执行（先落盘后动作，
 * fail-closed：落盘失败回失败回执、不执行），重启加载后
 * 同一 command_id 重投被拒。过期条目在时钟可信时清理；
 * 时钟不可信（now=0）不清理、只靠环形淘汰最旧——命令本身
 * 有 expires_at 判定兜底，过期命令重投走 EXPIRED 回执、
 * 不执行。容量论证：命令创建后端限速（危险 5/分钟、普通
 * 120/分钟）且 TTL 上限 3600 秒，64 条覆盖最近 64 条已处理
 * 命令；超量挤出的是最旧条目，其命令早已过期。
 *
 * 本地告警（#22）：网关收到 L3 跌倒/SOS/烟气事件即置本地
 * 告警状态并经回调触发声光（elder 层接 RGB ALARM 槽；无
 * 跌倒/SOS 专用预录语音片段，不复用服药话术）。云端 cancel/
 * sos_confirm 只能停云端通知，**不能**清本地告警状态——
 * 失陷/误操作云端压制不了本地鸣响；本地解除只走本地确认
 * 接口（按键/语音 UI 未做，函数预留）。状态不落盘：重启后
 * 若事件仍在离线队列补发，设备 L3 重发会重新触发；重启
 * 本身清掉鸣响是已知边界（见报告）。
 */
#ifndef AJP1_CMD_GUARD_H
#define AJP1_CMD_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------- command_id 去重（持久化） ---------------- */

#define AJP1_MQTT_CMD_DEDUP_CAP 64u

struct ajp1_mqtt_cmd_dedup_entry {
    int64_t  command_id;
    uint32_t expires_at; /* Unix 秒；0 = 未知（时钟不可信时登记） */
    bool     used;
};

struct ajp1_mqtt_cmd_dedup {
    struct ajp1_mqtt_cmd_dedup_entry entries[AJP1_MQTT_CMD_DEDUP_CAP];
    uint8_t head;  /* 下一个覆写槽（满时即最旧条目） */
    uint8_t count;
};

void ajp1_mqtt_cmd_dedup_init(struct ajp1_mqtt_cmd_dedup *d);

/* 是否已处理过。now_unix 非 0 时先清理已过期条目
 * （expires_at 非 0 且 <= now）；清理只影响容量回收，
 * 过期命令重投由翻译层 EXPIRED 判定兜底不执行。 */
bool ajp1_mqtt_cmd_dedup_seen(struct ajp1_mqtt_cmd_dedup *d,
                              int64_t command_id, uint32_t now_unix);

/* 登记一条已处理命令（已存在则刷新 expires_at）。
 * 平台层须在登记后序列化落盘成功才执行命令。 */
void ajp1_mqtt_cmd_dedup_add(struct ajp1_mqtt_cmd_dedup *d,
                             int64_t command_id, uint32_t expires_at);

/* 兼容旧接口：已见过返回 true，未见过登记并返回 false。 */
bool ajp1_mqtt_cmd_dedup_seen_or_add(struct ajp1_mqtt_cmd_dedup *d,
                                     int64_t command_id);

/* 序列化（NVS blob）：magic"CD"+ver+count+head+条目
 * (command_id u64 BE + expires_at u32 BE)+CRC32，逐字段大端。
 * 返回字节数，缓冲不足返回 0。 */
#define AJP1_MQTT_CMD_DEDUP_BLOB_MAX \
    (2 + 1 + 1 + 1 + AJP1_MQTT_CMD_DEDUP_CAP * 12 + 4)
size_t ajp1_mqtt_cmd_dedup_serialize(
    const struct ajp1_mqtt_cmd_dedup *d, uint8_t *out, size_t cap);
/* 反序列化严格校验（magic/ver/长度/CRC/count/head 范围）；
 * 失败返回 false 且 d 被初始化为空表（坏 blob 不拖垮启动，
 * 代价是重启前命令可能重投——命令过期判定仍兜底）。 */
bool ajp1_mqtt_cmd_dedup_deserialize(struct ajp1_mqtt_cmd_dedup *d,
                                     const uint8_t *buf, size_t len);

/* ---------------- L3 本地告警状态机 ---------------- */

/* 触发本地告警的事件（§8.2 枚举）：跌倒疑似/确认、烟、气、SOS。
 * 仅 level>=3 时触发；cancel/confirm/command_result 等
 * 非告警事件即使 level 异常也不触发。 */
bool ajp1_local_alarm_event_triggers(uint8_t event_no, uint8_t level);

enum ajp1_local_alarm_source {
    AJP1_LOCAL_CONFIRM_BUTTON = 1, /* 机身按键（UI 未接） */
    AJP1_LOCAL_CONFIRM_VOICE = 2,  /* 老人语音确认 AUTH_USER（UI 未接） */
};

struct ajp1_local_alarm {
    bool     active;
    uint8_t  event_no;   /* 当前告警事件（active 时有效） */
    uint8_t  level;
    uint8_t  node_id[6]; /* 产生设备 */
    uint16_t boot;
    uint32_t seq;
    uint32_t raised_count;        /* 累计触发（含告警中重复 L3） */
    uint32_t cloud_cancel_ignored; /* 云端取消被忽略计数 */
    /* 声光回调（平台层注入，可为 NULL）：raise 在状态由
     * inactive->active 或告警中收到新 L3 时调用（重触发
     * 鸣响），clear 仅在本地确认解除时调用。 */
    void (*on_raise)(void *user, const struct ajp1_local_alarm *a);
    void (*on_clear)(void *user);
    void *user;
};

void ajp1_local_alarm_init(struct ajp1_local_alarm *a,
                           void (*on_raise)(void *,
                                            const struct ajp1_local_alarm *),
                           void (*on_clear)(void *), void *user);

/* 网关事件入口：L3 跌倒/SOS/烟气置 active 并回调 on_raise，
 * 返回 true；非触发事件返回 false、状态不变。告警中再来
 * L3 更新当前事件并重触发（不叠加多路鸣响状态）。 */
bool ajp1_local_alarm_on_event(struct ajp1_local_alarm *a,
                               const uint8_t node_id[6],
                               uint8_t event_no, uint8_t level,
                               uint16_t boot, uint32_t seq);

/* 云端 cancel(67)/sos_confirm(66) 到达网关时调用：恒不
 * 清本地告警（只停云端通知是后端的事），计数并返回
 * active 状态供日志。命令本身仍按既有路径下发设备。 */
bool ajp1_local_alarm_cloud_cancel(struct ajp1_local_alarm *a,
                                   uint8_t command_no);

/* 本地确认解除（AUTH_USER/本地按键）：active 时清状态、
 * 回调 on_clear、返回 true；未告警返回 false。云端路径
 * 无权调用本函数——桥层只经本地确认 op 排队执行。 */
bool ajp1_local_alarm_local_confirm(
    struct ajp1_local_alarm *a, enum ajp1_local_alarm_source source);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_CMD_GUARD_H */
