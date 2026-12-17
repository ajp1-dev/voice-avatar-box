/*
 * AJP1 MQTT 桥纯逻辑（第③c期）：CBOR 事件 -> JSON 翻译、网关事件
 * 30/31/32 JSON、hub/status 与 hub/devices 快照 JSON、命令 JSON ->
 * 下行 CBOR 翻译（含 command_id 去重表与过期判定）、主题拼装、
 * 离线队列（环形语义的定长表 + 满策略 + 节流状态机）。
 *
 * 契约真源：后端 ajp1-backend 的 server/app/ajp1/registry.py
 * （事件/命令注册表与 payload 校验）、handler.py（主题白名单、
 * payload <=16384B、每 mac 令牌桶 600 容量/10 条每秒补充/初始
 * 300、超限 ack 静默丢弃）、service.py（快照对账字段、事件 27
 * 对账以 data.command_id 为首选键）；字段映射真源：线级规范
 * v0.4（冻结版）§8.2/§8.3/§8.6 + 主协议 v0.3.24 §11.4。
 * PUBACK != 落库（毒丸也 ack），本层产出的每条 JSON 必须一次
 * 写对：必填字段缺失/类型错/越界一律翻译失败、绝不产出半成品。
 *
 * JSON 库选型：不用 cJSON（固件 IDF 内置 json 组件、主机需
 * vendored 同一份）。理由：①核心层纪律是零动态分配、调用方给
 * 缓冲，cJSON 树形 API 每节点 malloc，与既有分层冲突且在
 * store_event 热路径引入分配失败面；②后端整数校验拒绝浮点
 * 冒充整数（bool/1.0 均拒），cJSON 以 double 存数、打印
 * seq/ts 等大整数有形态风险，手写整数写出逐位确定；③命令
 * 下行只需解析后端机器生成的定形 JSON（深度 <=3、键为已知
 * ASCII），最小严格解析器约 200 行，比 vendored cJSON 单文件
 * （约 100KB 源码 + 许可证登记 + 主机/固件双份版本对齐）
 * 更轻且可主机全覆盖测试。代价：字符串转义/Unicode 只支持
 * 命令契约需要的子集（见 ajp1_mqtt_cmd.c），不做通用 JSON。
 *
 * 纪律同核心层：纯 C11、零平台依赖、零动态分配、固定容量表。
 * ESP32 侧接线（esp-mqtt 连接/订阅/PUBACK 对账/重连退避/NVS
 * 离线队列落盘）在 elder 的 ajp1_bridge.c，本层只做判定与拼装。
 */
#ifndef AJP1_MQTT_H
#define AJP1_MQTT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_gateway.h"  /* struct ajp1_gateway_event / gen_event */
#include "ajp1_registry.h" /* struct ajp1_registry（快照） */

#ifdef __cplusplus
extern "C" {
#endif

/* 后端 payload 上限 16384B（handler.py _MAX_PAYLOAD）。本层产出
 * 远小于此：设备事件/网关事件/合成 27 均 < 512B（见下），
 * hub/devices 快照 16 台 < 4096B，hub/status < 1024B。 */
#define AJP1_MQTT_PAYLOAD_MAX   16384u
#define AJP1_MQTT_EVENT_JSON_MAX 512u /* 单条可入离线队列的 JSON 上限 */
#define AJP1_MQTT_TOPIC_MAX      96u  /* elder/{32}/device/{12}/command = 63 */

/* ---------------- 注册表名（§8.2 / registry.py EVENT_NAMES） ---------------- */

/* 事件号 0-32 -> 注册表名；越界返回 NULL。name 写了必须与映射
 * 一致（后端校验），本层恒写 name（可读冗余、映射由本表保证）。 */
const char *ajp1_mqtt_event_name(uint8_t event);
/* 命令号 64-70 -> 注册表名；越界返回 NULL。 */
const char *ajp1_mqtt_command_name(uint8_t command);

/* ---------------- 主题拼装 ---------------- */

enum ajp1_mqtt_topic_kind {
    AJP1_MQTT_TOPIC_DEVICE_EVENT,   /* elder/{home}/device/{node}/event */
    AJP1_MQTT_TOPIC_DEVICE_COMMAND, /* elder/{home}/device/{node}/command（订阅用 + 通配另拼） */
    AJP1_MQTT_TOPIC_HUB_EVENT,      /* elder/{home}/hub/event（只收事件 31） */
    AJP1_MQTT_TOPIC_HUB_STATUS,     /* elder/{home}/hub/status */
    AJP1_MQTT_TOPIC_HUB_DEVICES,    /* elder/{home}/hub/devices */
};

/* home_id 16B -> 32 位小写 hex；node_id 6B -> 12 位小写 hex。
 * out 含 NUL。主题拼装失败（缓冲不足/参数错）返回 0。 */
void ajp1_mqtt_home_hex(const uint8_t home_id[AJP1_HOME_ID_LEN],
                        char out[33]);
void ajp1_mqtt_node_hex(const uint8_t node_id[6], char out[13]);
size_t ajp1_mqtt_topic(enum ajp1_mqtt_topic_kind kind,
                       const uint8_t home_id[AJP1_HOME_ID_LEN],
                       const uint8_t node_id[6], /* hub 主题可为 NULL */
                       char *out, size_t cap);
/* 订阅通配主题 elder/{home}/device/+/command。 */
size_t ajp1_mqtt_topic_subscribe_commands(
    const uint8_t home_id[AJP1_HOME_ID_LEN], char *out, size_t cap);

/* 解析下行命令主题：校验 home 与本机一致、node 为 12 位小写
 * hex 并还原 6B。任一不符返回 false（ACL 已在后端做，这里是
 * 防串话的第二道闸）。 */
bool ajp1_mqtt_parse_command_topic(
    const char *topic, size_t topic_len,
    const uint8_t home_id[AJP1_HOME_ID_LEN], uint8_t node_out[6]);

/* ---------------- 设备事件 CBOR -> JSON ---------------- */

struct ajp1_mqtt_event_in {
    const struct ajp1_gateway_event *ev; /* node/type/event/level/boot/seq/cbor */
    uint16_t key_epoch;   /* 注册表当前值（event_id 组成，ev->event_id 已含） */
    uint32_t ts;          /* Unix 秒；0 = 时钟不可信，省略 ts 字段 */
    int64_t  command_id;  /* 事件 27 且本地映射命中时注入 data.command_id；
                             -1 = 不注入（其余事件忽略） */
    /* 翻译诊断（可为 NULL）：未知/非法可选 data 键被跳过的个数
     * （§8.3：非法值丢字段、整包不丢；未知可选键忽略）。 */
    unsigned *skipped_keys;
};

/*
 * 设备事件 0-29 翻译为后端 JSON：
 * {"v":1,"event_id":{"node_id":hex12,"key_epoch":N,"boot":N,
 *  "seq":N},"event":N,"name":"...","level":N,"ts":N,
 *  "data":{...},"cap":{...},"type":N}
 * data 键映射见 ajp1_mqtt_json.c 的 §8.3 键表注释；必填字段
 * 缺失/类型错/越界返回 0（不产出毒丸）。cap 仅在 CBOR cap map
 * 存在或 data.bat 为 0-100 时出现（cap.battery 取 bat 值，
 * 后端 upsert_device 以此更新电量；CBOR cap 的 battery 布尔
 * 是"有电池"能力位、不是电量，不进 JSON cap.battery）。
 * 成功返回 JSON 字节数（不含 NUL，out 已 NUL 结尾）。
 */
size_t ajp1_mqtt_event_json(const struct ajp1_mqtt_event_in *in,
                            char *out, size_t cap);

/* ---------------- 网关事件 30/31/32 与合成 27 ---------------- */

/* 事件 30 device_revoked（device event 主题）：data.node_id 与
 * 主题 node 一致（后端 _node_match）；serial/reason 必填
 * （主协议 §11.4：serial 为设备序列号、reason 为本地删除/CRL
 * 命中）。注册表无 serial 字段，调用方传 node hex 占位并在
 * 报告中声明，待注册表补字段后换真值。level 恒 0。 */
size_t ajp1_mqtt_gen30_json(const uint8_t node_id[6],
                            const char *serial, const char *reason,
                            uint32_t ts, char *out, size_t cap);

/* 事件 31 pair_attempt_blocked（hub/event 主题，后端只在此
 * 主题收 31）：顶层 level 恒 1，data.level 为配对级别 1-3，
 * data.until 为锁释放 Unix 秒（时钟不可信时调用方传相对秒，
 * 后端只校验整数），data.locked 区分锁定/解除。去重键为
 * home+31+ts+link_mac，ts 必须恒带且重发不变（离线队列
 * 保存整条 JSON，重发逐字节一致，天然满足）。 */
size_t ajp1_mqtt_gen31_json(const uint8_t link_mac[6],
                            uint8_t pair_level, uint32_t until,
                            bool locked, uint32_t ts,
                            char *out, size_t cap);

/* 事件 32 device_needs_repair（device event 主题）：
 * data.node_id + data.observed_boot 必填。level 取触发帧的
 * 告警级（gen_event.level）。 */
size_t ajp1_mqtt_gen32_json(const uint8_t node_id[6],
                            uint16_t observed_boot, uint8_t level,
                            uint32_t ts, char *out, size_t cap);

/*
 * 网关合成 command_result（事件 27，device event 主题）：
 * 过期/未知命令/设备未知/网关对账过期时由网关代发——后端
 * 收到 27 即置 acked 且不看 status 值，失败也必须发
 * （status 非 0），否则命令永远停在 sent。
 * event_id 自造：node_id=目标设备、seq=0x80000000|command_id
 * （高位与设备真实 seq 空间隔离，防去重相撞）、key_epoch/
 * boot 用注册表当前值（设备未知时传 0）。data 必填
 * correlation（12 位小写 hex）+ status，恒带 command_id
 * （后端对账首选键）与 error_code。device_type >6 表示未知、
 * 省略 type 字段。correlation 为 NULL 时填全零 hex。
 */
struct ajp1_mqtt_result_in {
    uint8_t  node_id[6];
    uint16_t key_epoch;
    uint16_t boot;
    int64_t  command_id;
    const uint8_t *correlation; /* 6B，可为 NULL */
    uint8_t  status;            /* 0 成功 1 失败 2 过期（与网关对账口径一致） */
    uint8_t  error_code;        /* §9 全局错误码，成功时 0 */
    uint8_t  device_type;       /* 0-6，>6 省略 type */
    uint32_t ts;
};
size_t ajp1_mqtt_result_json(const struct ajp1_mqtt_result_in *in,
                             char *out, size_t cap);

/* ---------------- hub/status 与 hub/devices ---------------- */

/* hub/status：{"v":1,"online":bool,"caps":{...}}，caps 全量
 * 替换（后端 update_hub_status）。显式 online:false 才置离线
 * （优雅关机最后一报）；周期上报 online:true。stat 为网关
 * 丢帧/处理计数（排障可见性），可为 NULL（省略 stat 段）。 */
struct ajp1_mqtt_status_in {
    bool        online;
    const char *fw;            /* 固件版本串，可为 NULL */
    unsigned    device_count;
    unsigned    queue_depth;   /* 离线队列当前条数 */
    uint32_t    uptime_s;
    const struct ajp1_gateway *gw; /* 取 stat 计数，可为 NULL */
};
size_t ajp1_mqtt_status_json(const struct ajp1_mqtt_status_in *in,
                             char *out, size_t cap);

/*
 * hub/devices 注册表快照：{"v":1,"devices":[...]}，权威对账
 * ——不在快照的已知设备被后端标记吊销，故必须全量、node_id
 * 必须写对。每台字段：node_id/device_type/pairing_level/
 * key_epoch/schema_version/capabilities{ble,battery,relay,
 * local_alarm}/online，battery 已知时带（0-100）。
 * 刻意不发 name/room：注册表无 name，room 默认值 4（其他）
 * 与家属端在后端改的房间无法区分，发了会覆盖家属设置；
 * 后端对缺失字段保留原值（service.sync_devices）。
 * battery 与 registry->devices 同下标，-1 = 未知（省略）。
 */
size_t ajp1_mqtt_devices_json(const struct ajp1_registry *registry,
                              const int16_t battery[AJP1_REGISTRY_MAX_DEVICES],
                              char *out, size_t cap);

/* ---------------- 命令 JSON -> 下行翻译 ---------------- */

/* 命令翻译结果。verdict 决定桥的动作：
 *  EXECUTE   -> ajp1_gateway_send_command(cmd_event, data_cbor)
 *  EXPIRED   -> 不执行，合成 27（status=2, error=0x0D）
 *  REJECT    -> 不执行，合成 27（status=1, error=error_code）；
 *               command_id 已解析时才有回执可发
 *  UNPARSEABLE -> JSON 坏/无 command_id，无法回执，只打日志
 *               （后端命令停在 sent，靠后端过期收尾） */
enum ajp1_mqtt_cmd_verdict {
    AJP1_MQTT_CMD_EXECUTE = 0,
    AJP1_MQTT_CMD_EXPIRED,
    AJP1_MQTT_CMD_REJECT,
    AJP1_MQTT_CMD_UNPARSEABLE,
};

struct ajp1_mqtt_cmd_out {
    enum ajp1_mqtt_cmd_verdict verdict;
    int64_t  command_id;   /* UNPARSEABLE 时为 -1 */
    uint8_t  command;      /* 64-70 原值（未知号也保留供日志） */
    uint8_t  cmd_event;    /* 线级命令码 0x40-0x46（EXECUTE 时有效） */
    uint8_t  level;        /* 下行帧告警级（按命令定，见实现注释） */
    uint32_t ttl_ms;       /* 网关对账过期时长（由 expires_at 推导） */
    uint8_t  error_code;   /* REJECT/EXPIRED 时的 §9 错误码 */
    uint8_t  data_cbor[AJP1_GATEWAY_CMD_DATA_MAX];
    size_t   data_len;     /* 0 = 无 data（sos_confirm/device_query） */
};

/*
 * 解析后端下行 {"v":1,"command_id":N,"command":64-70,
 * "name":"...","data":{...}|null,"expires_at":N|null} 并按
 * §8.6 翻译 data 为 CBOR map（键与 §8.3 同一键空间）：
 *   64 light_set   {state 必填 0-2, bri 可选（>100 钳到 100，
 *                  后端冒烟曾下发 bri=200，线级量程 0-100）}
 *   65 remind      {slot 1-16, mode 0-2} 两者必填
 *   66 sos_confirm 无 data
 *   67 cancel      {event_id, cancel_reason 0-5} 两者必填；
 *                  event_id 接受 28 位 hex 串或
 *                  {node_id,key_epoch,boot,seq} 对象两种形态
 *                  （后端只校验存在性、形态未定版，两收）
 *   68 device_query 无 data
 *   69 rekey       无 data，网关状态机发起 0x45（§8.6）
 *   70 switch_set  {state 必填 0/1}
 * 未知命令号 -> REJECT（error=0x0C 格式错误）。
 * now_unix=0 表示时钟不可信：不判过期，ttl 取默认 120 秒。
 * expires_at 已过 -> EXPIRED；未过 ttl = 剩余秒（钳 5s-3600s）。
 */
enum ajp1_mqtt_cmd_verdict ajp1_mqtt_command_translate(
    const char *json, size_t json_len, uint32_t now_unix,
    struct ajp1_mqtt_cmd_out *out);

/* command_id 去重表（重订阅补发会重复投递同一命令）：环形
 * 保留最近 32 个已处理 id。易失即可——重启后后端只补发
 * queued（未收到过的）命令，sent 不重发，重复执行窗口只在
 * 同一连接生命周期内。 */
#define AJP1_MQTT_CMD_DEDUP_CAP 32u
struct ajp1_mqtt_cmd_dedup {
    int64_t ids[AJP1_MQTT_CMD_DEDUP_CAP];
    uint8_t head;
    uint8_t count;
};
void ajp1_mqtt_cmd_dedup_init(struct ajp1_mqtt_cmd_dedup *d);
/* 已见过返回 true（调用方忽略该命令、不重复执行不重复回执）；
 * 未见过则登记并返回 false。 */
bool ajp1_mqtt_cmd_dedup_seen_or_add(struct ajp1_mqtt_cmd_dedup *d,
                                     int64_t command_id);

/* ---------------- 离线队列 ---------------- */

/*
 * 离线队列设计（容量/条目/满策略/落盘时机）：
 * - 容量 64 条定长表（非环形下标、靠 seq_no 定序）：条目 =
 *   主题种类 + node_id + 优先级（level）+ seq_no（单调入队
 *   号）+ JSON payload（<=512B）。主题不存全串，发布时由
 *   home_id + 种类 + node 现场拼（home 变更即恢复出厂，
 *   旧队列随 NVS 擦除，不存在跨 home 残留）。
 * - 只排队必须可靠送达的：设备事件、网关事件 30/31/32、
 *   command_result 27。hub/status 与 hub/devices 不入队——
 *   连接时/周期/变更时现生成快照，排队旧快照反而会用过期
 *   注册表对账吊销新设备。
 * - 满策略：L3 永不被淘汰。满时淘汰"最旧的、level 不高于
 *   入队条目且 level<3"的条目（L0 心跳不能挤掉 L2，L3 可
 *   挤掉任意非 L3）；无可淘汰者则拒绝入队（store_event
 *   返回 false，设备收到 RECEIVED 而非 STORED、L3 会重发；
 *   网关事件则日志告警丢失）。
 * - 补发顺序：L3 优先（最旧 L3 先），其余 FIFO（seq_no 升序，
 *   保事件时序）。单条在途（QoS1 等 PUBACK 才删），断线/
 *   超时保留条目重发，后端 event_uid 去重兜底。
 * - 节流：后端令牌桶 10 条/秒补充、超限 ack 静默丢弃（真丢
 *   数据），且桶状态跨重连保留、初始值未知。故本端恒速
 *   110ms/条（约 9.1 条/秒，任意 1 秒窗内 <=10 条），
 *   status/devices 与队列补发共用同一节流器，活事件也走
 *   队列统一出口（延迟 <=110ms，换取顺序与对账单一路径）。
 * - 落盘：本层只管内存表与条目序列化；平台层每条入队/
 *   淘汰/删除后把受影响槽位写 NVS 并 commit，成功才向
 *   网关确认 stored。条目 blob 带 CRC32，重启加载逐条校验，
 *   坏条目丢弃计数、不拖垮整队。
 */
#define AJP1_MQTT_QUEUE_CAP 64u

struct ajp1_mqtt_queue_entry {
    bool     used;
    uint8_t  kind;    /* enum ajp1_mqtt_topic_kind（仅 event/hub_event 入队） */
    uint8_t  level;   /* 0-3，L3 优先保留/补发 */
    uint8_t  node_id[6];
    uint32_t seq_no;  /* 单调入队号，定序与对账键 */
    uint16_t len;     /* payload 字节数 */
    char     payload[AJP1_MQTT_EVENT_JSON_MAX];
};

struct ajp1_mqtt_queue {
    struct ajp1_mqtt_queue_entry entries[AJP1_MQTT_QUEUE_CAP];
    uint32_t next_seq; /* 下一 seq_no，重启后由加载的最大值+1 续 */
    unsigned count;
    /* 诊断计数（hub/status 可见性/排障） */
    uint32_t stat_evicted;  /* 满时被淘汰条数 */
    uint32_t stat_rejected; /* 满且无可淘汰被拒条数 */
};

void ajp1_mqtt_queue_init(struct ajp1_mqtt_queue *q);
unsigned ajp1_mqtt_queue_count(const struct ajp1_mqtt_queue *q);

/*
 * 入队。成功返回槽位下标（>=0），平台层须把该槽序列化落盘
 * 后才算 stored；若淘汰了旧条目，淘汰的正是同一槽位（覆写
 * 落盘即完成淘汰的持久化）。失败返回 -1（满且无可淘汰 /
 * payload 超限 / 参数错），队列不变。
 * evicted_out 可为 NULL；非 NULL 时写是否发生了淘汰。
 */
int ajp1_mqtt_queue_push(struct ajp1_mqtt_queue *q,
                         enum ajp1_mqtt_topic_kind kind,
                         const uint8_t node_id[6], uint8_t level,
                         const char *payload, size_t len,
                         bool *evicted_out);

/* 下一条待发（L3 优先、其余 FIFO），跳过 inflight_seq
 * （0xFFFFFFFF = 无在途）。空返回 NULL。返回指针在下一次
 * push/remove 前有效。 */
const struct ajp1_mqtt_queue_entry *ajp1_mqtt_queue_next(
    const struct ajp1_mqtt_queue *q, uint32_t inflight_seq);

/* 按 seq_no 删除（PUBACK 到达后调用）。返回被删槽位下标
 * （平台层据此擦 NVS 键），不存在返回 -1。 */
int ajp1_mqtt_queue_remove(struct ajp1_mqtt_queue *q, uint32_t seq_no);

/* 条目序列化（NVS blob）：magic"MQ"+ver+kind+level+node+
 * seq_no+len+payload+CRC32，逐字段大端。反序列化严格校验，
 * 成功返回 true 并填 entry（used=true）。 */
#define AJP1_MQTT_ENTRY_BLOB_MAX (2+1+1+1+6+4+2+AJP1_MQTT_EVENT_JSON_MAX+4)
size_t ajp1_mqtt_entry_serialize(const struct ajp1_mqtt_queue_entry *e,
                                 uint8_t *out, size_t cap);
bool ajp1_mqtt_entry_deserialize(struct ajp1_mqtt_queue_entry *e,
                                 const uint8_t *buf, size_t len);

/* 把一条已反序列化的条目放回队列指定槽（重启加载用）：
 * 槽须为空，next_seq 自动推进到 seq_no+1 以上。 */
bool ajp1_mqtt_queue_restore(struct ajp1_mqtt_queue *q, unsigned slot,
                             const struct ajp1_mqtt_queue_entry *e);

/* 节流器：恒速 110ms/条。can_send 只判定，mark_sent 在
 * publish 成功发出后调用推进下一次许可时刻。空闲后第一条
 * 立即放行（不攒突发额度——后端桶初始/残余未知，突发正是
 * 超限丢数据的来源）。 */
#define AJP1_MQTT_PACE_MS 110u
struct ajp1_mqtt_pacer {
    uint64_t next_ok_ms;
};
void ajp1_mqtt_pacer_init(struct ajp1_mqtt_pacer *p);
bool ajp1_mqtt_pacer_can_send(const struct ajp1_mqtt_pacer *p,
                              uint64_t now_ms);
void ajp1_mqtt_pacer_mark_sent(struct ajp1_mqtt_pacer *p,
                               uint64_t now_ms);
/* 距下一次许可的毫秒数（已可发返回 0），供任务算等待超时。 */
uint32_t ajp1_mqtt_pacer_wait_ms(const struct ajp1_mqtt_pacer *p,
                                 uint64_t now_ms);

/* ---------------- 连接安全决策（强制 TLS） ---------------- */

/*
 * AJP1 连接是否 TLS 由 OTA ajp1_mqtt 段的显式 tls 标志决定，
 * **不由端口推断**（旧实现按 8883 推断：非 8883 的 TLS 口会被
 * 当明文、明文口配成 8883 会被当 TLS，两头都错）。决策纯逻辑
 * 在此，平台层（elder ajp1_bridge.c）只负责读 NVS、按决策
 * 配置 esp-mqtt、把拒绝原因打进日志：
 *
 *   tls 标志 = 1        -> TLS 连接（任意端口），cert bundle
 *                          校验证书链+主机名；TLS 失败只退避
 *                          重连，**绝不自动降级明文**（降级
 *                          开关在本层不存在，平台层也不许加）。
 *   tls 标志 = 0 / 缺失 -> 默认拒绝连接（安全默认：旧 NVS 无
 *                          标志、旧后端不下发标志，都按拒绝
 *                          明文处理）；仅编译期
 *                          CONFIG_ELDER_AJP1_MQTT_ALLOW_PLAINTEXT
 *                          （默认关）打开时才允许明文。
 *   tls 标志为其它值    -> 拒绝（畸形配置 fail-closed，不猜）。
 *
 * OTA 段里即使出现关闭证书校验的字段（verify/insecure 等），
 * 也一律忽略：insecure_requested 字段只为把「忽略」写成可测
 * 的行为而存在，决策函数不读它。校验策略是编译期决定，
 * 不接受服务端下发降级——服务端被攻破时不能顺带关掉校验。
 */
enum ajp1_mqtt_conn_decision {
    AJP1_MQTT_CONN_TLS = 0,        /* TLS 连接（校验恒开） */
    AJP1_MQTT_CONN_PLAINTEXT,      /* 明文连接（仅编译期放行时） */
    AJP1_MQTT_CONN_REFUSE_PLAINTEXT, /* 明文未放行：拒绝 */
    AJP1_MQTT_CONN_REFUSE_INVALID,   /* host/port/tls 标志畸形：拒绝 */
};

/* tls 标志三态：NVS 无键 = MISSING（旧固件/旧后端存量），
 * OTA 段 tls=false 存 0、tls=true 存 1。 */
#define AJP1_MQTT_TLS_MISSING (-1)
#define AJP1_MQTT_TLS_FALSE   0
#define AJP1_MQTT_TLS_TRUE    1

struct ajp1_mqtt_conn_in {
    const char *host;         /* 可为 NULL/空串（畸形） */
    int port;                 /* 1-65535 之外为畸形 */
    int tls_flag;             /* 上面三态，其它值为畸形 */
    bool allow_plaintext;     /* 编译期放行开关的取值 */
    bool insecure_requested;  /* OTA 段要求关校验：恒忽略 */
};

enum ajp1_mqtt_conn_decision ajp1_mqtt_conn_decide(
    const struct ajp1_mqtt_conn_in *in);

/*
 * 解析旧格式 endpoint "host:port"（新段 host/port 字段缺失时
 * 的兜底；tls 标志仍单独决定 TLS，endpoint 本身不携带安全
 * 语义）。host 写入 host_out（含 NUL），port 写入 *port_out。
 * 形态非法（无冒号/空 host/端口非纯数字/越界/缓冲不足）
 * 返回 false，输出不保证。IPv6 字面量不支持（后端下发的是
 * 域名或 IPv4；证书 SAN 校验也要求域名）。
 */
bool ajp1_mqtt_parse_endpoint(const char *endpoint, char *host_out,
                              size_t host_cap, int *port_out);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_MQTT_H */
