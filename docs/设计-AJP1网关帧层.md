# 设计：AJP1 网关帧层（重写第③期，固件侧）

> 状态：已批准（2026-12-13 晚，五个待定问题全部按推荐）。③a 核心层已完成并推送；③b 网关层已实施（配对/注册表/网关调度/ESP32 平台层/elder 胶水，开关 `ELDER_AJP1_ENABLE` 默认关），主机测试 111+83+146 项、Python 交叉 20/20，待提交后 CI 固件编译与双板真机联调；③c MQTT 桥未做。
> 缺口补全第一批（2026-12-17，工作区未提交）：全局未认证配对限速
> （令牌桶+单窗预算+持续重试优先道，`ajp1_pair_ratelimit.c`）、
> Relay 网关拆封/封装（`ajp1_gateway_relay.c`，`relay_enabled`
> 门控默认关，设备侧转发未做）、CRL 纯逻辑（`ajp1_crl.c`，未接
> L1）、`elder_ajp1_revoke_device()` 本地吊销接口。主机测试
> 552 项、交叉 20/20。本文其余内容为 ③ 期设计原文。
> 缺口补全第二批（2026-12-17，工作区未提交）：MQTT 强制 TLS
> 显式标志（581 项）。第三批（2026-12-17，工作区未提交）：
> Rekey 0x45 双端状态机（§8.6 全流程：待换钥事务先落盘、
> 设备提交四元组、回复丢失收敛、旧 epoch 保留窗口、冻结线
> 与预防性触发、24 小时安全故障、MQTT 命令 69 接通），注册
> 表序列化升 v3/208B（v1/v2 只读兼容），设备状态 blob
> AJD1 v1/353B。主机测试 663 项、Python 交叉 30/30（含
> V7/V8/V9/V11 Rekey 向量逐字节）。
> 依据：线级规范 v0.4（冻结，`ajp1-dev/aging-device-open-protocol` wire/ajp1-wire-v0.4.md）、主协议 v0.3.24 §11 网关层、第②期后端事件层（`ajp1-backend` d26bee3，开关 `ELDER_AJP1_MQTT`）。
> 本期兼做冻结时定的**交叉实现**：Python 生成帧由 ESP32 侧代码解、反之亦然，逐字节对向量 V1–V13。

## 1. 目标与范围

音箱（ESP32-S3）成为 AJP1 网关：ESP-NOW 收发线级帧、配对与设备注册表、事件上送后端 MQTT、命令下行到设备。完成后第④期参考设备（雷达/药箱）有真网关可配对联调，后端事件层有真数据源。

**本期做**：帧编解码、密钥派生与 AEAD、防重放、信标/发现、L2 配对、注册表与双槽存储、Data/ACK/Probe、命令下行与 command_result、MQTT 桥（注册表快照/事件/命令/状态）、离线排队补发、交叉实现验证。

**本期不做**（明确推迟，接口预留）：

- **BLE 传输**：线级 §14 共存风险（Wi-Fi+BLE Scan+ESP-NOW 三者同跑不稳定），且主板已预留 C3 协处理器位。ESP-NOW 先行，传输层抽象留 BLE 插槽。
- **L1 证书配对**：需要 Root CA 与证书签发流程，参考设备是我们自己的，先 L2（规范推荐 DIY 级别）。L1 的帧与校验接口预留，证书验证后补。
- **L3 TOFU**：规范定位仅限实验、默认关闭，本期不实现（音箱最低级别策略默认拒绝 L3，符合 §7.1）。
- **中继（Relay type 6）与 CRL 吊销分发**：单跳中继要等参考设备有常电中继角色再联调；吊销先做本地吊销（删配对记录+墓碑+事件 30 上送），CRL 签名分发随 L1 一起做。向量 V5/V10/V12 的编解码在核心层先过（纯函数，不接调度）。

## 2. 模块划分

新建独立组件 `firmware/components/ajp1/`，不塞进 elder：协议核心要能被参考设备固件（雷达/药箱，C3）直接复用，elder 是音箱业务组件。

```
firmware/components/ajp1/
  include/
    ajp1_frame.h      帧头编解码、len 白名单、flags 逐帧规则
    ajp1_crypto.h     HKDF/AES-GCM/HMAC/Ed25519 抽象（平台实现注入）
    ajp1_cbor.h       最小 CBOR 编解码（只支持规范用到的类型）
    ajp1_pair.h       配对状态机（L2 SPAKE2+；L1 接口预留）
    ajp1_registry.h   设备注册表、双槽配对存储、墓碑、防重放窗口
    ajp1_gateway.h    网关调度：收帧分发、ACK 策略、命令队列、事件出口回调
    ajp1_transport.h  传输抽象（send/recv 回调；ESP-NOW 实现、BLE 预留）
  src/                对应 .c，纯 C、零 ESP-IDF 依赖（核心层）
  port/esp32/         mbedTLS/Monocypher 加密实现、ESP-NOW 传输、NVS 存储
```

分层纪律（照 elder_rmd_sched 的先例）：核心层纯函数+状态机、零平台依赖，主机 gcc 可直接编译跑单测；平台层只做加密原语、传输、存储三件注入。音箱侧胶水（MQTT 桥、语音播报联动、配对 UI）放 elder 组件新文件 `ajp1_bridge.c`，经 elder_bridge.cc 接 Application。

**加密原语选型**：AES-128-GCM/HKDF-SHA256/HMAC/X25519 用 mbedTLS（已链接，硬件 AES 加速）；Ed25519 与 SPAKE2+ 的 P-256 运算 mbedTLS 没有（线级 §3.5 已写明），引入 **Monocypher**（单文件、几 KB、含 Ed25519 与 X25519；P-256 需另补——SPAKE2+ 用 P-256 群，Monocypher 不含，候选 micro-ecc 或 mbedTLS 的 ecjpake 底层 ec 模块拼 SPAKE2+）。这是本期最大的第三方依赖决策，见 §7 待定问题 2。

## 3. 关键设计点

### 3.1 帧层（线级 §2/§4/§9/§10）

- `encode_header/decode_header` 逐字段序列化，禁止结构体内存直发（§2.3）。
- 接收路径顺序写死：magic/ver → len 白名单 → flags 逐帧规则（该拒的位非零直接拒）→ peer_id 查表（查不到且非 Beacon/Discover/Pair 直接丢，不碰 AES）→ 防重放窗口 → AEAD 解密 → CBOR 校验（level 与 flags 一致、事件必填字段）。每级丢帧计数，计数经 hub/status 上送（排障可见性）。
- 防重放：每设备每方向 `(boot, seq)` 窗口 + WRAP 世代判定（§4.1），状态随配对记录持久化；boot_counter 本机单调递增、NVS 双槽防掉电回滚。
- ACK 策略：Data 需 ACK 时，**事件落入离线队列（NVS）后才回 STORED ACK**，与后端落库后 PUBACK 同语义——断网时设备拿到 STORED 即可删本地副本，音箱负责补发到底。L3 事件本地声光+语音播报不等后端。

### 3.2 配对与注册表（线级 §7/§13）

- L2 四步握手状态机，失败限速与指数退避按 §7.2（只有密码学验证过的失败计数、不永久锁）。
- 配对入口 UX：音箱侧确认（按键/语音/管理页输 4 位码）+ 设备侧按键窗口 ≤5 分钟，两者同时成立（§7.1 写死）。本期先做管理页/串口输码 + 音箱按键确认，语音输码随家属端期。
- 注册表：node_id 分配（默认取设备 MAC、查冲突、墓碑不复用）、双槽配对存储（§7.3，掉电不丢新记录）、key_epoch、能力集、房间（家属端改，后端下发同步）。
- home_id：首次建家随机生成 128 位、NVS 持久化、不得由 MAC 派生（主协议 §11.2）；恢复出厂换新 home_id、旧设备全部需重配（后端 resolve_home 已支持换 home 吊销旧绑定）。

### 3.3 MQTT 桥（对接第②期后端）

- esp-mqtt 客户端（xiaozhi 树已有 esp_mqtt 封装可参考，但 AJP1 桥独立连接还是与语音 MQTT 共用一条连接，见 §7 待定问题 3）。
- 凭据：与语音 MQTT 同形态 HMAC 派生（后端 broker 已支持），client_id/username/password 由设备 token 体系签发——需要后端 OTA/sync 响应下发 AJP1 MQTT 段，或复用现有 mqtt 段。**注意第②期刻意解耦**：开 AJP1 不触发 OTA mqtt 段下发；固件侧上线时要与后端约定下发条件，避免存量设备被动切语音通道。
- 主题：`elder/{home_id}/hub/devices` 快照（配对/吊销/上线变化时发）、`device/{node}/event` 上送（QoS1，等 PUBACK 才删离线队列）、`hub/event`（31 等）、`hub/status`、订阅 `device/+/command`。
- CBOR→JSON 翻译在音箱侧完成（主协议：Payload JSON 与线级 CBOR 逻辑同构，device_id = node_id 小写 hex，第②期已定）。
- 命令下行：MQTT 命令 → 线级 Data 帧（correlation 映射后端 command id）→ 设备 command_result → 事件 27 上送对账；设备离线时命令在音箱排队至 expires_at，过期回 failed。

### 3.4 离线与可靠性

- 事件离线队列 NVS 环形（容量按 L3 优先保留：满时先丢 L0/L1 心跳类，L2/L3 不丢），联网后按序补发，后端 event_uid 去重兜底。
- 无线调度（§14）：ESP-NOW 接收常开；信标广播间隔与 Wi-Fi 语音流量错峰；音频播放期间不做配对扫描类高占空操作。本期先测 Wi-Fi+ESP-NOW 与 +音频播放两态（§14 四态表的前两行相关项），BLE 两态随 BLE 期。

## 4. 交叉实现验证（本期验收核心）

三层，全部进 CI：

1. **向量层**：C 核心在主机（gcc）复现 V1–V13 逐字节（加密原语主机侧用 OpenSSL/libsodium 对照实现注入，接口与 ESP32 侧一致）；协议仓 `verify_vectors.py`/`flip_test.py` 继续守规范侧。
2. **交叉层**：Python 参考实现（协议仓 tools/ 新增 `ajp1_ref.py`，从 verify_vectors 抽出可复用编解码）生成随机帧集（合法+变异）→ C 主机程序解码判定；C 生成 → Python 解码判定。两边判定不一致即红。
3. **真机层**：ESP32-S3 网关 + 第二块 ESP32 跑最小设备模拟（配对→跌倒事件→ACK→命令→command_result），串口日志断言；后端开 `ELDER_AJP1_MQTT` 端到端看事件落库、家属 API 可查。

主机测试接 robot 仓 elder-host-test 同类 job（新 job 或并入），静态冒烟守接线（照现有 smoke_* 模式）。

## 5. 分工

照第②期模式：批量代码调编程 API（deepseek-v4.1-flash）按接口契约生成；**协议/安全关键代码（帧校验顺序、配对状态机、防重放、密钥派生）助手亲写或逐行审核**；验收脚本助手亲写。单文件 ≤400 行拆分（第②期教训）。

## 6. 里程碑

- **③a 核心层**：frame/cbor/crypto 抽象/registry 纯逻辑 + 主机向量测试 V1–V13 + Python 交叉。验收：CI 绿、向量逐字节。
- **③b 网关层**：ESP-NOW 传输、信标/发现、L2 配对、Data/ACK/Probe、注册表 NVS。验收：双板真机配对+事件+ACK。
- **③c MQTT 桥**：快照/事件/命令/状态、离线队列补发、后端端到端。验收：模拟设备跌倒事件出现在家属 API，命令下行回执 acked。
- 每步独立 commit、CI 绿再下一步；发现规范问题走勘误（冻结纪律），不私自改线级行为。

## 7. 待定问题（请作者拍板，附推荐）

1. **传输范围**：本期只做 ESP-NOW，BLE 推迟到 C3 协处理器硬件就绪后。推荐：是（§14 共存风险 + 参考设备都是 ESP 芯片，ESP-NOW 够用）。
2. **P-256/SPAKE2+ 实现来源**：候选 (a) micro-ecc（小、成熟，但维护停滞）；(b) mbedTLS ec 模块自拼（无新依赖，但 SPAKE2+ 拼装要自己保证常数时间与点校验，审核负担大）；(c) libsodium（全家桶，Flash 占用大）。推荐：(a) micro-ecc 只取 P-256 群运算 + Monocypher 管 Ed25519/X25519，两个单文件级依赖，向量 V6 逐字节验收兜底。
3. **MQTT 连接**：AJP1 桥与语音 MQTT 共用一条连接，还是独立连接？推荐：独立连接（语音通道可独立开关/切 WebSocket，AJP1 事件可靠性不被语音会话生命周期绑架；broker 侧同 mac 双连接需确认不互踢——第②期 broker 按连接管理、publish_to_mac 定向投递，双连接时命令只进订了命令主题的那条，需在 ③c 前在后端补一条冒烟确认）。
4. **配对输码入口**：本期先管理页+串口，语音输码推迟。推荐：是（语音输码要动对话链路，家属端期一起做）。
5. **③a 是否先行单独交付**：核心层+向量交叉先做完给作者看结果，再进真机层。推荐：是（冻结后第一次交叉实现，结果本身就是协议健康度报告；万一要勘误，越早越好）。
