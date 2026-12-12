# voice-avatar-box · 老人陪伴智能机器人

面向老年人的语音陪伴与服药提醒机器人，硬件基于 ESP32-S3：语音对话、形象显示、服药提醒与确认，家属通过 APP 绑定设备、设置提醒、查看回执。固件借鉴开源 xiaozhi-esp32 的公开协议与设计，语音链路与业务后端为自研（见 [ajp1-backend](https://github.com/ajp1-dev/ajp1-backend)）。

**当前状态**：这是已在真实家庭场景运行的系统（原 elder-xiaomi 项目）的固件与家属端部分，2026-12-13 拆分导入本仓库。它现在还不是 AJP1 网关——设备层（ESP-NOW/BLE 接入雷达、药箱等适老化设备）尚不存在。

**重写目标**：按 [AJP1 适老化设备开放协议](https://github.com/ajp1-dev/aging-device-open-protocol)（线级规范 v0.4 已冻结）把本机升级为 AJP1 网关（hub）参考实现：适老化设备通过 ESP-NOW / BLE 接入本机，本机把事件经 MQTT 上送统一后端与家属端。路线见下「状态」一节。

## 状态

**按 AJP1 v0.4（冻结版）重写中。** 本仓库 2026-12-13 从 [elder-xiaomi](https://github.com/25283531/elder-xiaomi)（`65248a3`）拆分导入：固件、家属端 APP 与相关工具迁入此处，后端迁入 ajp1-backend。导入时的原始项目说明保留在 `docs/elder-xiaomi-原README.md`。

重写路线：

1. 固件实现 AJP1 网关帧层（帧编解码、AEAD、配对、重放窗口、信标、中继）——同时完成协议冻结时约定的交叉实现验证（Python 生成帧由 ESP32 解、反之亦然）。
2. MQTT 上行：设备事件与命令通道接入统一后端。
3. 参考设备接入（雷达 / 药箱）端到端联调。
4. 家属端适配多设备视图。

语音链路（ASR / TTS / 对话）不在 AJP1 范围内，保留现有自研 WebSocket 链路与统一后端对接。

## 目录

| 路径 | 说明 |
| --- | --- |
| `firmware/` | ESP32-S3 固件（`components/elder` 为本项目组件，编译前由 `tools/merge_to_xiaozhi.py` 合入 xiaozhi 源码树） |
| `app/` | 家属端 APP（uni-app v3 + Vue3），出 H5 / 微信小程序 / Android APK |
| `android/` | Android 原生壳工程（WebView），把 H5 打成 APK |
| `tools/` | 固件与 APP 工具：合入、烧录、素材生成、宿主测试 |
| `docs/` | 烧录指南、手机 APP 开发说明、导入时原始 README |
| `deliverables/` | 固件验收与发布记录 |
| `老人陪伴提醒助手-技术方案-v1.md` | 完整技术方案（硬件、形象引擎、风险清单） |

## 相关仓库

- 协议：[aging-device-open-protocol](https://github.com/ajp1-dev/aging-device-open-protocol)（线级规范 v0.4 已冻结）
- 统一后端：[ajp1-backend](https://github.com/ajp1-dev/ajp1-backend)
- 组织主页：[ajp1-dev](https://github.com/ajp1-dev)
