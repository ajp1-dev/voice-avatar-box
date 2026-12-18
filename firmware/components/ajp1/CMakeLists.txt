# AJP1 协议组件（线级 v0.4 冻结版）：③a 核心层 + ③b ESP32 平台层。
#
# 分层：
#   include/ + src/      核心层纯 C11、零 ESP-IDF 依赖、零动态分配，
#                        可被参考设备固件（雷达/药箱）直接复用；
#                        主机验收见 tools/test_ajp1_host/。
#   port/esp32/          ESP32 注入：mbedTLS（P-256 走 ECP
#                        secp256r1）/Monocypher 加密、ESP-NOW
#                        传输、NVS 存储。
#   third_party/         vendored Monocypher 4.0.3（原样未改，
#                        来源/许可证见 third_party/README.md；
#                        micro-ecc 已按用户决定移除，P-256 改
#                        mbedTLS，见该 README）。
#   port/host/           主机 OpenSSL 加密实现，不进固件（不在 SRCS）。
#
# 开关语义：本组件被 elder 无条件 REQUIRES，始终参与编译；
# 是否启动网关由 elder 的 CONFIG_ELDER_AJP1_ENABLE 决定（默认关）。
# 关时无调用方，IDF 的 -ffunction-sections + --gc-sections 回收
# 全部 AJP1 代码，固件行为零变化（代价只有编译时间）。
# 组件进入 xiaozhi 构建树靠 tools/merge_to_xiaozhi.py 同步拷贝
# （与 elder 同机制）。

idf_component_register(
    SRCS
        # 核心层（③a + ③b 网关/配对/注册表纯逻辑）
        "src/ajp1_frame.c"
        "src/ajp1_cbor.c"
        "src/ajp1_keys.c"
        "src/ajp1_replay.c"
        "src/ajp1_crypto_util.c"
        "src/ajp1_registry.c"
        "src/ajp1_registry_ser.c"
        "src/ajp1_dual_slot.c"
        "src/ajp1_rekey.c"
        "src/ajp1_rekey_dev.c"
        "src/ajp1_rekey_dev_rx.c"
        "src/ajp1_rekey_dev_cmd.c"
        "src/ajp1_rekey_dev_ser.c"
        "src/ajp1_pair.c"
        "src/ajp1_pair_backoff.c"
        "src/ajp1_pair_ratelimit.c"
        "src/ajp1_crl.c"
        "src/ajp1_pair_crypto.c"
        "src/ajp1_pair_dev.c"
        "src/ajp1_gateway.c"
        "src/ajp1_gateway_data.c"
        "src/ajp1_gateway_cbor.c"
        "src/ajp1_gateway_cmd.c"
        "src/ajp1_gateway_rekey.c"
        "src/ajp1_gateway_relay.c"
        # MQTT 桥纯逻辑（③c：翻译/命令/离线队列，零平台依赖）
        "src/ajp1_mqtt_json.c"
        "src/ajp1_mqtt_cmd.c"
        "src/ajp1_mqtt_queue.c"
        "src/ajp1_mqtt_conn.c"
        "src/ajp1_mqtt_dedup.c"
        "src/ajp1_local_alarm.c"
        # ESP32 平台层（③b）
        "port/esp32/ajp1_crypto_mbedtls.c"
        "port/esp32/ajp1_transport_espnow.c"
        "port/esp32/ajp1_storage_nvs.c"
        # vendored（原样上游源码，勿手改；升级整目录替换）
        "third_party/monocypher/monocypher.c"
        "third_party/monocypher/monocypher-ed25519.c"
    INCLUDE_DIRS
        "include"
        "port/esp32"
        "third_party/monocypher"
    REQUIRES
        # mbedtls/* 头（gcm/md/hkdf/ecp）；nvs.h；esp_now.h/esp_wifi.h
        # 在 esp_wifi；esp_random.h 在 esp_hw_support。全部显式声明，
        # 漏一个就是 fatal error: No such file（elder 先例）。
        mbedtls
        nvs_flash
        esp_wifi
        esp_hw_support
)

# vendored 代码的警告不许传染成构建失败：IDF 默认 -Werror=all，
# 上游代码在 Xtensa gcc 下可能有 unused-parameter / sign-compare
# 等警告。只对 third_party 两个文件局部放宽 -Werror（警告仍可见，
# 不静默），自研代码继续吃 -Werror。
set_source_files_properties(
    "third_party/monocypher/monocypher.c"
    "third_party/monocypher/monocypher-ed25519.c"
    PROPERTIES COMPILE_OPTIONS "-Wno-error"
)
