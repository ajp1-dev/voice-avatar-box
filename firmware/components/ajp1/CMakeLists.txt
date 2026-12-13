# AJP1 协议核心组件（线级 v0.4 冻结版，第③a期核心层）。
#
# 核心层纯 C11、零 ESP-IDF 依赖、零动态分配，可被参考设备固件
# （雷达/药箱）直接复用；主机验收见 tools/test_ajp1_host/。
# 平台加密实现不在核心层：主机 OpenSSL 在 port/host/（不进固件），
# ESP32 实现（mbedTLS + Monocypher Ed25519 + micro-ecc P-256）
# 第③b期补 port/esp32/ 并在此注册，届时 REQUIRES 增加 mbedtls。
# 在此之前本组件不被任何固件目标链接（无调用方），只做编译门禁
# 的话会拖慢构建——③b 接入 elder 胶水时再随 merge 流程启用。

idf_component_register(
    SRCS
        "src/ajp1_frame.c"
        "src/ajp1_cbor.c"
        "src/ajp1_keys.c"
        "src/ajp1_replay.c"
        "src/ajp1_crypto_util.c"
    INCLUDE_DIRS "include"
)
