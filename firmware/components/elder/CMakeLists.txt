idf_component_register(
    SRCS
        "src/rgb.c"
        "src/input.c"
        "src/reminder.c"
        # 提醒排期判定（2026-10-23）：纯函数、零依赖，单独成文件是为了能在
        # 主机上用 gcc 直接跑单测（tools/test_rmd_sched.c + CI host-test job）。
        "src/elder_rmd_sched.c"
        "src/activation.c"
        "src/ui.c"
        # 预录语音片段的 id 转发与时长表（2026-11-03）。纯 C、零依赖：
        # 资源是链接期符号，只存在于 main，所以真正播放在 elder_bridge.cc。
        "src/elder_clip.c"
        "src/net.c"
        "src/sync.c"
        "src/rtc.c"
        # DS1302 三线 bit-bang 后端（2026-10-23）。文件内部用 Kconfig 条件
        # 编译：只有 ELDER_RTC_ENABLE=y 且选了 DS1302 才产出代码，否则是空
        # 编译单元 —— 无条件加入 SRCS 是为了让"换芯片"只改 Kconfig。
        "src/rtc_ds1302.c"
        "src/config_report.c"
        # 远程改 WiFi 的试连/回滚（2026-10-30）。**必须是 .cc**：配置真源
        # SsidManager / WifiStation 是 C++ 类（std::string / std::vector），
        # C 里 include 不了。对外只暴露 elder_wifi_change.h 的纯 C 接口，
        # 供同目录的 sync.c 调用。
        "src/wifi_change.cc"
        # AJP1 网关胶水（第③b期网关 + ③c MQTT 桥）。照 rtc_ds1302.c
        # 先例无条件加入：文件内部用 CONFIG_ELDER_AJP1_ENABLE 条件
        # 编译，关时是空实现（函数为空操作/返回 false），开时音箱
        # 作 AJP1 网关并以独立 MQTT 连接上送事件。
        "src/ajp1_bridge.c"
        # OTA 防回滚守卫（评估表 #23）：版本判定纯逻辑 + NVS 水位。
        # 放 elder 组件（sync 不碰）而非上游 ota.cc；ota.cc 只薄调用。
        # 主机测试 tools/test_elder_host 编译同一文件。
        "src/elder_ota_guard.c"
    INCLUDE_DIRS "include"
    REQUIRES
        driver
        esp_timer
        nvs_flash
        esp_hw_support
        esp_driver_rmt
        esp_driver_gpio
        # i2c_master_get_bus_handle / i2c_master_transmit（新 I2C 主机驱动，rtc.c）
        esp_driver_i2c
        # esp_rom_delay_us（DS1302 三线时序的 µs 级忙等，rtc_ds1302.c）
        esp_rom
        esp_http_client
        # esp_crt_bundle.h（证书包）在 mbedtls 组件里，必须显式声明：
        # 漏了它 net.c 直接 fatal error: esp_crt_bundle.h: No such file。
        mbedtls
        json
        # ajp1_bridge.c（ELDER_AJP1_ENABLE 开时）：esp_app_format.h
        # （固件版本上报）在 app_format，mqtt_client.h 在 mqtt，
        # esp_event_base_t 在 esp_event。漏声明只在开形态爆
        # （firmware-build-ajp1 CI 2026-12-13 抓到）。
        esp_app_format
        mqtt
        esp_event
        # AJP1 协议组件（第③b期，ajp1_bridge.c 用其头文件与符号）。
        # 无条件 REQUIRES：ELDER_AJP1_ENABLE 关时 ajp1 仍参与编译，
        # 但无调用方、链接期 gc-sections 回收，行为零变化。组件由
        # tools/merge_to_xiaozhi.py 与 elder 一同拷入 xiaozhi 树。
        ajp1
    # wifi_change.cc 用到的头文件在下面几个组件里，**必须显式声明**：
    #   * esp_wifi / esp_netif —— wifi_station.h 直接 include esp_wifi_types_generic.h
    #     和 esp_netif.h，漏了就是 fatal error: No such file；
    #   * esp_event —— 2026-10-31 起 wifi_change.cc 自己挂 WIFI_EVENT/IP_EVENT
    #     处理器做"只连目标"的试连（不再借道 WifiStation），要用
    #     esp_event_handler_instance_register；
    #   * 78__esp-wifi-connect —— ssid_manager.h / wifi_station.h 所在组件，
    #     名字就是 managed_components 下的目录名（namespace__name，见 build.ninja
    #     里的 ___idf_78__esp-wifi-connect）。
    # 用 PRIV_REQUIRES：这些头文件只在本组件内部用，不该传染给依赖 elder 的 main。
    PRIV_REQUIRES
        # mqtt_client.h（AJP1 MQTT 桥 ajp1_bridge.c 直用 esp-mqtt；
        # ELDER_AJP1_ENABLE 关时桥为空实现，mqtt 组件仅参与编译、
        # 链接期 gc-sections 回收，行为零变化）
        mqtt
        # esp_app_format.h（hub/status 的 fw 版本，ajp1_bridge.c）
        esp_app_format
        esp_wifi
        esp_netif
        esp_event
        78__esp-wifi-connect
)

# 说明：src/elder_bridge.cc **不在这里编译**。
# 它是 C++ 的 xiaozhi 适配层，必须编译进 main 组件才能访问
# Application / Display / AudioService。由 tools/merge_to_xiaozhi.py
# 追加到 xiaozhi/main/CMakeLists.txt 的 target_sources() 中。
