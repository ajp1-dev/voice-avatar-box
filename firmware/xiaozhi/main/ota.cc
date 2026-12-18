#include "ota.h"
#include "system_info.h"
#include "settings.h"
#include "assets/lang_config.h"
/* elder-ota-anti-rollback（评估表 #23）：防降级守卫在 elder 组件
 * （firmware/components/elder/src/elder_ota_guard.c，merge 拷入、
 * sync 上游不碰）；本文件是上游文件、sync 会覆盖，只留薄调用。
 * merge_to_xiaozhi.py --check 守本标记，同步冲掉当场红；重贴步骤
 * 见 firmware/xiaozhi/VENDOR.md 定制表 ota.cc 行。main 组件的
 * include 路径含 elder/include（merge overlay 注入）。 */
#include "elder_ota_guard.h"

#include <cJSON.h>
#include "sdkconfig.h"  // CONFIG_ELDER_AJP1_ENABLE（elder 组件 Kconfig.projbuild）
#include <esp_err.h>
#include <esp_log.h>
#include <esp_partition.h>
#include <esp_ota_ops.h>
#include <esp_app_format.h>
#include <esp_efuse.h>
#include <esp_efuse_table.h>
#ifdef SOC_HMAC_SUPPORTED
#include <esp_hmac.h>
#endif

#include <cstring>
#include <vector>
#include <sstream>
#include <algorithm>
/* 时钟校准（SetServerTime）。显式包含是因为 struct timeval / settimeofday /
 * tzset / setenv 原先只靠其它头文件间接带入 —— 那种"能用但说不清从哪来"
 * 的依赖在换 ESP-IDF 版本时会静默断掉，而症状是编译错误指向 setenv 未声明，
 * 与"时钟错了"毫无关联，白绕一圈。 */
#include <sys/time.h>
#include <ctime>
#include <cstdlib>

#define TAG "Ota"

/* elder 组件的时间接口。
 * 为什么用 extern "C" 声明而不是 #include "elder_sync.h"：与 main.cc 里
 * elder_bridge_start / elder_bind_guide_start 完全同一形态 —— main 组件是靠
 * CMakeLists 末尾的 target_link_libraries(... idf::elder) 连上的，没有把
 * elder 的 include 目录加进来。加一个 REQUIRES 会牵动整个组件的依赖图，
 * 而这里只需要两个函数原型。
 * 签名必须与 firmware/components/elder/include/elder_sync.h 逐字一致，
 * 改那边的时候要同步改这里（不一致不会报错，只会行为诡异）。 */
extern "C" esp_err_t elder_time_tz_restore(void);
extern "C" int elder_time_tz_offset(void);


Ota::Ota() {
#ifdef ESP_EFUSE_BLOCK_USR_DATA
    // Read Serial Number from efuse user_data
    uint8_t serial_number[33] = {0};
    if (esp_efuse_read_field_blob(ESP_EFUSE_USER_DATA, serial_number, 32 * 8) == ESP_OK) {
        if (serial_number[0] == 0) {
            has_serial_number_ = false;
        } else {
            serial_number_ = std::string(reinterpret_cast<char*>(serial_number), 32);
            has_serial_number_ = true;
        }
    }
#endif
}

Ota::~Ota() {
}

std::string Ota::GetCheckVersionUrl() {
    Settings settings("wifi", false);
    std::string url = settings.GetString("ota_url");
    if (url.empty()) {
        url = CONFIG_OTA_URL;
    }
    return url;
}

std::unique_ptr<Http> Ota::SetupHttp() {
    auto& board = Board::GetInstance();
    auto network = board.GetNetwork();
    auto http = network->CreateHttp(0);
    auto user_agent = SystemInfo::GetUserAgent();
    http->SetHeader("Activation-Version", has_serial_number_ ? "2" : "1");
    http->SetHeader("Device-Id", SystemInfo::GetMacAddress().c_str());
    http->SetHeader("Client-Id", board.GetUuid());
    if (has_serial_number_) {
        http->SetHeader("Serial-Number", serial_number_.c_str());
        ESP_LOGI(TAG, "Setup HTTP, User-Agent: %s, Serial-Number: %s", user_agent.c_str(), serial_number_.c_str());
    }
    http->SetHeader("User-Agent", user_agent);
    http->SetHeader("Accept-Language", Lang::CODE);
    http->SetHeader("Content-Type", "application/json");

    return http;
}

/* 
 * Specification: https://ccnphfhqs21z.feishu.cn/wiki/FjW6wZmisimNBBkov6OcmfvknVd
 */
esp_err_t Ota::CheckVersion() {
    auto& board = Board::GetInstance();
    auto app_desc = esp_app_get_description();

    // Check if there is a new firmware version available
    current_version_ = app_desc->version;
    ESP_LOGI(TAG, "Current version: %s", current_version_.c_str());

    std::string url = GetCheckVersionUrl();
    if (url.length() < 10) {
        ESP_LOGE(TAG, "Check version URL is not properly set");
        return ESP_ERR_INVALID_ARG;
    }
    /* elder-ota-anti-rollback：OTA 通道强制 https（证书链+主机名由
     * esp-tls crt bundle 校验，服务端无权下发关闭）；明文 http 仅
     * Kconfig ELDER_OTA_ALLOW_PLAINTEXT_HTTP 开发覆盖（默认关）。 */
    if (!elder_ota_guard_url_ok(url.c_str())) {
        return ESP_ERR_INVALID_ARG;
    }

    auto http = SetupHttp();

    std::string data = board.GetSystemInfoJson();
    std::string method = data.length() > 0 ? "POST" : "GET";
    http->SetContent(std::move(data));

    if (!http->Open(method, url)) {
        int last_error = http->GetLastError();
        ESP_LOGE(TAG, "Failed to open HTTP connection, code=0x%x", last_error);
        return last_error;
    }

    auto status_code = http->GetStatusCode();
    if (status_code != 200) {
        ESP_LOGE(TAG, "Failed to check version, status code: %d", status_code);
        return status_code;
    }

    data = http->ReadAll();
    http->Close();

    // Response: { "firmware": { "version": "1.0.0", "url": "http://" } }
    // Parse the JSON response and check if the version is newer
    // If it is, set has_new_version_ to true and store the new version and URL
    
    cJSON *root = cJSON_Parse(data.c_str());
    if (root == NULL) {
        ESP_LOGE(TAG, "Failed to parse JSON response");
        return ESP_ERR_INVALID_RESPONSE;
    }

    has_activation_code_ = false;
    has_activation_challenge_ = false;
    cJSON *activation = cJSON_GetObjectItem(root, "activation");
    if (cJSON_IsObject(activation)) {
        cJSON* message = cJSON_GetObjectItem(activation, "message");
        if (cJSON_IsString(message)) {
            activation_message_ = message->valuestring;
        }
        cJSON* code = cJSON_GetObjectItem(activation, "code");
        if (cJSON_IsString(code)) {
            activation_code_ = code->valuestring;
            has_activation_code_ = true;
        }
        cJSON* challenge = cJSON_GetObjectItem(activation, "challenge");
        if (cJSON_IsString(challenge)) {
            activation_challenge_ = challenge->valuestring;
            has_activation_challenge_ = true;
        }
        cJSON* timeout_ms = cJSON_GetObjectItem(activation, "timeout_ms");
        if (cJSON_IsNumber(timeout_ms)) {
            activation_timeout_ms_ = timeout_ms->valueint;
        }
    }

    has_mqtt_config_ = false;
    cJSON *mqtt = cJSON_GetObjectItem(root, "mqtt");
    if (cJSON_IsObject(mqtt)) {
        Settings settings("mqtt", true);
        cJSON *item = NULL;
        cJSON_ArrayForEach(item, mqtt) {
            if (cJSON_IsString(item)) {
                if (settings.GetString(item->string) != item->valuestring) {
                    settings.SetString(item->string, item->valuestring);
                }
            } else if (cJSON_IsNumber(item)) {
                if (settings.GetInt(item->string) != item->valueint) {
                    settings.SetInt(item->string, item->valueint);
                }
            }
        }
        has_mqtt_config_ = true;
    } else {
        ESP_LOGI(TAG, "No mqtt section found !");
    }

#if CONFIG_ELDER_AJP1_ENABLE
    // AJP1 独立 MQTT 连接凭据段（第③c期）：与语音 mqtt 段完全
    // 分开——后端只在 ELDER_AJP1_MQTT 开且设备已绑定时下发，
    // 存进独立 NVS 命名空间 ajp1_mqtt，AJP1 桥（elder 组件
    // ajp1_bridge.c）只从那里取凭据，绝不覆盖语音 mqtt 命名
    // 空间、绝不据此切语音通道（语音固定 WebSocket）。
    // 解析用 CONFIG_ELDER_AJP1_ENABLE 守卫：开关关时本段代码
    // 不存在，OTA 行为与接入前逐字一致（零变化）；开关开时
    // 也只写 NVS、不启动任何连接，连接由 AJP1 桥在网关启动
    // 时按 NVS 凭据建立。段带显式 tls 布尔（强制 TLS）：桥据
    // 此决定 TLS/明文/拒绝，不按端口推断；无 tls 标志按拒绝
    // 明文处理（见下方 tls_seen 处理与 ajp1_mqtt.h 决策表）。main 能看到该宏：elder 的
    // Kconfig.projbuild 随组件拷入 xiaozhi 树后由 IDF 全局
    // 注入 sdkconfig.h，elder_bridge.cc（编进 main）已用同一
    // 宏守卫 elder_ajp1_start() 调用点。
    // 注意：本文件在 xiaozhi 镜像树内，sync_xiaozhi.py 同步
    // 上游时会覆盖——与既有 elder_time_tz_restore 等改动同
    // 命运，同步后需核对本段是否还在（merge --check 不查此）。
    has_ajp1_mqtt_config_ = false;
    cJSON *ajp1_mqtt = cJSON_GetObjectItem(root, "ajp1_mqtt");
    if (cJSON_IsObject(ajp1_mqtt)) {
        Settings settings("ajp1_mqtt", true);
        cJSON *item = NULL;
        bool tls_seen = false;
        cJSON_ArrayForEach(item, ajp1_mqtt) {
            // 安全配置（强制 TLS）：tls 是布尔，通用 string/number
            // 循环存不下它，必须显式存成 NVS int 0/1，AJP1 桥据此
            // 决定 TLS（不按端口推断）。关闭证书校验类字段一律
            // 不存不认：校验策略是编译期决定，服务端下发无权降级
            // （后端也不会下发，这里防的是被攻破/写错的服务端）。
            if (strcmp(item->string, "tls") == 0 && cJSON_IsBool(item)) {
                settings.SetInt("tls", cJSON_IsTrue(item) ? 1 : 0);
                tls_seen = true;
            } else if (strcmp(item->string, "verify") == 0 ||
                       strcmp(item->string, "insecure") == 0 ||
                       strcmp(item->string, "skip_verify") == 0 ||
                       strcmp(item->string, "tls_verify") == 0 ||
                       strcmp(item->string, "allow_insecure") == 0) {
                ESP_LOGW(TAG, "AJP1 mqtt section field %s ignored "
                              "(cert verification is not server-configurable)",
                         item->string);
            } else if (cJSON_IsString(item)) {
                if (settings.GetString(item->string) != item->valuestring) {
                    settings.SetString(item->string, item->valuestring);
                }
            } else if (cJSON_IsNumber(item)) {
                if (settings.GetInt(item->string) != item->valueint) {
                    settings.SetInt(item->string, item->valueint);
                }
            }
        }
        if (!tls_seen) {
            // 段里没有 tls 标志（旧后端）：清掉 NVS 里可能残留的
            // 旧标志，桥按「无标志=拒绝明文」处理。留着旧值会让
            // 一次服务端回退静默沿用过期的安全配置。
            settings.SetInt("tls", -1);
        }
        has_ajp1_mqtt_config_ = true;
        ESP_LOGI(TAG, "AJP1 mqtt section stored to NVS ajp1_mqtt");
    } else {
        ESP_LOGI(TAG, "No ajp1_mqtt section found (AJP1 bridge stays offline)");
    }
#endif  // CONFIG_ELDER_AJP1_ENABLE

    has_websocket_config_ = false;
    cJSON *websocket = cJSON_GetObjectItem(root, "websocket");
    if (cJSON_IsObject(websocket)) {
        Settings settings("websocket", true);
        cJSON *item = NULL;
        cJSON_ArrayForEach(item, websocket) {
            if (cJSON_IsString(item)) {
                if (settings.GetString(item->string) != item->valuestring) {
                    settings.SetString(item->string, item->valuestring);
                }
            } else if (cJSON_IsNumber(item)) {
                if (settings.GetInt(item->string) != item->valueint) {
                    settings.SetInt(item->string, item->valueint);
                }
            }
        }
        has_websocket_config_ = true;
    } else {
        ESP_LOGI(TAG, "No websocket section found!");
    }

    has_server_time_ = false;
    cJSON *server_time = cJSON_GetObjectItem(root, "server_time");
    if (cJSON_IsObject(server_time)) {
        cJSON *timestamp = cJSON_GetObjectItem(server_time, "timestamp");
        /* 刻意**不读** timezone_offset：服务端仍会下发它（契约兼容），
         * 但固件不再拿它做加法 —— 北京时间由 TZ=CST-8 负责，见下面的说明。
         * 留着这个变量不用会触发 -Werror=unused-variable，所以直接不声明。 */
        
        if (cJSON_IsNumber(timestamp)) {
            /* ⚠️ 服务端下发的 timestamp 是**绝对 UTC 毫秒**
             * （见 server/app/voice/__init__.py::_server_time，
             *   由 datetime.now(timezone.utc).timestamp()*1000 生成），
             * 而 settimeofday() 要的也正是 UTC epoch —— 两者口径一致，
             * **不需要也不允许**再加时区偏移。
             *
             * 2026-10-21 修正（原来这里有一行 ts += timezone_offset*60*1000）：
             * 那行是"没人设 TZ、localtime_r 按 UTC 解释"年代的补偿，让提醒
             * 拿到北京钟点。但 elder_time_apply_server_time()（sync.c）后来
             * 已经 setenv("TZ","CST-8") + tzset()，补偿就变成了**双重偏移**：
             *   系统时钟快 8 小时 ⇒ 日志时间错 8h；提醒引擎（reminder.c 全走
             *   localtime_r，"现在几点"再被 TZ 加 8h）判据整体错位，可能把
             *   当天该响的判成漏服/跳过。
             * 更糟的是它与 sync.c 那条**正确**的校时路径互相覆盖 —— 最终时钟
             * 取决于"哪条最后跑"，这种不确定性比固定偏差难查得多。
             *
             * 现在两条路径口径统一：**系统时钟恒为真 UTC**，北京时间的换算
             * 全部交给 TZ=CST-8 + localtime_r()。timezone_offset 字段仍然保留
             * 在响应里（契约兼容），但固件不再拿它做加法。 */
            struct timeval tv;
            double ts = timestamp->valuedouble;

            tv.tv_sec = (time_t)(ts / 1000);  // 转换毫秒为秒
            tv.tv_usec = (suseconds_t)((long long)ts % 1000) * 1000;  // 剩余的毫秒转换为微秒
            settimeofday(&tv, NULL);

            /* 与 sync.c 保持一致：TZ 未设时 localtime_r() 会按 UTC 解释，
             * 提醒引擎会整体早 8 小时响。
             *
             * ⚠️ 这里**不再硬编码** `setenv("TZ","CST-8")`（2026-10-21 改）：
             * 时区现在由服务端按设备 IP 下发并存在 NVS（见 elder_sync.c
             * 的「时区」整段），设备可能在纽约。写死东八区会让"刚开机的这几
             * 分钟"显示北京时间，等第一次心跳取回真时区才纠正 —— 而这段时间
             * 恰好是用户开机后最先做唤醒/建日程测试的窗口。
             * elder_time_tz_restore() 读 NVS，没有记录时回落到 +480，
             * 与改造前逐字等价。 */
            elder_time_tz_restore();

            /* ⚠️ `%ld` 而不是 `%lld`：本工程开了
             * CONFIG_LIBC_NEWLIB_NANO_FORMAT=y，nano-printf 不支持 %lld，
             * 会原样打出 "(ld)" 字面量。time_t 在 ESP32 是 64 位，但秒级
             * 时间戳到 2038 年前都在 32 位范围内，转 (long) 打印够用。 */
            ESP_LOGI(TAG, "Server time applied: utc=%ld (TZ offset %d min)",
                     (long)tv.tv_sec, elder_time_tz_offset());
            has_server_time_ = true;
        }
    } else {
        ESP_LOGW(TAG, "No server_time section found!");
    }

    has_new_version_ = false;
    cJSON *firmware = cJSON_GetObjectItem(root, "firmware");
    if (cJSON_IsObject(firmware)) {
        cJSON *version = cJSON_GetObjectItem(firmware, "version");
        if (cJSON_IsString(version)) {
            firmware_version_ = version->valuestring;
        }
        cJSON *url = cJSON_GetObjectItem(firmware, "url");
        if (cJSON_IsString(url)) {
            firmware_url_ = url->valuestring;
        }

        if (cJSON_IsString(version) && cJSON_IsString(url)) {
            /* elder-ota-anti-rollback（评估表 #23）：上游原逻辑
             * force==1 无条件 has_new_version_=true，可装任意旧版。
             * 现 force 只允许同版本重装；低于当前版本或低于 NVS
             * 水位（已证明可启动的最高版本）一律拒，force 不例外。
             * 判定在 elder_ota_guard_decide（主机测试覆盖）。 */
            cJSON *force = cJSON_GetObjectItem(firmware, "force");
            bool force_flag = cJSON_IsNumber(force) && force->valueint == 1;
            has_new_version_ = elder_ota_guard_check(
                current_version_.c_str(), firmware_version_.c_str(),
                force_flag);
            if (has_new_version_) {
                ESP_LOGI(TAG, "New version available: %s", firmware_version_.c_str());
            } else {
                ESP_LOGI(TAG, "No installable version (current %s, offered %s, force %d)",
                         current_version_.c_str(), firmware_version_.c_str(),
                         force_flag ? 1 : 0);
            }
        }
    } else {
        ESP_LOGW(TAG, "No firmware section found!");
    }

    cJSON_Delete(root);
    return ESP_OK;
}

void Ota::MarkCurrentVersionValid() {
    /* elder-ota-anti-rollback：走到这里 = 当前版本已启动并完成
     * CheckVersion，证明可启动 ⇒ 抬升防降级水位（只升不降、落
     * NVS）。注意与防砖回滚的区别：下面 esp_ota_mark_app_valid_
     * cancel_rollback 是取消 bootloader 的启动失败切回旧分区，
     * 语义不变；水位只决定「以后不许再装低于此版本的镜像」。
     * 新镜像启动失败被防砖切回旧版时本函数以旧版本被调用，
     * 水位不抬到失败版本，不锁死后续合法升级。 */
    elder_ota_guard_note_valid(esp_app_get_description()->version);

    auto partition = esp_ota_get_running_partition();
    if (strcmp(partition->label, "factory") == 0) {
        ESP_LOGI(TAG, "Running from factory partition, skipping");
        return;
    }

    ESP_LOGI(TAG, "Running partition: %s", partition->label);
    esp_ota_img_states_t state;
    if (esp_ota_get_state_partition(partition, &state) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to get state of partition");
        return;
    }

    if (state == ESP_OTA_IMG_PENDING_VERIFY) {
        ESP_LOGI(TAG, "Marking firmware as valid");
        esp_ota_mark_app_valid_cancel_rollback();
    }
}

bool Ota::Upgrade(const std::string& firmware_url,
                  const std::string& expected_version) {
    ESP_LOGI(TAG, "Upgrading firmware from %s", firmware_url.c_str());
    /* elder-ota-anti-rollback：下载通道同样强制 https。 */
    if (!elder_ota_guard_url_ok(firmware_url.c_str())) {
        return false;
    }
    esp_ota_handle_t update_handle = 0;
    auto update_partition = esp_ota_get_next_update_partition(NULL);
    if (update_partition == NULL) {
        ESP_LOGE(TAG, "Failed to get update partition");
        return false;
    }

    ESP_LOGI(TAG, "Writing to partition %s at offset 0x%lx", update_partition->label, update_partition->address);
    bool image_header_checked = false;
    std::string image_header;
    std::string image_version;

    auto network = Board::GetInstance().GetNetwork();
    auto http = network->CreateHttp(0);
    if (!http->Open("GET", firmware_url)) {
        ESP_LOGE(TAG, "Failed to open HTTP connection");
        return false;
    }

    if (http->GetStatusCode() != 200) {
        ESP_LOGE(TAG, "Failed to get firmware, status code: %d", http->GetStatusCode());
        return false;
    }

    size_t content_length = http->GetBodyLength();
    if (content_length == 0) {
        ESP_LOGE(TAG, "Failed to get content length");
        return false;
    }

    char buffer[512];
    size_t total_read = 0, recent_read = 0;
    auto last_calc_time = esp_timer_get_time();
    while (true) {
        int ret = http->Read(buffer, sizeof(buffer));
        if (ret < 0) {
            ESP_LOGE(TAG, "Failed to read HTTP data: %s", esp_err_to_name(ret));
            return false;
        }

        // Calculate speed and progress every second
        recent_read += ret;
        total_read += ret;
        if (esp_timer_get_time() - last_calc_time >= 1000000 || ret == 0) {
            size_t progress = total_read * 100 / content_length;
            ESP_LOGI(TAG, "Progress: %u%% (%u/%u), Speed: %uB/s", progress, total_read, content_length, recent_read);
            if (upgrade_callback_) {
                upgrade_callback_(progress, recent_read);
            }
            last_calc_time = esp_timer_get_time();
            recent_read = 0;
        }

        if (ret == 0) {
            break;
        }

        if (!image_header_checked) {
            image_header.append(buffer, ret);
            if (image_header.size() >= sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t) + sizeof(esp_app_desc_t)) {
                esp_app_desc_t new_app_info;
                memcpy(&new_app_info, image_header.data() + sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t), sizeof(esp_app_desc_t));

                auto current_version = esp_app_get_description()->version;
                /* new_app_info.version 是定长 char[32]，不保证 NUL
                 * 结尾时直接 %s 会越界读；先收进 std::string。 */
                image_version.assign(new_app_info.version,
                                     strnlen(new_app_info.version,
                                             sizeof(new_app_info.version)));
                ESP_LOGI(TAG, "Current version: %s, New version: %s", current_version, image_version.c_str());

                /* elder-ota-anti-rollback：镜像本体复核（第二道门，
                 * 覆盖手动 URL 路径与服务端版本字段说谎）——
                 * ① app desc magic 必须对（不是 app 镜像直接拒）；
                 * ② 镜像版本过防降级守卫（force=true 语义：同版本
                 *    重装可、低于当前/水位拒）；
                 * ③ 服务端路径下镜像版本必须等于宣称版本。
                 * 完整性/签名校验在 esp_ota_end（见下方注释）。 */
                if (new_app_info.magic_word != ESP_APP_DESC_MAGIC_WORD) {
                    ESP_LOGE(TAG, "Image app desc magic mismatch, refusing");
                    return false;
                }
                if (!elder_ota_guard_check(current_version,
                                           image_version.c_str(), true)) {
                    ESP_LOGE(TAG, "Image version %s rejected by anti-rollback guard",
                             image_version.c_str());
                    return false;
                }
                if (!expected_version.empty()) {
                    bool ver_ok = false;
                    int cmp = elder_ota_version_cmp(image_version.c_str(),
                                                    expected_version.c_str(),
                                                    &ver_ok);
                    if (!ver_ok || cmp != 0) {
                        ESP_LOGE(TAG, "Image version %s != advertised %s, refusing",
                                 image_version.c_str(), expected_version.c_str());
                        return false;
                    }
                }

                if (esp_ota_begin(update_partition, OTA_WITH_SEQUENTIAL_WRITES, &update_handle)) {
                    esp_ota_abort(update_handle);
                    ESP_LOGE(TAG, "Failed to begin OTA");
                    return false;
                }

                image_header_checked = true;
                /* 头部攒够之前收到的字节（含本块）还没写进分区，
                 * 一次性补写；上游原逻辑在 begin 之前就 esp_ota_
                 * write(handle=0)，首块小于头部大小时必失败。 */
                auto werr = esp_ota_write(update_handle, image_header.data(),
                                          image_header.size());
                std::string().swap(image_header);
                if (werr != ESP_OK) {
                    ESP_LOGE(TAG, "Failed to write OTA header data: %s",
                             esp_err_to_name(werr));
                    esp_ota_abort(update_handle);
                    return false;
                }
                continue;
            }
            continue; /* 头部未攒够：只攒不写（守卫未过不落盘） */
        }
        auto err = esp_ota_write(update_handle, buffer, ret);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to write OTA data: %s", esp_err_to_name(err));
            esp_ota_abort(update_handle);
            return false;
        }
    }
    http->Close();

    if (!image_header_checked) {
        ESP_LOGE(TAG, "Image too short / header never validated, refusing");
        return false;
    }

    /* 镜像完整性校验：esp_ota_end 做整镜像校验（段校验和 + 尾部
     * SHA256 哈希比对）；启用 Secure Boot V2 后此处同时验 RSA/ECDSA
     * 签名块，签名不对返回 ESP_ERR_OTA_VALIDATE_FAILED 且新镜像
     * 不会被设为启动分区（见 docs/OTA防回滚与镜像校验.md 的签名
     * 启用步骤——密钥/eFuse 是作者决策，本仓不带生产密钥）。
     * 校验失败绝不 set_boot，旧分区继续启动（防砖语义不变）。 */
    esp_err_t err = esp_ota_end(update_handle);
    if (err != ESP_OK) {
        if (err == ESP_ERR_OTA_VALIDATE_FAILED) {
            ESP_LOGE(TAG, "Image validation failed, image is corrupted");
        } else {
            ESP_LOGE(TAG, "Failed to end OTA: %s", esp_err_to_name(err));
        }
        return false;
    }

    /* elder-ota-anti-rollback：落盘后从分区读回 app desc 复核，
     * 与下载时校验过的版本一致才许设启动分区（防写偏/串分区）。 */
    {
        esp_app_desc_t written;
        if (esp_ota_get_partition_description(update_partition, &written) != ESP_OK ||
            written.magic_word != ESP_APP_DESC_MAGIC_WORD) {
            ESP_LOGE(TAG, "Written image desc unreadable, refusing to set boot");
            return false;
        }
        std::string written_version(written.version,
                                    strnlen(written.version,
                                            sizeof(written.version)));
        bool ver_ok = false;
        if (elder_ota_version_cmp(written_version.c_str(),
                                  image_version.c_str(), &ver_ok) != 0 ||
            !ver_ok) {
            ESP_LOGE(TAG, "Written image version %s != validated %s, refusing",
                     written_version.c_str(), image_version.c_str());
            return false;
        }
    }

    err = esp_ota_set_boot_partition(update_partition);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to set boot partition: %s", esp_err_to_name(err));
        return false;
    }

    ESP_LOGI(TAG, "Firmware upgrade successful");
    return true;
}

bool Ota::StartUpgrade(std::function<void(int progress, size_t speed)> callback) {
    upgrade_callback_ = callback;
    return Upgrade(firmware_url_, firmware_version_);
}

bool Ota::StartUpgradeFromUrl(const std::string& url, std::function<void(int progress, size_t speed)> callback) {
    upgrade_callback_ = callback;
    return Upgrade(url, "");
}

bool Ota::IsNewVersionAvailable(const std::string& currentVersion, const std::string& newVersion) {
    /* elder-ota-anti-rollback：走守卫的严格解析（上游 std::stoi
     * 对非法版本串抛异常崩溃；缺段按 0，"1.0" 不再算比 "1.0.0" 旧）。
     * 实际安装判定以 elder_ota_guard_check（含水位/force）为准，
     * 本函数只保留「是否更新」的纯比较语义。 */
    bool ok = false;
    int cmp = elder_ota_version_cmp(newVersion.c_str(),
                                    currentVersion.c_str(), &ok);
    return ok && cmp > 0;
}

std::string Ota::GetActivationPayload() {
    if (!has_serial_number_) {
        return "{}";
    }

    std::string hmac_hex;
#ifdef SOC_HMAC_SUPPORTED
    uint8_t hmac_result[32]; // SHA-256 输出为32字节
    
    // 使用Key0计算HMAC
    esp_err_t ret = esp_hmac_calculate(HMAC_KEY0, (uint8_t*)activation_challenge_.data(), activation_challenge_.size(), hmac_result);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "HMAC calculation failed: %s", esp_err_to_name(ret));
        return "{}";
    }

    for (size_t i = 0; i < sizeof(hmac_result); i++) {
        char buffer[3];
        sprintf(buffer, "%02x", hmac_result[i]);
        hmac_hex += buffer;
    }
#endif

    cJSON *payload = cJSON_CreateObject();
    cJSON_AddStringToObject(payload, "algorithm", "hmac-sha256");
    cJSON_AddStringToObject(payload, "serial_number", serial_number_.c_str());
    cJSON_AddStringToObject(payload, "challenge", activation_challenge_.c_str());
    cJSON_AddStringToObject(payload, "hmac", hmac_hex.c_str());
    auto json_str = cJSON_PrintUnformatted(payload);
    std::string json(json_str);
    cJSON_free(json_str);
    cJSON_Delete(payload);

    ESP_LOGI(TAG, "Activation payload: %s", json.c_str());
    return json;
}

esp_err_t Ota::Activate() {
    if (!has_activation_challenge_) {
        ESP_LOGW(TAG, "No activation challenge found");
        return ESP_FAIL;
    }

    std::string url = GetCheckVersionUrl();
    if (url.back() != '/') {
        url += "/activate";
    } else {
        url += "activate";
    }

    auto http = SetupHttp();

    std::string data = GetActivationPayload();
    http->SetContent(std::move(data));

    if (!http->Open("POST", url)) {
        ESP_LOGE(TAG, "Failed to open HTTP connection");
        return ESP_FAIL;
    }
    
    auto status_code = http->GetStatusCode();
    if (status_code == 202) {
        return ESP_ERR_TIMEOUT;
    }
    if (status_code != 200) {
        ESP_LOGE(TAG, "Failed to activate, code: %d, body: %s", status_code, http->ReadAll().c_str());
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Activation successful");
    return ESP_OK;
}
