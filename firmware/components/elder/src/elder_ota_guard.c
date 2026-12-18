/* elder_ota_guard.c —— 见 elder_ota_guard.h（评估表 #23）。
 *
 * 纯逻辑（版本比较/判定/URL 方案）与 NVS 水位读写同文件：主机测试
 * （tools/test_elder_host）用 NVS 桩编译本文件，判定与持久化一起测，
 * 不另拆文件免得「测的是副本」。
 */
#include "elder_ota_guard.h"

#include <string.h>

#include "esp_log.h"
#include "nvs.h"

#if defined(__has_include) && __has_include("sdkconfig.h")
#include "sdkconfig.h"
#endif

static const char *TAG = "elder_ota_guard";

#define OTA_GUARD_NS "elder_ota"
#define OTA_GUARD_KEY "hwm"
#define OTA_VERSION_MAX_LEN 32
#define OTA_VERSION_MAX_SEGMENTS 4
#define OTA_VERSION_MAX_SEGMENT_VALUE 99999

/* 解析点分版本到 segs[4]（缺段补 0）。非法返回 false。 */
static bool parse_version(const char *s, long segs[OTA_VERSION_MAX_SEGMENTS])
{
    if (s == NULL || s[0] == '\0') return false;
    if (strlen(s) >= OTA_VERSION_MAX_LEN) return false;
    for (int i = 0; i < OTA_VERSION_MAX_SEGMENTS; i++) segs[i] = 0;

    int seg = 0;
    long value = 0;
    bool have_digit = false;
    for (const char *p = s;; p++) {
        if (*p >= '0' && *p <= '9') {
            value = value * 10 + (*p - '0');
            if (value > OTA_VERSION_MAX_SEGMENT_VALUE) return false;
            have_digit = true;
        } else if (*p == '.' || *p == '\0') {
            if (!have_digit) return false; /* 空段 / 首尾点 */
            if (seg >= OTA_VERSION_MAX_SEGMENTS) return false;
            segs[seg++] = value;
            value = 0;
            have_digit = false;
            if (*p == '\0') break;
        } else {
            return false; /* 非数字字符（含空白、符号、后缀如 -rc1） */
        }
    }
    return seg >= 1;
}

int elder_ota_version_cmp(const char *a, const char *b, bool *ok)
{
    long sa[OTA_VERSION_MAX_SEGMENTS], sb[OTA_VERSION_MAX_SEGMENTS];
    bool valid = parse_version(a, sa) && parse_version(b, sb);
    if (ok != NULL) *ok = valid;
    if (!valid) return 0;
    for (int i = 0; i < OTA_VERSION_MAX_SEGMENTS; i++) {
        if (sa[i] != sb[i]) return sa[i] > sb[i] ? 1 : -1;
    }
    return 0;
}

elder_ota_decision_t elder_ota_guard_decide(const char *current,
                                            const char *candidate,
                                            const char *hwm,
                                            bool force,
                                            bool allow_downgrade)
{
    bool ok = false;
    int vs_current = elder_ota_version_cmp(candidate, current, &ok);
    if (!ok) return ELDER_OTA_REJECT_MALFORMED;

    if (allow_downgrade) return ELDER_OTA_ALLOW_DEV_OVERRIDE;

    /* 水位：candidate 低于已证明可启动的最高版本一律拒，force 不例外。
     * 水位记录本身非法（NVS 被写坏）时按无水位处理并靠 current 兜底，
     * 不因一条坏记录锁死全部升级。 */
    if (hwm != NULL && hwm[0] != '\0') {
        bool hwm_ok = false;
        int vs_hwm = elder_ota_version_cmp(candidate, hwm, &hwm_ok);
        if (hwm_ok && vs_hwm < 0) return ELDER_OTA_REJECT_BELOW_HWM;
    }

    if (vs_current < 0) return ELDER_OTA_REJECT_OLDER;
    if (vs_current == 0) {
        return force ? ELDER_OTA_ALLOW_REINSTALL
                     : ELDER_OTA_REJECT_SAME_NO_FORCE;
    }
    return ELDER_OTA_ALLOW_NEWER;
}

static bool scheme_is(const char *url, const char *scheme)
{
    size_t n = strlen(scheme);
    for (size_t i = 0; i < n; i++) {
        char c = url[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c != scheme[i]) return false;
    }
    return true;
}

bool elder_ota_url_allowed(const char *url, bool allow_plaintext)
{
    if (url == NULL) return false;
    if (scheme_is(url, "https://")) return true;
    if (allow_plaintext && scheme_is(url, "http://")) return true;
    return false;
}

esp_err_t elder_ota_guard_hwm(char *buf, size_t len)
{
    if (buf == NULL || len == 0) return ESP_ERR_INVALID_ARG;
    buf[0] = '\0';
    nvs_handle_t h;
    esp_err_t err = nvs_open(OTA_GUARD_NS, NVS_READONLY, &h);
    if (err != ESP_OK) return err; /* 命名空间不存在 = 尚无水位，调用方按空处理 */
    size_t need = len;
    err = nvs_get_blob(h, OTA_GUARD_KEY, buf, &need);
    nvs_close(h);
    if (err != ESP_OK) {
        buf[0] = '\0';
        return err;
    }
    if (need >= len) buf[len - 1] = '\0';
    else buf[need] = '\0';
    return ESP_OK;
}

esp_err_t elder_ota_guard_note_valid(const char *current)
{
    bool ok = false;
    (void)elder_ota_version_cmp(current, current, &ok);
    if (!ok) {
        ESP_LOGW(TAG, "current version '%s' malformed, hwm not raised",
                 current ? current : "(null)");
        return ESP_ERR_INVALID_ARG;
    }

    char hwm[OTA_VERSION_MAX_LEN];
    (void)elder_ota_guard_hwm(hwm, sizeof(hwm));
    if (hwm[0] != '\0') {
        bool hwm_ok = false;
        int cmp = elder_ota_version_cmp(current, hwm, &hwm_ok);
        if (hwm_ok && cmp <= 0) return ESP_OK; /* 只升不降 */
    }

    nvs_handle_t h;
    esp_err_t err = nvs_open(OTA_GUARD_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "hwm persist failed: nvs_open %s", esp_err_to_name(err));
        return err;
    }
    err = nvs_set_blob(h, OTA_GUARD_KEY, current, strlen(current) + 1);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "OTA anti-rollback hwm raised: %s -> %s",
                 hwm[0] ? hwm : "(none)", current);
    } else {
        ESP_LOGE(TAG, "hwm persist failed: %s", esp_err_to_name(err));
    }
    return err;
}

bool elder_ota_guard_check(const char *current, const char *candidate,
                           bool force)
{
#if defined(CONFIG_ELDER_OTA_ALLOW_DOWNGRADE) && CONFIG_ELDER_OTA_ALLOW_DOWNGRADE
    const bool allow_downgrade = true;
#else
    const bool allow_downgrade = false;
#endif
    char hwm[OTA_VERSION_MAX_LEN];
    (void)elder_ota_guard_hwm(hwm, sizeof(hwm));

    elder_ota_decision_t d = elder_ota_guard_decide(
        current, candidate, hwm, force, allow_downgrade);
    switch (d) {
    case ELDER_OTA_ALLOW_NEWER:
        ESP_LOGI(TAG, "OTA allowed: %s -> %s (hwm %s)", current, candidate,
                 hwm[0] ? hwm : "(none)");
        return true;
    case ELDER_OTA_ALLOW_REINSTALL:
        ESP_LOGW(TAG, "OTA same-version reinstall allowed: %s (force=%d, hwm %s)",
                 candidate, force ? 1 : 0, hwm[0] ? hwm : "(none)");
        return true;
    case ELDER_OTA_ALLOW_DEV_OVERRIDE:
        ESP_LOGW(TAG, "OTA DEV OVERRIDE (ELDER_OTA_ALLOW_DOWNGRADE): "
                      "%s -> %s allowed despite anti-rollback; "
                      "never ship this build", current, candidate);
        return true;
    default:
        ESP_LOGE(TAG, "OTA REJECTED (decision %d): current=%s candidate=%s "
                      "hwm=%s force=%d", (int)d, current ? current : "(null)",
                 candidate ? candidate : "(null)",
                 hwm[0] ? hwm : "(none)", force ? 1 : 0);
        return false;
    }
}

bool elder_ota_guard_url_ok(const char *url)
{
#if defined(CONFIG_ELDER_OTA_ALLOW_PLAINTEXT_HTTP) && CONFIG_ELDER_OTA_ALLOW_PLAINTEXT_HTTP
    const bool allow_plaintext = true;
#else
    const bool allow_plaintext = false;
#endif
    if (elder_ota_url_allowed(url, allow_plaintext)) {
        if (allow_plaintext && url != NULL && scheme_is(url, "http://")) {
            ESP_LOGW(TAG, "OTA plaintext http allowed by DEV OVERRIDE "
                          "(ELDER_OTA_ALLOW_PLAINTEXT_HTTP): %s", url);
        }
        return true;
    }
    ESP_LOGE(TAG, "OTA URL rejected (https required): %s",
             url ? url : "(null)");
    return false;
}
