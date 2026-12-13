/*
 * AJP1 NVS 存储实现（见 ajp1_storage_nvs.h 纪律说明）。
 *
 * 每次操作独立 nvs_open/close：调用频率低（启动 + 注册表变更
 * 节流落盘），不持有长命句柄，避免与 elder 其他 NVS 使用者
 * 互相影响。写操作一律 commit 后才返回成功。
 */
#include "ajp1_storage_nvs.h"

#include <string.h>

#include "esp_log.h"
#include "nvs.h"

#include "ajp1_crypto.h"

static const char *TAG = "ajp1.storage";

#define KEY_SLOT0    "reg_slot0"
#define KEY_SLOT1    "reg_slot1"
#define KEY_BOOT_CTR "boot_ctr"
#define KEY_HOME_ID  "home_id"
#define KEY_ROOT_KEY "root_key"
#define KEY_HUB_NODE "hub_node"

/* 读定长 blob：键不存在返回 ESP_ERR_NVS_NOT_FOUND，长度不符
 * 返回 ESP_ERR_NVS_INVALID_LENGTH。 */
static esp_err_t read_blob_exact(const char *key, uint8_t *out, size_t len)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(AJP1_STORAGE_NS, NVS_READONLY, &h);
    if (err != ESP_OK)
        return err;
    size_t got = len;
    err = nvs_get_blob(h, key, out, &got);
    nvs_close(h);
    if (err == ESP_OK && got != len)
        err = ESP_ERR_NVS_INVALID_LENGTH;
    return err;
}

static bool write_blob_commit(const char *key, const uint8_t *data,
                              size_t len)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(AJP1_STORAGE_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open(%s) 失败: %s", AJP1_STORAGE_NS,
                 esp_err_to_name(err));
        return false;
    }
    err = nvs_set_blob(h, key, data, len);
    if (err == ESP_OK)
        err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK)
        ESP_LOGE(TAG, "写 %s 失败: %s", key, esp_err_to_name(err));
    return err == ESP_OK;
}

/* 读或生成定长随机 blob（home_id / root_key 共用）。生成失败
 * 或落盘失败返回 false，绝不返回未持久化的随机值——否则重启
 * 后身份变化、已配对设备全部失联且无从排查。 */
static bool load_or_create_random(const char *key, uint8_t *out,
                                  size_t len, bool *created_out)
{
    if (created_out != NULL)
        *created_out = false;
    esp_err_t err = read_blob_exact(key, out, len);
    if (err == ESP_OK)
        return true;
    if (err != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGE(TAG, "读 %s 失败: %s", key, esp_err_to_name(err));
        ajp1_memzero(out, len);
        return false;
    }
    if (!ajp1_random(out, len) || !write_blob_commit(key, out, len)) {
        ajp1_memzero(out, len);
        return false;
    }
    if (created_out != NULL)
        *created_out = true;
    ESP_LOGI(TAG, "%s 首次生成并已持久化", key);
    return true;
}

/* ---------------- 双槽 ---------------- */

bool ajp1_storage_slot_read(void *user, int slot, uint8_t *buf,
                            size_t cap, size_t *len_out)
{
    (void)user;
    if (buf == NULL || len_out == NULL || (slot != 0 && slot != 1))
        return false;
    const char *key = slot == 0 ? KEY_SLOT0 : KEY_SLOT1;
    nvs_handle_t h;
    if (nvs_open(AJP1_STORAGE_NS, NVS_READONLY, &h) != ESP_OK)
        return false;
    size_t len = cap;
    esp_err_t err = nvs_get_blob(h, key, buf, &len);
    nvs_close(h);
    if (err != ESP_OK)
        return false; /* 不存在/超容/损坏都按无有效槽处理 */
    *len_out = len;
    return true;
}

bool ajp1_storage_slot_write(void *user, int slot, const uint8_t *buf,
                             size_t len)
{
    (void)user;
    if (buf == NULL || len == 0 || (slot != 0 && slot != 1))
        return false;
    return write_blob_commit(slot == 0 ? KEY_SLOT0 : KEY_SLOT1, buf, len);
}

/* ---------------- boot_counter（§4.1） ---------------- */

bool ajp1_storage_boot_counter_next(uint32_t *out)
{
    if (out == NULL)
        return false;
    nvs_handle_t h;
    esp_err_t err = nvs_open(AJP1_STORAGE_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "boot_counter: nvs_open 失败: %s",
                 esp_err_to_name(err));
        return false;
    }
    uint32_t cur = 0;
    err = nvs_get_u32(h, KEY_BOOT_CTR, &cur);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        cur = 0;
        err = ESP_OK;
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "boot_counter: 读取失败: %s",
                 esp_err_to_name(err));
        nvs_close(h);
        return false;
    }
    if (cur == UINT32_MAX) {
        ESP_LOGE(TAG, "boot_counter 已达 UINT32_MAX，拒绝回绕，进安全故障");
        nvs_close(h);
        return false;
    }
    uint32_t next = cur + 1;
    err = nvs_set_u32(h, KEY_BOOT_CTR, next);
    if (err == ESP_OK)
        err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "boot_counter: 提交失败: %s", esp_err_to_name(err));
        return false;
    }
    *out = next;
    return true;
}

/* ---------------- home_id / hub 身份 ---------------- */

bool ajp1_storage_home_id(uint8_t home_id[AJP1_HOME_ID_LEN],
                          bool *created_out)
{
    if (home_id == NULL)
        return false;
    return load_or_create_random(KEY_HOME_ID, home_id,
                                 AJP1_HOME_ID_LEN, created_out);
}

bool ajp1_storage_hub_identity(const uint8_t hub_mac[6],
                               uint8_t hub_node_id[6],
                               uint8_t ed_priv_seed_out[32])
{
    if (hub_mac == NULL || hub_node_id == NULL ||
        ed_priv_seed_out == NULL)
        return false;
    uint8_t root_key[32];
    bool ok = load_or_create_random(KEY_ROOT_KEY, root_key,
                                    sizeof(root_key), NULL);
    if (ok) {
        /* 派生式固定：HKDF-SHA256(root, salt=NULL,
         * info="hub-ed25519")。改动 = hub 身份变更，禁止。 */
        static const char info[] = "hub-ed25519";
        ok = ajp1_hkdf_sha256(root_key, sizeof(root_key), NULL, 0,
                              (const uint8_t *)info, sizeof(info) - 1,
                              ed_priv_seed_out, 32);
    }
    ajp1_memzero(root_key, sizeof(root_key));
    if (!ok) {
        ajp1_memzero(ed_priv_seed_out, 32);
        ajp1_memzero(hub_node_id, 6);
        return false;
    }

    esp_err_t err = read_blob_exact(KEY_HUB_NODE, hub_node_id, 6);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        /* 首次：默认取 hub MAC（§2.2），立即持久化为独立标识。 */
        memcpy(hub_node_id, hub_mac, 6);
        if (!write_blob_commit(KEY_HUB_NODE, hub_node_id, 6))
            err = ESP_FAIL;
        else
            err = ESP_OK;
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "hub_node_id 读/写失败: %s", esp_err_to_name(err));
        ajp1_memzero(ed_priv_seed_out, 32);
        ajp1_memzero(hub_node_id, 6);
        return false;
    }
    /* 全零/广播 node_id 非法（§2.2 分配规则），读到说明存储
     * 损坏或 MAC 未就绪，进安全故障而不是带病运行。 */
    bool all_zero = true, all_ff = true;
    for (int i = 0; i < 6; i++) {
        all_zero = all_zero && hub_node_id[i] == 0x00;
        all_ff = all_ff && hub_node_id[i] == 0xFF;
    }
    if (all_zero || all_ff) {
        ESP_LOGE(TAG, "hub_node_id 非法（全 %s），进安全故障",
                 all_zero ? "零" : "FF");
        ajp1_memzero(ed_priv_seed_out, 32);
        ajp1_memzero(hub_node_id, 6);
        return false;
    }
    return true;
}
