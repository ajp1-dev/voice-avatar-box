/*
 * ajp1_mqtt_conn.c —— AJP1 MQTT 连接安全决策纯逻辑（强制 TLS）：
 * 显式 tls 标志决定 TLS/明文/拒绝，不由端口推断；旧格式
 * endpoint 解析兜底。契约与取舍见 ajp1_mqtt.h「连接安全决策」
 * 一节。纯 C11、零平台依赖、零动态分配，主机可测。
 */
#include "ajp1_mqtt.h"

#include <string.h>

enum ajp1_mqtt_conn_decision ajp1_mqtt_conn_decide(
    const struct ajp1_mqtt_conn_in *in)
{
    if (in == NULL || in->host == NULL || in->host[0] == '\0' ||
        in->port < 1 || in->port > 65535)
        return AJP1_MQTT_CONN_REFUSE_INVALID;
    /* in->insecure_requested 刻意不读：OTA 段要求关闭证书
     * 校验一律忽略，校验恒开（见头文件）。 */
    switch (in->tls_flag) {
    case AJP1_MQTT_TLS_TRUE:
        /* 任意端口都走 TLS：8883 不是判据，标志才是。 */
        return AJP1_MQTT_CONN_TLS;
    case AJP1_MQTT_TLS_FALSE:
    case AJP1_MQTT_TLS_MISSING:
        /* 缺失与 false 同等对待（安全默认）：旧 NVS 无标志、
         * 旧后端不下发标志，都不许明文，除非编译期放行。 */
        return in->allow_plaintext ? AJP1_MQTT_CONN_PLAINTEXT
                                   : AJP1_MQTT_CONN_REFUSE_PLAINTEXT;
    default:
        /* 畸形标志 fail-closed：不猜它想表达什么。 */
        return AJP1_MQTT_CONN_REFUSE_INVALID;
    }
}

bool ajp1_mqtt_parse_endpoint(const char *endpoint, char *host_out,
                              size_t host_cap, int *port_out)
{
    if (endpoint == NULL || host_out == NULL || host_cap == 0 ||
        port_out == NULL)
        return false;
    const char *colon = strrchr(endpoint, ':');
    if (colon == NULL || colon == endpoint || colon[1] == '\0')
        return false;
    size_t host_len = (size_t)(colon - endpoint);
    if (host_len + 1 > host_cap)
        return false;
    /* 端口必须纯数字：atoi 会把 "8883x" 读成 8883、把 "x"
     * 读成 0，畸形配置必须在这里被拒而不是被猜。 */
    long port = 0;
    for (const char *p = colon + 1; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return false;
        port = port * 10 + (*p - '0');
        if (port > 65535)
            return false;
    }
    if (port < 1)
        return false;
    memcpy(host_out, endpoint, host_len);
    host_out[host_len] = '\0';
    *port_out = (int)port;
    return true;
}
