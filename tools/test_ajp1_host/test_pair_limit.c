/*
 * AJP1 全局未认证限速/资源上限主机测试：轮换 MAC 洪泛被压、
 * 持续重试优先道有界延迟、Pair_Error 洪泛不锁死合法配对、
 * 并发上限 1/窗口预算/超时回收/关窗清理。
 * 参数与理由见 ajp1_pair_ratelimit.c 文件头。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ajp1_crypto.h"
#include "ajp1_frame.h"
#include "ajp1_pair.h"

static int g_pass, g_fail;
static const char *g_group;
static void check(bool ok, const char *name)
{
    if (ok) g_pass++;
    else { g_fail++; printf("  [FAIL] %s %s\n", g_group, name); }
}

static const uint8_t HUB_NODE[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xF0};
static const uint8_t HOME_ID[16] = {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,
                                    0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF};
/* 向量 V6 的 M1（pA 为合法曲线点）；改 peer_id 即模拟任意
 * MAC 的未认证 M1——网关准入后回 M2，猜码成败在 M3 才见。 */
static const char *V6_M1 =
    "4A120001246F28ABCDEF0003000000000053000485583A85AE014AE6D11FE7B8"
    "A3FE61587A9729FDB28F18ADA61B7EBEDCE6F2A32C6488CF675072E98AC9B949"
    "D1DC5B2EA67DFB137DC80C6AD063D21D81DB6F9DAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAA02";

struct side {
    int count, m2_count, error_count, paired_count, failed_count;
    uint8_t last[AJP1_MTU];
    size_t last_len;
    struct ajp1_pair_result result;
};

static bool side_send(void *user, const uint8_t mac[6],
                      const uint8_t *frame, size_t len)
{
    struct side *s = user;
    (void)mac;
    s->count++;
    if (len > AJP1_HDR_LEN && frame[AJP1_HDR_LEN] == AJP1_PAIR_M2)
        s->m2_count++;
    if (len > AJP1_HDR_LEN && frame[AJP1_HDR_LEN] == AJP1_PAIR_ERROR)
        s->error_count++;
    memcpy(s->last, frame, len);
    s->last_len = len;
    return true;
}
static bool side_rand(void *user, uint8_t *out, size_t len)
{
    (void)user;
    return ajp1_random(out, len);
}
static bool side_allocate(void *user, const uint8_t mac[6],
                          uint8_t node[6], uint16_t *epoch,
                          uint8_t home[AJP1_HOME_ID_LEN])
{
    (void)user;
    memcpy(node, mac, 6);
    *epoch = 0;
    memcpy(home, HOME_ID, AJP1_HOME_ID_LEN);
    return true;
}
static void side_paired(void *user, const struct ajp1_pair_result *r)
{
    struct side *s = user;
    s->result = *r;
    s->paired_count++;
}
static void side_failed(void *user, uint8_t code)
{
    (void)code;
    ((struct side *)user)->failed_count++;
}

static void make_hub(struct ajp1_pair_hub *hub, struct side *s)
{
    memset(s, 0, sizeof(*s));
    struct ajp1_pair_hub_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.hub_node_id, HUB_NODE, 6);
    memcpy(cfg.hub_mac, HUB_NODE, 6);
    for (int i = 0; i < 32; i++)
        cfg.hub_ed_priv[i] = (uint8_t)(0x20 + i);
    cfg.hub_boot = 7;
    cfg.allowed_levels = AJP1_PAIR_ALLOW_DEFAULT;
    cfg.send = side_send;
    cfg.rand = side_rand;
    cfg.user = s;
    cfg.allocate = side_allocate;
    cfg.on_paired = side_paired;
    ajp1_pair_hub_init(hub, &cfg);
}

static void make_dev(struct ajp1_pair_dev *dev, struct side *s,
                     const uint8_t mac[6])
{
    memset(s, 0, sizeof(*s));
    struct ajp1_pair_dev_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.dev_mac, mac, 6);
    cfg.dev_boot = 3;
    cfg.send = side_send;
    cfg.rand = side_rand;
    cfg.user = s;
    cfg.on_paired = side_paired;
    cfg.on_failed = side_failed;
    ajp1_pair_dev_init(dev, &cfg);
}

static size_t craft_m1(const uint8_t mac[6], uint8_t *out)
{
    size_t n = strlen(V6_M1) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(V6_M1 + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    memcpy(out + 4, mac, 6); /* peer_id = 临时链路 MAC */
    return n;
}

/* 垃圾 M3：AEAD 必失败 -> 密码学失败清握手、释放并发槽 */
static size_t craft_m3_garbage(const uint8_t mac[6], uint8_t *out)
{
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_PAIR;
    hdr.ttl = 1;
    memcpy(hdr.peer_id, mac, 6);
    hdr.len = 17;
    ajp1_hdr_encode(&hdr, out);
    out[AJP1_HDR_LEN] = AJP1_PAIR_FINISH_DEV;
    memset(out + AJP1_HDR_LEN + 1, 0x5A, 32);
    return AJP1_HDR_LEN + 17 + AJP1_TAG_LEN;
}

static size_t craft_pair_error(const uint8_t mac[6], uint8_t *out)
{
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_PAIR;
    hdr.ttl = 1;
    memcpy(hdr.peer_id, mac, 6);
    hdr.len = 6;
    ajp1_hdr_encode(&hdr, out);
    out[AJP1_HDR_LEN] = AJP1_PAIR_ERROR;
    out[AJP1_HDR_LEN + 1] = AJP1_PE_SPAKE_FAIL;
    memset(out + AJP1_HDR_LEN + 2, 0, 4);
    return AJP1_HDR_LEN + 6;
}

/* 合法设备完整握手（窗口已开），now 为各步时刻 */
static bool run_handshake(struct ajp1_pair_hub *hub, struct side *hs,
                          struct ajp1_pair_dev *dev, struct side *ds,
                          uint64_t now)
{
    uint8_t frame[AJP1_MTU];
    size_t n;
    if (!ajp1_pair_dev_start(dev, HUB_NODE, "1234", now))
        return false;
    n = ds->last_len; memcpy(frame, ds->last, n);
    ajp1_pair_hub_rx(hub, frame, n, now);
    n = hs->last_len; memcpy(frame, hs->last, n);
    if (n == 0 || frame[AJP1_HDR_LEN] != AJP1_PAIR_M2)
        return false;
    ajp1_pair_dev_rx(dev, frame, n, now);
    n = ds->last_len; memcpy(frame, ds->last, n);
    ajp1_pair_hub_rx(hub, frame, n, now);
    n = hs->last_len; memcpy(frame, hs->last, n);
    ajp1_pair_dev_rx(dev, frame, n, now);
    return hs->paired_count > 0 && ds->paired_count > 0;
}

/* 轮换 MAC 洪泛：1 次/秒持续 120 秒，每次准入后用垃圾 M3
 * 释放槽。准入总数被桶+预算钉死，后半程速率 <= 补充速率。 */
static void test_flood(void)
{
    g_group = "[LIMIT-FLOOD]";
    printf("[LIMIT-FLOOD] 轮换MAC洪泛被压到低速率/超限静默\n");
    struct ajp1_pair_hub hub;
    struct side hs;
    make_hub(&hub, &hs);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);
    int admitted_first60 = 0, admitted_last60 = 0, silent_drops = 0;
    for (int t = 0; t < 120; t++) {
        uint8_t mac[6] = {0x02, 0, 0, 0, (uint8_t)(t >> 8), (uint8_t)t};
        uint8_t frame[AJP1_MTU];
        size_t n = craft_m1(mac, frame);
        int sent_before = hs.count, m2_before = hs.m2_count;
        ajp1_pair_hub_rx(&hub, frame, n, (uint64_t)t * 1000);
        if (hs.m2_count > m2_before) {
            if (t < 60) admitted_first60++; else admitted_last60++;
            n = craft_m3_garbage(mac, frame);
            ajp1_pair_hub_rx(&hub, frame, n, (uint64_t)t * 1000);
        } else if (hs.count == sent_before) {
            silent_drops++; /* 超限不回任何帧 */
        }
    }
    check(hs.m2_count <= (int)AJP1_PAIR_WINDOW_BUDGET,
          "120秒洪泛准入总数 <= 单窗口预算32");
    check(admitted_last60 <= 13,
          "后60秒准入 <= 补充速率12/分钟+余量");
    check(silent_drops > 60, "超限尝试静默丢弃（无回复帧）");
    check(hub.stat_rate_limited + hub.stat_budget_dropped > 60,
          "限速计数器记录丢弃");
    check(hub.stat_fail_crypto == (uint32_t)hs.m2_count,
          "每次准入的垃圾M3计密码学失败（退避层仍工作）");
    (void)admitted_first60;
}

/* 攻击者占槽 + 洪泛，合法设备固定节拍重试同一 M1：
 * 10 秒资格跨度后优先道抢占，有界延迟完成配对。 */
static void test_priority(void)
{
    g_group = "[LIMIT-PRIORITY]";
    printf("[LIMIT-PRIORITY] 占槽洪泛下合法配对有界延迟完成\n");
    struct ajp1_pair_hub hub;
    struct side hs, ds;
    struct ajp1_pair_dev dev;
    make_hub(&hub, &hs);
    static const uint8_t LEGIT[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEE};
    make_dev(&dev, &ds, LEGIT);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);

    uint8_t frame[AJP1_MTU];
    uint8_t atk[6] = {0x02, 0, 0, 0, 0, 0xA0};
    size_t n = craft_m1(atk, frame);
    ajp1_pair_hub_rx(&hub, frame, n, 0);
    check(hub.state == AJP1_PH_WAIT_M3, "攻击者先占并发槽");

    /* 合法设备发 M1 并每 2 秒原样重试（设备侧等待 M2） */
    ajp1_pair_dev_start(&dev, HUB_NODE, "1234", 0);
    uint8_t legit_m1[AJP1_MTU];
    size_t legit_len = ds.last_len;
    memcpy(legit_m1, ds.last, legit_len);
    bool admitted = false;
    uint64_t admitted_at = 0;
    for (uint64_t t = 0; t <= 20000 && !admitted; t += 1000) {
        if (t % 2000 == 0) {
            int m2_before = hs.m2_count;
            ajp1_pair_hub_rx(&hub, legit_m1, legit_len, t);
            if (hs.m2_count > m2_before) {
                admitted = true;
                admitted_at = t;
                break;
            }
        } else { /* 轮换 MAC 洪泛填充 */
            uint8_t mac[6] = {0x02, 0, 0, 0, 0, (uint8_t)(0xB0 + t / 1000)};
            n = craft_m1(mac, frame);
            ajp1_pair_hub_rx(&hub, frame, n, t);
        }
    }
    check(admitted && admitted_at <= 10000,
          "合法重试10秒内获优先准入（有界延迟）");
    check(hub.stat_preempted == 1 && hub.stat_priority_admitted == 1,
          "抢占占槽握手计数");
    check(hub.stat_busy_dropped >= 5, "占槽期间被拒尝试计数");
    /* 完成合法握手：M2 -> 设备 -> M3 -> 网关 -> M4 -> 设备 */
    n = hs.last_len; memcpy(frame, hs.last, n);
    ajp1_pair_dev_rx(&dev, frame, n, admitted_at);
    n = ds.last_len; memcpy(frame, ds.last, n);
    ajp1_pair_hub_rx(&hub, frame, n, admitted_at);
    n = hs.last_len; memcpy(frame, hs.last, n);
    ajp1_pair_dev_rx(&dev, frame, n, admitted_at);
    check(hs.paired_count == 1 && ds.paired_count == 1,
          "洪泛下合法配对最终完成");
}

/* 未认证 Pair_Error 洪泛：中止桶耗尽后忽略中止，合法
 * 握手不被杀；不匹配 MAC 的中止帧洪泛始终无影响。 */
static void test_abort_flood(void)
{
    g_group = "[LIMIT-ABORT]";
    printf("[LIMIT-ABORT] Pair_Error洪泛不锁死合法配对\n");
    struct ajp1_pair_hub hub;
    struct side hs, ds;
    struct ajp1_pair_dev dev;
    make_hub(&hub, &hs);
    static const uint8_t LEGIT[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEE};
    make_dev(&dev, &ds, LEGIT);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);
    uint8_t frame[AJP1_MTU];
    /* 8 轮不同 MAC 握手被伪造 Pair_Error 中止（桶容量内） */
    for (int i = 0; i < 8; i++) {
        uint8_t mac[6] = {0x02, 0, 0, 0, 0, (uint8_t)(0xC0 + i)};
        size_t n = craft_m1(mac, frame);
        ajp1_pair_hub_rx(&hub, frame, n, 0);
        n = craft_pair_error(mac, frame);
        ajp1_pair_hub_rx(&hub, frame, n, 0);
        if (hub.state != AJP1_PH_IDLE)
            break;
    }
    check(hub.state == AJP1_PH_IDLE, "桶容量内中止行为与规范一致");
    /* 合法握手开始 */
    ajp1_pair_dev_start(&dev, HUB_NODE, "1234", 0);
    size_t n = ds.last_len; memcpy(frame, ds.last, n);
    ajp1_pair_hub_rx(&hub, frame, n, 0);
    check(hub.state == AJP1_PH_WAIT_M3, "合法握手进行中");
    uint8_t m2[AJP1_MTU];
    size_t m2_len = hs.last_len;
    memcpy(m2, hs.last, m2_len);
    /* 50 帧不匹配 MAC 的中止洪泛 */
    for (int i = 0; i < 50; i++) {
        uint8_t mac[6] = {0x02, 0, 0, 1, 0, (uint8_t)i};
        n = craft_pair_error(mac, frame);
        ajp1_pair_hub_rx(&hub, frame, n, 0);
    }
    check(hub.state == AJP1_PH_WAIT_M3, "不匹配中止洪泛无影响");
    /* 伪造匹配 MAC 的中止：中止桶已空，忽略，握手继续 */
    n = craft_pair_error(LEGIT, frame);
    ajp1_pair_hub_rx(&hub, frame, n, 0);
    check(hub.state == AJP1_PH_WAIT_M3 &&
              hub.stat_abort_limited == 1,
          "超限中止被忽略、握手继续");
    /* 合法握手继续走完：M2 -> M3 -> M4 */
    ajp1_pair_dev_rx(&dev, m2, m2_len, 0);
    n = ds.last_len; memcpy(frame, ds.last, n);
    ajp1_pair_hub_rx(&hub, frame, n, 0);
    n = hs.last_len; memcpy(frame, hs.last, n);
    ajp1_pair_dev_rx(&dev, frame, n, 0);
    check(hs.paired_count == 1 && ds.paired_count == 1,
          "中止洪泛下合法配对完成");
}

/* 资源上限：并发 1、超时回收、关窗清理、正常连配不受影响 */
static void test_resource(void)
{
    g_group = "[LIMIT-RESOURCE]";
    printf("[LIMIT-RESOURCE] 并发上限/超时回收/关窗清理\n");
    struct ajp1_pair_hub hub;
    struct side hs;
    make_hub(&hub, &hs);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);
    uint8_t frame[AJP1_MTU];
    uint8_t atk[6] = {0x02, 0, 0, 0, 0, 0xD0};
    size_t n = craft_m1(atk, frame);
    ajp1_pair_hub_rx(&hub, frame, n, 0);
    check(hub.state == AJP1_PH_WAIT_M3, "首台占槽");
    /* 第二台异 MAC M1：并发上限静默丢弃、无回复 */
    uint8_t mac2[6] = {0x02, 0, 0, 0, 0, 0xD1};
    n = craft_m1(mac2, frame);
    int sent_before = hs.count;
    ajp1_pair_hub_rx(&hub, frame, n, 1000);
    check(hs.count == sent_before && hub.stat_busy_dropped == 1,
          "并发打满时异MAC静默丢弃");
    /* 超时回收：30 秒单步超时后槽释放、材料清零 */
    ajp1_pair_hub_tick(&hub, AJP1_PAIR_TIMEOUT_MS + 1);
    bool zeroed = true;
    for (int i = 0; i < 32; i++)
        if (hub.shared[i] != 0) zeroed = false;
    check(hub.state == AJP1_PH_IDLE && zeroed,
          "未完成握手超时回收并清零");
    /* 回收后合法配对可完成 */
    static const uint8_t LEGIT[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xEE};
    struct side ds;
    struct ajp1_pair_dev dev;
    make_dev(&dev, &ds, LEGIT);
    check(run_handshake(&hub, &hs, &dev, &ds, 31000),
          "超时回收后可再配");
    /* 关窗立即清理：进行中握手 + 短码 */
    struct side ds2;
    struct ajp1_pair_dev dev2;
    static const uint8_t LEGIT2[6] = {0x24,0x6F,0x28,0xAB,0xCD,0xED};
    make_dev(&dev2, &ds2, LEGIT2);
    ajp1_pair_dev_start(&dev2, HUB_NODE, "1234", 32000);
    n = ds2.last_len; memcpy(frame, ds2.last, n);
    ajp1_pair_hub_rx(&hub, frame, n, 32000);
    check(hub.state == AJP1_PH_WAIT_M3, "关窗前握手进行中");
    ajp1_pair_hub_close_window(&hub);
    zeroed = true;
    for (int i = 0; i < 32; i++)
        if (hub.shared[i] != 0) zeroed = false;
    for (int i = 0; i < 16; i++)
        if (hub.k_handshake[i] != 0) zeroed = false;
    check(hub.state == AJP1_PH_IDLE && !hub.window_open &&
              !hub.code_set && zeroed,
          "关窗后状态/短码/临时材料清零");
    /* 关窗后 M1 拒 0x03；重开后正常配对 */
    n = craft_m1(mac2, frame);
    ajp1_pair_hub_rx(&hub, frame, n, 33000);
    check(hs.last[AJP1_HDR_LEN] == AJP1_PAIR_ERROR &&
              hs.last[AJP1_HDR_LEN + 1] == AJP1_PE_WINDOW_CLOSED,
          "关窗后M1拒0x03");
    ajp1_pair_hub_open_window(&hub, "1234", 34000, 300000);
    struct side ds3;
    struct ajp1_pair_dev dev3;
    make_dev(&dev3, &ds3, LEGIT2);
    check(run_handshake(&hub, &hs, &dev3, &ds3, 34000),
          "重开窗口后合法配对完成");
    check(hub.stat_rate_limited == 0, "正常节奏不触发限速");
}

/* 单窗口预算：32 次准入后静默丢弃，重开窗口重置 */
static void test_budget(void)
{
    g_group = "[LIMIT-BUDGET]";
    printf("[LIMIT-BUDGET] 单窗口握手预算耗尽静默/重开重置\n");
    struct ajp1_pair_hub hub;
    struct side hs;
    make_hub(&hub, &hs);
    ajp1_pair_hub_open_window(&hub, "1234", 0, 300000);
    uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0xE0};
    uint8_t frame[AJP1_MTU];
    size_t n = craft_m1(mac, frame);
    /* 同 MAC 每 5 秒重发 M1（重启握手，每次准入计预算；
     * 补充速率恰好跟上，桶不成为瓶颈） */
    for (int i = 0; i < 40; i++)
        ajp1_pair_hub_rx(&hub, frame, n, (uint64_t)i * 5000);
    check(hs.m2_count == (int)AJP1_PAIR_WINDOW_BUDGET,
          "准入恰好停在预算32");
    check(hub.stat_budget_dropped == 8, "超预算静默丢弃计数");
    check(hub.window_open, "预算耗尽不关窗（操作者决定）");
    ajp1_pair_hub_open_window(&hub, "1234", 200000, 300000);
    int m2_before = hs.m2_count;
    ajp1_pair_hub_rx(&hub, frame, n, 205000);
    check(hs.m2_count == m2_before + 1, "重开窗口预算重置可再配");
}

int main(void)
{
    test_flood();
    test_priority();
    test_abort_flood();
    test_resource();
    test_budget();
    printf("AJP1 pair-limit host test: 通过 %d 项，失败 %d 项\n",
           g_pass, g_fail);
    return g_fail ? 1 : 0;
}
