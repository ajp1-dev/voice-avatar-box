/*
 * AJP1 网关侧中继拆封/封装（线级 v0.4 §11 + §4 外层回绕）。
 *
 * 门控：cfg.relay_enabled 默认 false。关时上行 Relay 帧计数
 * 静默丢弃、下行恒直连（路由不学习不使用），行为与未实现
 * 中继时一致。启用条件（将来）：设备侧中继转发实现并真机
 * 多跳验证通过、确有覆盖盲区部署需求时，由平台层显式置
 * relay_enabled=true 并在信标 hub_caps 声明中继能力；
 * 无实际多跳需求不提前增加攻击面。
 *
 * 上行顺序（§11.2 外层认证 8 项落点）：门控 -> 外层 peer_id
 * 查表（未知不碰 AES）-> 中继资格（已配对 + 声明 relay
 * 能力 + 外层常电位；§11.3 权限）-> boot 倒退试解限流
 * （§4.1，与直连共用限流槽）-> 外层 AEAD（中继
 * SessionKey_Up，覆盖整个内层帧字节）-> 外层 boot 基线/
 * 回绕判定（§11.2，与 §4.1 同构；失败静默丢弃+计数，
 * 不走 0x08 定向恢复、不发事件 32——第二次回绕上送口径
 * 是本地声光+App 推送，不占 AJP1 事件号，本层只计数，
 * 平台层可读 stat 告警）-> 外层重放窗口 -> 内层帧 parse
 * 与类型分发（只收上行 Data/Probe；内层 Relay 禁止二次
 * 中继，Pair/Discover/Beacon/ACK 不经中继）-> 内层走与
 * 直连完全相同的认证/事件/ACK 路径（via_relay_node 标记
 * 路由学习与 ACK 回程）。
 *
 * 外层重放/基线状态与中继自身直连 Data 共用同一份
 * replay_up/baseline_up：作用域同为 (node_id, key_epoch,
 * boot, up)（§4.3/§11.2），且中继的 Data/Probe/Relay
 * 外层共用其上行 seq 空间（§4.2）——分开记账反而会让
 * 同一 seq 在两本账上各接受一次。基线/窗口推进后经
 * on_registry_dirty 持久化（与直连同口径 60 秒节流）。
 *
 * 多中继重复转发去重（§11.2 message_id 缓存 >=300 秒）：
 * 本层不另建 3000 条缓存——内层帧的 §4.3 重放窗口
 * (node,epoch,boot,seq) 对同一内层帧的任何副本（直连或
 * 经任意中继）只接受一次，事件层另有 event_id 去重，
 * 强度不低于 message_id 缓存；缓存的规范性要求主要约束
 * 设备侧转发者（未实现，见下）。残余差异：副本延迟到
 * 设备已换 boot 世代后到达时走 0x08 回滚路径（限流）
 * 而非缓存静默丢弃，见报告规范疑问。
 *
 * 下行（§11.3）：内层 ACK/Data 由调用方组帧（bit6=1，
 * 目标设备 SessionKey_Down，seq 取目标记录 down_seq），
 * 本层用中继 SessionKey_Down 封装外层：peer_id=中继
 * node_id，boot/seq 用音箱计数——seq 取中继记录 down_seq
 * 与直连发往中继自身的帧共用同一 Nonce 空间（同钥同
 * peer_id，§4.2），WRAP 按中继 epoch 的发送侧自检置位。
 * 外层 level 与内层一致（§2 Relay 行），bit0=0（音箱
 * 常电），bit3/bit6=0，ttl=1。
 *
 * 设备侧中继转发不在本批范围：接口预留即本文件的帧格式
 * 约定（外层 seal/open 用 ajp1_frame_seal/open + 中继
 * 会话密钥，参考设备可直接复用核心层）；设备侧还需
 * 去重缓存、(dev_node->transport) 记录与下行拆封广播，
 * 待参考设备固件期实现。
 */
#include "ajp1_gateway.h"

#include <string.h>

#include "ajp1_crypto.h"
#include "ajp1_gateway_internal.h"
#include "ajp1_keys.h"
#include "ajp1_replay.h"

const uint8_t *ajp1_gw_route_for(struct ajp1_gateway *gw,
                                 const struct ajp1_device_record *rec)
{
    if (!gw->cfg.relay_enabled || !rec->route_valid)
        return NULL;
    struct ajp1_device_record *relay =
        ajp1_registry_find(gw->registry, rec->route_relay_node);
    if (!relay || !relay->caps.relay ||
        memcmp(relay->node_id, rec->node_id, 6) == 0)
        return NULL; /* 中继已吊销/能力撤销：回落直连 */
    return relay->node_id;
}

bool ajp1_gw_relay_deliver(struct ajp1_gateway *gw,
                           const uint8_t relay_node[6],
                           const uint8_t *inner, size_t inner_len,
                           uint8_t level)
{
    if (!gw->cfg.relay_enabled || inner_len == 0 ||
        inner_len > AJP1_MAX_PAYLOAD)
        return false; /* 内层整帧 <=216（§11.1 MTU） */
    struct ajp1_device_record *relay =
        ajp1_registry_find(gw->registry, relay_node);
    if (!relay || !relay->caps.relay)
        return false;
    uint32_t seq;
    bool wrap;
    if (!ajp1_gw_next_down_seq(gw, relay, &seq, &wrap)) {
        gw->stat.tx_blocked++; /* WRAP 自检禁发（§4.1） */
        return false;
    }
    struct ajp1_session_ctx ctx;
    ajp1_gw_session_ctx(gw, relay, &ctx);
    uint8_t key[AJP1_AES_KEY_LEN];
    uint16_t hub_boot = (uint16_t)gw->cfg.hub_boot_counter;
    bool key_ok = ajp1_session_key(&ctx, AJP1_DIR_DOWN, hub_boot, key);
    ajp1_memzero(&ctx, sizeof(ctx));
    if (!key_ok)
        return false;
    struct ajp1_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = AJP1_FT_RELAY;
    hdr.flags = (uint8_t)(((level & 3u) << 1) | AJP1_FL_DOWN |
                          (wrap ? AJP1_FL_WRAP : 0));
    hdr.ttl = 1;
    memcpy(hdr.peer_id, relay->node_id, 6);
    hdr.boot = hub_boot;
    hdr.seq = seq;
    hdr.len = (uint16_t)inner_len;
    uint8_t frame[AJP1_MTU];
    size_t n = ajp1_frame_seal(key, &hdr, inner, inner_len,
                               frame, sizeof(frame));
    ajp1_memzero(key, sizeof(key));
    if (n == 0 || !gw->cfg.send ||
        !gw->cfg.send(gw->cfg.user, relay->mac, frame, n))
        return false; /* 外层 seq 已消耗（防 Nonce 复用） */
    gw->stat.tx_relay++;
    ajp1_gw_dirty(gw); /* 中继 down_seq 已推进 */
    return true;
}

void ajp1_gw_rx_relay(struct ajp1_gateway *gw, const uint8_t *frame,
                      size_t len, const struct ajp1_hdr *hdr,
                      const uint8_t src_mac[6], uint64_t now_ms)
{
    (void)src_mac; /* 内层设备链路 MAC 不可知，不覆盖其记录 */
    if (!gw->cfg.relay_enabled || (hdr->flags & AJP1_FL_DOWN)) {
        gw->stat.rx_relay_dropped++; /* 门控关/方向错误：静默 */
        return;
    }
    struct ajp1_device_record *relay =
        ajp1_registry_find(gw->registry, hdr->peer_id);
    if (!relay) {
        gw->stat.rx_relay_dropped++;
        gw->stat.rx_unknown_peer++; /* 查不到不碰 AES */
        return;
    }
    /* 中继资格（§11.3）：声明 relay 能力 + 常电。能力由
     * Discover/首条 Data 的 cap map 更新，未声明者不转发。 */
    if (!relay->caps.relay || (hdr->flags & AJP1_FL_SLEEP)) {
        gw->stat.rx_relay_dropped++;
        return;
    }
    /* boot 倒退试解限流（§4.1）：未认证帧头不得无节制
     * 逼出 AES 运算，与直连 Data 共用每设备限流槽。 */
    if (relay->baseline_up.established &&
        hdr->boot < relay->baseline_up.last_boot &&
        !(hdr->flags & AJP1_FL_WRAP) &&
        !ajp1_gw_trial_allowed(gw, relay->node_id, now_ms)) {
        gw->stat.rx_relay_rollback++;
        return;
    }
    struct ajp1_session_ctx ctx;
    ajp1_gw_session_ctx(gw, relay, &ctx);
    uint8_t key[AJP1_AES_KEY_LEN];
    bool key_ok = ajp1_session_key(&ctx, AJP1_DIR_UP, hdr->boot, key);
    ajp1_memzero(&ctx, sizeof(ctx));
    uint8_t inner[AJP1_MAX_PAYLOAD];
    struct ajp1_hdr opened;
    enum ajp1_err e = key_ok ? ajp1_frame_open(key, frame, len, inner,
                                               sizeof(inner), &opened)
                             : AJP1_ERR_CRYPTO;
    ajp1_memzero(key, sizeof(key));
    if (e != AJP1_OK) {
        gw->stat.rx_relay_aead_fail++; /* 篡改/吊销中继：静默丢弃 */
        return;
    }
    /* 已认证：中继链路 MAC 以本帧源为准 */
    if (ajp1_gw_mac_usable(src_mac))
        memcpy(relay->mac, src_mac, 6);
    /* 外层 boot 基线/回绕判定（§11.2）：只认已认证帧；
     * 回滚/二次回绕/回绕后高 boot 一律静默丢弃+计数，
     * 不重置窗口、不发 0x08/事件 32。 */
    enum ajp1_boot_verdict verdict = ajp1_boot_judge(
        &relay->baseline_up, true, hdr->boot,
        (hdr->flags & AJP1_FL_WRAP) != 0);
    if (verdict == AJP1_BOOT_ROLLBACK ||
        verdict == AJP1_BOOT_SECOND_WRAP ||
        verdict == AJP1_BOOT_POST_WRAP_HIGH) {
        gw->stat.rx_relay_rollback++;
        return;
    }
    ajp1_boot_baseline_apply(&relay->baseline_up, verdict, hdr->boot);
    if (verdict == AJP1_BOOT_WRAP_REBUILD ||
        !relay->replay_up.established ||
        relay->replay_up.boot != hdr->boot)
        ajp1_replay_reset(&relay->replay_up, hdr->boot);
    if (ajp1_replay_check_and_mark(&relay->replay_up, hdr->boot,
                                   hdr->seq) != AJP1_REPLAY_ACCEPT) {
        gw->stat.rx_relay_replay++; /* 外层重放幂等丢弃 */
        ajp1_gw_dirty(gw);
        return;
    }
    relay->last_seen_ms = now_ms;
    relay->online = true;
    ajp1_gw_dirty(gw); /* 外层基线/窗口已推进 */

    /* 内层分发：只收上行 Data/Probe。内层 Relay 禁止二次
     * 中继（1 跳，§11.2）；内层 peer 不得是中继自身。 */
    struct ajp1_hdr inner_hdr;
    if (ajp1_frame_parse(inner, hdr->len, &inner_hdr) != AJP1_OK ||
        (inner_hdr.type != AJP1_FT_DATA &&
         inner_hdr.type != AJP1_FT_PROBE) ||
        (inner_hdr.flags & AJP1_FL_DOWN) ||
        memcmp(inner_hdr.peer_id, relay->node_id, 6) == 0 ||
        AJP1_FLAGS_LEVEL(hdr->flags) !=
            AJP1_FLAGS_LEVEL(inner_hdr.flags)) {
        gw->stat.rx_relay_dropped++;
        return;
    }
    /* 内层源 MAC 传全零：目标设备链路 MAC 不可知，不得用
     * 中继的 MAC 覆盖其记录；ACK 按 via 路径经中继回程。 */
    static const uint8_t zero_mac[6] = {0};
    gw->stat.rx_relay_ok++;
    if (inner_hdr.type == AJP1_FT_DATA)
        ajp1_gw_rx_data(gw, inner, hdr->len, &inner_hdr, zero_mac,
                        relay->node_id, now_ms);
    else
        ajp1_gw_rx_probe(gw, inner, hdr->len, &inner_hdr, zero_mac,
                         relay->node_id, now_ms);
}
