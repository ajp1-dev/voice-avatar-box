/*
 * L3 本地告警状态机（评估表 #22）：云端失陷/宕机/误发
 * cancel 都压制不了本地鸣响。设计口径见 ajp1_cmd_guard.h。
 * 声光输出经回调注入（elder 层接 RGB ALARM 槽），本层
 * 只管状态与「谁有权解除」的判定，可主机测试。
 */
#include "ajp1_cmd_guard.h"

#include <string.h>

bool ajp1_local_alarm_event_triggers(uint8_t event_no, uint8_t level)
{
    if (level < 3)
        return false;
    switch (event_no) {
    case 2:  /* fall_suspected */
    case 3:  /* fall_confirmed */
    case 10: /* smoke */
    case 11: /* gas */
    case 18: /* sos */
        return true;
    default:
        return false;
    }
}

void ajp1_local_alarm_init(struct ajp1_local_alarm *a,
                           void (*on_raise)(void *,
                                            const struct ajp1_local_alarm *),
                           void (*on_clear)(void *), void *user)
{
    memset(a, 0, sizeof(*a));
    a->on_raise = on_raise;
    a->on_clear = on_clear;
    a->user = user;
}

bool ajp1_local_alarm_on_event(struct ajp1_local_alarm *a,
                               const uint8_t node_id[6],
                               uint8_t event_no, uint8_t level,
                               uint16_t boot, uint32_t seq)
{
    if (!ajp1_local_alarm_event_triggers(event_no, level))
        return false;
    a->active = true;
    a->event_no = event_no;
    a->level = level;
    memcpy(a->node_id, node_id, 6);
    a->boot = boot;
    a->seq = seq;
    a->raised_count++;
    if (a->on_raise != NULL)
        a->on_raise(a->user, a);
    return true;
}

bool ajp1_local_alarm_cloud_cancel(struct ajp1_local_alarm *a,
                                   uint8_t command_no)
{
    /* cancel(67)/sos_confirm(66) 只停云端通知：本地告警
     * 状态与鸣响一律不动（§12 AUTH_FAMILY 离线只排队、
     * 报警继续的本地等价物）。其它命令不计数。 */
    if (command_no == 66 || command_no == 67)
        a->cloud_cancel_ignored++;
    return a->active;
}

bool ajp1_local_alarm_local_confirm(
    struct ajp1_local_alarm *a, enum ajp1_local_alarm_source source)
{
    if (source != AJP1_LOCAL_CONFIRM_BUTTON &&
        source != AJP1_LOCAL_CONFIRM_VOICE)
        return false;
    if (!a->active)
        return false;
    a->active = false;
    if (a->on_clear != NULL)
        a->on_clear(a->user);
    return true;
}
