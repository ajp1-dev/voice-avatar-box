#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""语音输入 / 待机 / 服药卡片回归冒烟的固件半边（2026-11-03 实报）。

原为 elder-xiaomi tools/smoke_voice_input_medcard.py 第 3、4 条与第 5 条
固件半边；仓库拆分（2026-12-13）后 firmware/ 在本仓，服务端半边留在
ajp1-backend 同名脚本。这里断言的都是固件静态接线判据：长按服药确认
必须有声音、服药卡片显示药名剂量、按键唤醒解冷却但不触发寒暄。
由 firmware-build.yml 执行（第 6 条自检守这条接线）。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FW = ROOT / "firmware"
ELDER = FW / "components" / "elder"          # 源组件（注入副本由 merge 生成）
MAIN = FW / "xiaozhi" / "main"

results: list[tuple[bool, str, str]] = []


def check(ok: bool, name: str, detail: str = "") -> None:
    results.append((ok, name, detail))


def strip_comments(src: str) -> str:
    """去掉 // 与 /* */ 注释，保留字符串字面量（与 smoke_subtitle_sync 同款）。"""
    out: list[str] = []
    i, n = 0, len(src)
    in_str = False
    quote = ""
    while i < n:
        ch = src[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = True
            quote = ch
            out.append(ch)
            i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def func_body(src: str, signature: str) -> str:
    """取 `signature` 那个函数体（花括号配对）；找不到返回 ""。"""
    i = src.find(signature)
    if i < 0:
        return ""
    j = src.find("{", i)
    if j < 0:
        return ""
    depth = 0
    k = j
    while k < len(src):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[j:k + 1]
        k += 1
    return ""


def py_func(src: str, signature: str) -> str:
    """取 Python 方法体（缩进 4 的方法）：从 signature 到下一个同级 def。

    ⚠️ 不能用 func_body：那个按花括号配对，只对 C/C++ 有效。这里踩过一次
    —— 拿 func_body 取 Python 函数永远返回 ""，断言全变成假红。
    """
    i = src.find(signature)
    if i < 0:
        return ""
    tail = src[i + len(signature):]
    ends = [m.start() for m in re.finditer(r"\n    (?:async )?def ", tail)]
    j = min(ends) if ends else len(tail)
    return tail[:j]


# ================================================== 1. 词头不再被切掉
def t3_med_clip() -> None:
    print("\n── 3. 长按服药确认必须有声音（用户：没有提示音、松开也没声音）──")
    bridge = strip_comments((ELDER / "src" / "elder_bridge.cc")
                            .read_text(encoding="utf-8"))

    can_play = func_body(bridge, "static bool CanPlayClip()")
    check(bool(can_play), "有 CanPlayClip()（片段专用判据）",
          "复用 CanStartDialog 就是老 bug：它要求设备在 Idle")
    check("kDeviceStateListening" in can_play,
          "CanPlayClip 允许 Listening 态",
          "连续对话下设备一直 Listening ⇒ 判据恒假 ⇒ 一点声音都没有")
    check("kDeviceStateSpeaking" not in can_play.split("return")[-1],
          "CanPlayClip 不放行 Speaking（会顶掉正在说的话）", "")

    check("CanPlayClip() && elder_clip_play(ELDER_CLIP_MED_CONFIRM)" in bridge,
          "服药问句的片段用 CanPlayClip 判，不再用 CanStartDialog",
          "用 CanStartDialog ⇒ Listening 态下片段被跳过")

    # TTS 兜底：必须在**建任务之前**判，否则任务自己静默 return。
    i_task = bridge.find('xTaskCreate(AskThenListenTask')
    i_gate = bridge.rfind("if (!CanStartDialog())", 0, i_task)
    check(i_task > 0 and i_gate > 0,
          "TTS 兜底前先判 CanStartDialog（建任务之前）",
          "建了任务再判 ⇒ AskThenListenTask 静默 return，老人听到的是安静")

    # 片段没播出去必须留日志
    check("预录问句未播" in bridge,
          "片段没播出去会打 WARNING（带 state）",
          "静默失败是这次排查最大的障碍")

    listen = func_body(bridge, "static void ListenAfterClipTask")
    check("kDeviceStateListening" in listen,
          "ListenAfterClipTask 认得「已经在聆听」",
          "不认就只打 WARNING 说'设备不在待机'，其实是它本来就在听")


def t4_med_card() -> None:
    print("\n── 4. 服药提醒卡片要有药名与剂量（用户：只显示了标题）──")
    hdr = strip_comments((ELDER / "include" / "elder_reminder.h")
                         .read_text(encoding="utf-8"))
    rmd = strip_comments((ELDER / "src" / "reminder.c").read_text(encoding="utf-8"))
    syn = strip_comments((ELDER / "src" / "sync.c").read_text(encoding="utf-8"))

    check("elder_med_line_t" in hdr, "头文件有 elder_med_line_t（显示行类型）", "")
    check("const elder_med_line_t *lines" in hdr,
          "set_med_info 带 lines 参数", "不带就永远拿不到剂量")
    check("elder_reminder_med_line" in hdr and "elder_reminder_med_line" in rmd,
          "有 elder_reminder_med_line() 取值接口", "")

    # 存：三块一起清零、一起写
    setfn = func_body(rmd, "void elder_reminder_set_med_info")
    check("memset(g.med_line, 0, sizeof(g.med_line));" in setfn,
          "换表时清掉旧显示行（缩表后不许串到别的提醒上）", "")
    check("memcpy(g.med_line[i], lines[i], ELDER_MED_LINE_MAX);" in setfn,
          "显示行按同下标写入", "")

    # 用：单条提醒时插一行明细
    screen = func_body(rmd, "void elder_reminder_screen_text")
    check("med_line_of(item)" in screen,
          "文案里取了该条提醒的显示行",
          "不取就还是「标题 + 请及时服用」两行")
    check('"%s\\n%s\\n%s", head, med, hint' in screen,
          "单条提醒输出「标题 / 药名剂量 / 提示语」三行",
          "少这一行就是用户看到的「只有标题」")
    check("'\\r' || *p == '\\n'" in screen or "\\r' || *p == '\\n'" in screen,
          "药名剂量里的换行被换成空格（一行一件事的契约）", "")

    # 拼：sync.c 从 medicines[].name + dose 拼
    check('cJSON_GetObjectItem(m, "dose")' in syn,
          "sync.c 读了 medicines[].dose", "不读 dose 就只有药名没有剂量")
    check("等%d味" in syn, "超过 2 味时用「等N味」收口", "")
    # 兜底：服务端 name 上限是 32 **字符** = 32 个汉字 = 96 字节，已经超过
    # 一行明细的 95 字节上限。直接 snprintf 截断会切出半个汉字（LVGL 画成
    # 乱码方块），整条丢弃又会退回"只有标题"—— 也就是用户报的那个问题。
    check("copy_utf8_head" in syn and "if (shown == 0)" in syn,
          "第一味都放不下时按 UTF-8 整字截断（不出半个汉字、也不丢整行）",
          "snprintf 直截 ⇒ 乱码方块；整条丢弃 ⇒ 「只有标题」又回来")
    check("n + clen + 1 > cap" in syn,
          "整字拷贝给自己留了结尾空字符的位置", "少留 1 字节就是 1 字节越界写")
    check("elder_med_line_t med_lines[ELDER_REMINDER_MAX];" in syn,
          "显示行缓冲在 sync_rmd_buf_t 里（堆上）",
          "放函数栈会压爆 elder_sync 任务（MEMORY 第 7 条）")
    check("elder_reminder_set_med_info(rb->med_counts, rb->med_names," in syn,
          "解析结果写回提醒引擎", "")


def t5_wake_clears_cooldown() -> None:
    print("\n── 5. 按键唤醒必须能解掉服务端 180 秒待机冷却 ──")
    app = strip_comments((MAIN / "application.cc").read_text(encoding="utf-8"))
    body = func_body(app, "void Application::SetDeviceState")
    check("SendWakeWordDetected" in body,
          "Idle → Listening 时发 detect（服务端据此解冷却）",
          "不发 ⇒ 冷却期内老人按键说话，服务端全部丢弃，最长聋 3 分钟")
    check("previous_state == kDeviceStateIdle" in body,
          "判据是 Idle → Listening 这一次跃迁",
          "无条件发 ⇒ 播报完自动回 listening 也会解冷却，'退下吧'就不生效了")

    check("SendWakeWordDetected(\"按键唤醒\", false)" in body,
          "固件按键唤醒带 greet=false",
          "不带 ⇒ 新服务端会念寒暄；这条链路的失败形态只有耳朵能发现")

    proto_h = strip_comments((MAIN / "protocols" / "protocol.h")
                             .read_text(encoding="utf-8"))
    proto_c = strip_comments((MAIN / "protocols" / "protocol.cc")
                             .read_text(encoding="utf-8"))
    check("bool greet = true" in proto_h,
          "SendWakeWordDetected 的 greet 默认 true（唤醒词那条路不变）",
          "默认 false ⇒ 真唤醒词也不应答了，老人以为没唤醒")
    check('"\\,\\"greet\\":false"' in proto_c or '\\"greet\\":false' in proto_c,
          "greet=false 时才在报文里加这个字段",
          "无条件加 ⇒ 默认报文与升级前不再逐字节一致，排查多一个变量")



def t6_workflow() -> None:
    print("\n── 6. 这个脚本必须在 CI 里真的被执行 ──")
    wf = (ROOT / ".github" / "workflows" / "firmware-build.yml").read_text(encoding="utf-8")
    check("tools/smoke_voice_input_medcard_fw.py" in wf,
          "firmware-build.yml 里跑了 smoke_voice_input_medcard_fw.py",
          "写了不跑 = 没门禁，而且不报错")


def main() -> int:
    t3_med_clip()
    t4_med_card()
    t5_wake_clears_cooldown()
    t6_workflow()

    passed = sum(1 for ok, _, _ in results if ok)
    failed = len(results) - passed
    for ok, name, detail in results:
        if not ok:
            print(f"  [FAIL] {name}  {detail}")
    print("=" * 64)
    print(f"通过 {passed} 项，失败 {failed} 项")
    if failed:
        print("结论：**红**")
        return 1
    print("结论：**绿**")
    return 0


if __name__ == "__main__":
    sys.exit(main())
