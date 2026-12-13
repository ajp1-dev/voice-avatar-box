#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""灯效两端对齐契约的固件半边（原 ajp1-backend tools/smoke_lights.py B/E/I 组）。

仓库拆分（2026-12-13）后固件在本仓、服务端在 ajp1-backend，两端对齐
断言拆成两半：本脚本把服务端当时的契约值**钉死为常量**（效果清单、
DEFAULT_LIGHTS、状态清单，2026-12-13 自 ajp1-backend server/app/
avatar_style.py 抄录），断言固件 sync.c/rgb.c 与钉死值一致；后端
smoke_lights.py 断言服务端与同一组钉死语义一致（其 B/E/I 组在无
firmware/ 时显式跳过）。任一端改契约，必须同步改另一仓的钉死值，
否则对应 CI 变红——这正是拆分前跨仓断言要守的不变量。
由 firmware-build.yml 执行。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# ---- 服务端契约钉死值（2026-12-13 抄录，改契约时与 ajp1-backend 同步）----
LIGHT_EFFECTS = (('off', '关闭', False), ('breath', '呼吸', True), ('solid', '常亮', False), ('starlight', '星光', True), ('flow', '流水（跑马灯）', True))
LIGHT_STATES = (('neutral', '待机', '没有对话时的常态'), ('listening', '聆听中', '正在听用户说话'), ('speaking', '说话中', '正在播报回复'), ('happy', '开心', '识别到情绪开心'), ('sad', '难过', '识别到情绪低落'), ('angry', '生气', '识别到情绪生气'), ('alert', '提醒警示', '待办 / 用药提醒响铃时'))
DEFAULT_LIGHTS = {'neutral': {'rgb': '#000000', 'effect': 'starlight', 'brightness': 60, 'interval_ms': 2000}, 'listening': {'rgb': '#00BFFF', 'effect': 'solid', 'brightness': 55, 'interval_ms': 800}, 'speaking': {'rgb': '#FF8C00', 'effect': 'solid', 'brightness': 70, 'interval_ms': 800}, 'happy': {'rgb': '#00C853', 'effect': 'solid', 'brightness': 100, 'interval_ms': 800}, 'sad': {'rgb': '#2962FF', 'effect': 'solid', 'brightness': 100, 'interval_ms': 800}, 'angry': {'rgb': '#D50000', 'effect': 'solid', 'brightness': 100, 'interval_ms': 800}, 'alert': {'rgb': '#FF0000', 'effect': 'solid', 'brightness': 100, 'interval_ms': 500}}
RANDOM_RGB = '#000000'

PASS = 0
FAIL = 0
FAILED: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        FAILED.append(name)
        print(f"  [FAIL] {name}" + (f"  -> {detail}" if detail else ""))
    return ok


def strip_c_comments(text: str) -> str:
    """去掉 C 的 ``/* */`` 与 ``//`` 注释，**但不动字符串字面量里的内容**。

    为什么必须剥：静态判据是按「代码位」判的，不剥注释的话，一句
    「历史上这里是 if (s->color) ...」的注释就能让断言恒真 —— 那等于没有断言
    （本仓已经踩过一次：防回归注释自己踩红，见 MEMORY 第 3 条）。

    为什么要手写状态机而不是正则：``"http://..."`` 这种串里的 ``//``
    会被正则当成行注释，把后面的代码整段吃掉，断言随即变成永真。
    """
    out: list[str] = []
    i, n = 0, len(text)
    state = "code"          # code | line | block | str | chr
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line"; i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; i += 2; continue
            if c == '"':
                state = "str"; out.append(c); i += 1; continue
            if c == "'":
                state = "chr"; out.append(c); i += 1; continue
            out.append(c); i += 1; continue
        if state == "line":
            if c == "\n":
                state = "code"; out.append(c)
            i += 1; continue
        if state == "block":
            if c == "*" and nxt == "/":
                state = "code"; i += 2; continue
            if c == "\n":
                out.append(c)      # 保留换行，行号不错位
            i += 1; continue
        # str / chr：原样照抄，只认转义与收尾引号
        if c == "\\":
            out.append(text[i:i + 2]); i += 2; continue
        if (state == "str" and c == '"') or (state == "chr" and c == "'"):
            state = "code"
        out.append(c); i += 1
    return "".join(out)


def brace_body(text: str, sig: str) -> str:
    """取 ``sig`` 之后第一个 ``{`` 到配对的 ``}``（含花括号）。"""
    i = text.index(sig)
    j = text.index("{", i)
    depth = 0
    for k in range(j, len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[j:k + 1]
    raise AssertionError(f"没找到 {sig} 的闭合花括号")


# ============================================================ A 效果清单
def group_b() -> None:
    print("\n[B] 服务端效果 ⊆ 固件认识的字符串（sync.c）")
    src = (ROOT / "firmware/components/elder/src/sync.c").read_text(
        encoding="utf-8", errors="replace")
    body = brace_body(strip_c_comments(src),
                      "static uint8_t light_effect_from_str(const char *s)")
    fw = set(re.findall(r'strcmp\(\s*s\s*,\s*"([a-z_]+)"\s*\)', body))
    check("固件映射表解析出 >= 6 个字符串（含已下线但保留的 blink）",
          len(fw) >= 6, str(sorted(fw)))
    for eff, _lab, _iv in LIGHT_EFFECTS:
        check(f"★ 固件认识 \"{eff}\"（否则用户换效果灯不变，且两端都不报错）",
              eff in fw, f"固件只认 {sorted(fw)}")
    # 反向不要求相等：blink 是**刻意**保留的（灰度/回滚时老服务端还会发）。
    # 但固件认识的字符串不能全是没人发的 —— 至少 5 种里要覆盖住。
    check("固件不认识的效果字符串为 0（服务端不发明固件不认识的词）",
          set(e for e, _l, _i in LIGHT_EFFECTS) - fw == set(),
          str(set(e for e, _l, _i in LIGHT_EFFECTS) - fw))


def group_e() -> None:
    print("\n[E] 固件「流水」支持固定色与随机色（rgb.c）")
    src = (ROOT / "firmware/components/elder/src/rgb.c").read_text(
        encoding="utf-8", errors="replace")
    code = strip_c_comments(src)
    i = code.index("case ELDER_FX_FLOW:")
    j = code.index("case ELDER_FX_RAINBOW:")
    block = code[i:j]
    check("★ 流水分支读 s->color（不读就等于固定色被忽略，选什么都是彩虹）",
          "s->color" in block, block[:160])
    check("★ 随机分支仍在（s->color == 0 时走 hsv2rgb 彩点）",
          "hsv2rgb" in block, block[:160])
    check("流水分支用 mod 做行波（固定色时靠亮度变化才看得出「在流」）",
          re.search(r"\bmod\s*=", block) is not None, block[:160])
    # 行波底不能是 0：全灭会被当成"灯带断了"，尤其这台设备是给老人看的。
    m = re.search(r"mod\s*=\s*(\d+)u?\s*\+", block)
    check("★ 行波有非零底（否则每颗灯都会周期性全灭，像故障）",
          bool(m) and int(m.group(1)) >= 20, m.group(0) if m else "没找到底值")


_FX = {
    "ELDER_FX_SOLID": "solid",
    "ELDER_FX_BREATH": "breath",
    "ELDER_FX_BLINK_FAST": "blink",
    "ELDER_FX_TWINKLE": "starlight",
    "ELDER_FX_FLOW": "flow",
    "ELDER_FX_RAINBOW": "rainbow",
    "ELDER_FX_CHASE": "chase",
    "ELDER_FX_METEOR": "meteor",
    "ELDER_RGB_EFFECT_OFF": "off",
}


def _resolve(tok: str, macros: dict[str, int]) -> int | None:
    tok = tok.strip()
    if tok in macros:
        return macros[tok]
    m = re.fullmatch(r"(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*", tok)
    return int(m.group(1), 0) if m else None


def parse_firmware_default() -> dict[str, dict]:
    """解析 rgb.c 的 ``k_default_cfg``，还原成服务端同形状的 7 条默认灯效。

    这是「兜底灯效两端必须一致」这条不变量的**唯一机器证据**。
    设备在**第一次心跳成功之前**只能按这张编译进二进制的表亮；服务端每次
    心跳又会下发 ``DEFAULT_LIGHTS``。两张表只要有一项不同，新设备就会在
    联网那一刻**自己变色** —— 用户看到的是"设备乱改灯"，而两端都不报错。
    """
    src = (ROOT / "firmware/components/elder/src/rgb.c").read_text(
        encoding="utf-8", errors="replace")
    code = strip_c_comments(src)
    macros: dict[str, int] = {}
    for m in re.finditer(r"^#define\s+(\w+)\s+(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\s*$",
                         code, re.M):
        macros[m.group(1)] = int(m.group(2), 0)
    body = brace_body(code, "static const elder_rgb_cfg_item_t k_default_cfg")
    out: dict[str, dict] = {}
    for m in re.finditer(r"\[ELDER_RGB_ST_(\w+)\]\s*=\s*\{([^}]*)\}", body):
        state = m.group(1).lower()
        fields = [f.strip() for f in m.group(2).split(",") if f.strip()]
        if len(fields) != 4:
            raise AssertionError(f"{state} 的初始化项不是 4 个字段：{fields}")
        fx_name, color_tok, level_tok, period_tok = fields
        color = _resolve(color_tok, macros)
        level = _resolve(level_tok, macros)
        period = _resolve(period_tok, macros)
        if color is None or level is None or period is None:
            raise AssertionError(f"{state} 有无法解析的字段：{fields}")
        out[state] = {
            "effect": _FX.get(fx_name, fx_name),
            # 固件 color==0 就是"随机"（TWINKLE/FLOW 分支），服务端用 #000000 表达
            "rgb": RANDOM_RGB if color == 0 else f"#{color:06X}",
            # level 是 0~255 感知亮度，服务端是 1~100 百分比；
            # 固件下发时按 b*255/100 反算，两边必须能往返。
            "brightness": round(level * 100 / 255),
            "interval_ms": period,
        }
    return out


def group_i() -> None:
    print("\n[I] 兜底灯效两端一致（固件 k_default_cfg vs 服务端 DEFAULT_LIGHTS）")
    fw = parse_firmware_default()
    check("解析出固件 7 个状态的默认灯效", len(fw) == 7, str(sorted(fw)))
    check("★ 状态键与服务端一致（少一个 = 那个状态联网前后会变色）",
          set(fw) == set(DEFAULT_LIGHTS), f"{sorted(fw)} vs {sorted(DEFAULT_LIGHTS)}")
    for key, _lab, _desc in LIGHT_STATES:
        f, s = fw.get(key, {}), DEFAULT_LIGHTS[key]
        check(f"★ {key}: 效果一致（固件 {f.get('effect')} / 服务端 {s['effect']}）",
              f.get("effect") == s["effect"], str(f))
        check(f"★ {key}: 颜色一致（固件 {f.get('rgb')} / 服务端 {s['rgb']}）",
              f.get("rgb") == s["rgb"], str(f))
        check(f"★ {key}: 亮度一致（固件 {f.get('brightness')}% / 服务端 {s['brightness']}%）",
              f.get("brightness") == s["brightness"], str(f))
        # period_ms=0 的（常亮类）固件根本不读，不参与比较。
        if f.get("interval_ms"):
            check(f"★ {key}: 间隔一致（固件 {f.get('interval_ms')} / 服务端 {s['interval_ms']}）",
                  f.get("interval_ms") == s["interval_ms"], str(f))
    # 出厂观感本身也要对：待机必须是"星光 + 随机色"，这是本产品的标志性灯效。
    n = DEFAULT_LIGHTS["neutral"]
    check("★ 待机兜底 = 星光 + 颜色随机（用户明确说这是重要效果）",
          n["effect"] == "starlight" and n["rgb"] == RANDOM_RGB, str(n))



def group_workflow() -> None:
    print("\n[W] 这个脚本必须在 CI 里真的被执行")
    wf = (ROOT / ".github" / "workflows" / "firmware-build.yml").read_text(encoding="utf-8")
    check("firmware-build.yml 里跑了 smoke_lights_fw.py",
          "tools/smoke_lights_fw.py" in wf, "写了不跑 = 没门禁")


def main() -> int:
    group_b()
    group_e()
    group_i()
    group_workflow()
    print("=" * 64)
    print(f"通过 {PASS} 项，失败 {FAIL} 项")
    if FAIL:
        print("失败断言：", FAILED)
        print("结论：**红**")
        return 1
    print("结论：**绿**")
    return 0


if __name__ == "__main__":
    sys.exit(main())
