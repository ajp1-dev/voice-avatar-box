#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AJP1 交叉实现验证（第③a+③b+③c Rekey 期）：Python 参考实现 vs C 核心层逐字节比对。

Python 侧调用协议仓 tools/verify_vectors.py 的函数与向量变量重新
生成帧字节（import 时其全部字面断言会先跑一遍，规范字节被改动
这里先红）；C 侧跑 test_ajp1_host --dump-vectors 输出 hex。
两边不一致即红——这是冻结时定的交叉实现验收（Python 生成帧由
ESP32 侧代码解、反之亦然的第一步：同输入同输出逐字节）。

用法：python3 tools/test_ajp1_host/cross_check.py [协议仓路径]
默认协议仓路径：~/workspace/aging-device-open-protocol，
可用环境变量 AJP1_PROTOCOL_REPO 覆盖。CI 里协议仓不在场时
本脚本不进 CI（CI 只跑 C 主机测试），本地/联调时跑。
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROTO = Path(os.environ.get(
    "AJP1_PROTOCOL_REPO",
    Path.home() / "workspace" / "aging-device-open-protocol"))


def load_reference():
    path = PROTO / "tools" / "verify_vectors.py"
    if not path.exists():
        print(f"协议仓向量工具不存在：{path}")
        print("设 AJP1_PROTOCOL_REPO 指向 aging-device-open-protocol 克隆")
        sys.exit(2)
    spec = importlib.util.spec_from_file_location("verify_vectors", path)
    mod = importlib.util.module_from_spec(spec)
    # import 执行全部向量断言；输出吞掉，失败会以 AssertionError 冒泡
    with contextlib.redirect_stdout(io.StringIO()):
        spec.loader.exec_module(mod)
    return mod


def python_frames(vv) -> dict[str, str]:
    """用参考实现的函数/变量重新生成，与 C dump 同名对齐。"""
    return {
        "V1_FRAME": vv.hx(vv.h1 + vv.ct1 + vv.tag1),
        "V1_KEY_UP": vv.hx(vv.k_up),
        "V2_FRAME": vv.V2_FRAME,
        "V3_FRAME": vv.hx(vv.b3_frame),
        "V5_FRAME": vv.hx(vv.oh + vv.oct_ + vv.otag),
        "V10_INNER": vv.hx(vv.inner10),
        "V10_FRAME": vv.hx(vv.f10),
        "V13_PRE_FRAME": vv.hx(vv.h13_pre + vv.ct13_pre + vv.tag13_pre),
        "V13_POST_FRAME": vv.hx(vv.h13_post + vv.ct13_post + vv.tag13_post),
        "V4_M3_FRAME": vv.hx(vv.m3_frame),
        "V4_M4_FRAME": vv.hx(vv.m4_frame),
        "V4_TRANSCRIPT_HASH": vv.hx(vv.TH),
        "V6_M1_FRAME": vv.hx(vv.m1b6_frame),
        "V6_M2_FRAME": vv.hx(vv.m2f6_frame),
        "V6_M3_FRAME": vv.hx(vv.m3f6),
        "V6_M4_FRAME": vv.hx(vv.m4f6),
        "V6_DEVICE_KEY": vv.hx(vv.DK6),
        "V6_K_SHARED": vv.hx(vv.S6),
        "V6_X": vv.hx(vv._uncomp(vv.r6["X"])),
        "V6_Y": vv.hx(vv._uncomp(vv.r6["Y"])),
        # Rekey §8.6：向量 7 正常 / 8 回复丢失自愈 /
        # 9 pending_cmd 捎带 / 11 冷启动重算
        "V7_REQ_CBOR": vv.hx(vv.rk_req_cbor),
        "V7_REP_CBOR": vv.hx(vv.rk_rep_cbor),
        "V7_REQ_FRAME": vv.hx(vv.rk_req_frame),
        "V7_REP_FRAME": vv.hx(vv.rk_rep_frame),
        "V8_ACK_FRAME": vv.hx(vv.f8),
        "V8_RESEND_FRAME": vv.hx(vv.f8r),
        "V9_FRAME": vv.hx(vv.f9),
        "V11_BUS_FRAME": vv.hx(vv.fhb),
        "V11_RESEND_FRAME": vv.hx(vv.f11),
        "V11_ACK_FRAME": vv.hx(vv.f11a),
    }


def c_frames() -> dict[str, str]:
    frames = {}
    for name in ("test_ajp1_host", "test_pair", "test_rekey_gw"):
        exe = HERE / name
        if not exe.exists():
            subprocess.run(["make", "-C", str(HERE), name],
                           check=True, capture_output=True)
        out = subprocess.run([str(exe), "--dump-vectors"],
                             check=True, capture_output=True,
                             text=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and all(c in "0123456789ABCDEF"
                                       for c in parts[1]):
                if parts[0] in frames and frames[parts[0]] != parts[1]:
                    raise SystemExit(
                        f"C 两二进制 dump 冲突：{parts[0]}")
                frames[parts[0]] = parts[1]
    return frames


def main() -> int:
    vv = load_reference()
    py = python_frames(vv)
    c = c_frames()
    failed = 0
    for name, expect in sorted(py.items()):
        got = c.get(name)
        if got == expect:
            print(f"  [OK] {name} ({len(expect) // 2}B) Python == C")
        else:
            failed += 1
            print(f"  [FAIL] {name}\n    Python: {expect}\n    C     : {got}")
    extra = set(c) - set(py)
    if extra:
        print(f"  C 侧多出未比对项：{sorted(extra)}")
    print("=" * 56)
    print(f"交叉验证：{len(py) - failed}/{len(py)} 逐字节一致")
    print("结论：**红**" if failed else "结论：**绿**")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
