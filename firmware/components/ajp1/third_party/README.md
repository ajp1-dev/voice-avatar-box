# AJP1 vendored 第三方密码库

第③b期引入。两个库都是**原样 vendored**（未改任何一行上游源码），
配置全部经 CMake 编译宏注入（见 `../CMakeLists.txt`），升级时整目录
替换并重新跑主机交叉验证（见文末）。

## Monocypher 4.0.3（Ed25519 / X25519 备选）

- 上游：https://github.com/LoupVaillant/Monocypher
- 版本：tag `4.0.3`（commit `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f`，
  2026-06-15 发布），2026-12-13 拉取。
- 文件（上游路径 → 本目录）：
  - `src/monocypher.c` / `src/monocypher.h` → `monocypher/`
  - `src/optional/monocypher-ed25519.c` / `.h` → `monocypher/`
    （4.x 把 Ed25519 拆到 optional，核心文件里没有 `crypto_ed25519_*`）
- 许可证：BSD-2-Clause OR CC0-1.0 双许可（任选其一），许可证头在
  每个文件顶部，`SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0`。
- 用途：`crypto_ed25519_key_pair/sign/check`（mbedTLS 无 Ed25519，
  线级 §3.5）；`crypto_x25519` 仅作 mbedTLS 未启用
  `MBEDTLS_ECP_DP_CURVE25519_ENABLED` 时的编译期备选路径。
- 语义注意：`crypto_ed25519_key_pair(secret64, pub, seed32)` 会
  **清零传入的 seed**，且 secret64 = seed‖pub。port 层每次传种子
  副本、用完清零 secret64，接口边界仍是 32B 种子（`ajp1_crypto.h`）。

## micro-ecc v2.1（P-256 群运算，SPAKE2+）

- 上游：https://github.com/kmackay/micro-ecc
- 版本：tag `v2.1`（commit `180c3b8e318209d279a6b65d7fb907c1588fd9ee`），
  2026-12-13 拉取。**不用 master**：master 是未发布状态；v2.1 是
  最新发布版。
- 文件（上游根目录 → `micro-ecc/`，共 11 个，缺一不可——新版
  micro-ecc 已不是单文件，`uECC.c` 无条件 include 多个 `.inc`）：
  `uECC.c`、`uECC.h`、`uECC_vli.h`、`types.h`、
  `platform-specific.inc`、`optimization-levels.inc`、`modinv.inc`、
  `curve-specific.inc`、`comb_tables.inc`、`verify_tables.inc`、
  `LICENSE.txt`。
  未拉取的 `asm_*.inc` / `sha*.inc` / `x25519.inc` / `ed25519.inc`
  等只在对应平台/功能开启时被 include，本配置（Xtensa 通用 C 路径、
  仅 secp256r1、ECDSA 关、压缩点关、SHA 关、X25519/Ed25519 关）
  不引用它们；若将来改配置宏导致缺文件，编译会直接报错，届时按
  上游同 tag 补拉并更新本表。
- 许可证：BSD-2-Clause（`LICENSE.txt`，各源文件头亦有声明）。
- 体积警告：vendored 源码约 1.87 MB（`comb_tables.inc` 973 KB、
  `verify_tables.inc` 343 KB 为大头，内容按曲线/优化等级 `#if`
  守卫，本配置下绝大部分不进固件）。这是与设计稿"单文件级依赖"
  预期的偏差，原因是：经典版 v1.x 的 VLI API 只有
  `uECC_point_mult`、**没有点加法**，SPAKE2+ 需要任意点加
  （`ajp1_p256_add`）；v2.x 的 `uECC_vli.h` 在
  `uECC_ENABLE_VLI_API=1` 时正式声明 `uECC_point_add` /
  `uECC_point_mult` / `uECC_valid_point`。取舍记录见第③b期报告。
- 配置（CMake 注入，port 层与 `uECC.c` 必须一致）：
  `uECC_ENABLE_VLI_API=1`、仅 `secp256r1`（160/192/224/256k1 关）、
  `uECC_SUPPORTS_ECDSA=0`、`uECC_SUPPORT_COMPRESSED_POINT=0`。
  优化等级用上游默认 2；通用 C 路径下 `uECC_MULT_WINDOW=0`
  （Co-Z Montgomery ladder），边缘标量 1 / n−2 / n−1 不被 ladder
  支持，port 层显式处理（见 `port/esp32/ajp1_crypto_mbedtls.c`）。
- RNG：`uECC_CONSTANT_TIME` 用默认 0，上游要求必须经
  `uECC_set_rng()` 提供 RNG 做 Z 盲化、否则秘密运算 fail-closed
  返回全零。port 层在初始化时注入 `esp_fill_random` 适配器。

## 主机交叉验证（2026-12-13，拉取当日）

本机 gcc 以固件同配置（另加 `-DuECC_PLATFORM=0 -DuECC_WORD_SIZE=4`
模拟 Xtensa 通用 C 路径）编译两库 + 镜像 port 层 P-256 封装逻辑
的测试程序，结果：

- P-256：G / 2G / 3G / 5G / 随机标量乘与纯 Python 独立实现逐字节
  一致；标量 0、n → 无穷远（失败）；1、n−1、n−2、n+1 边缘正确；
  G+(−G) → 无穷远；篡改点被 `uECC_valid_point` 拒绝。
- Ed25519：RFC 8032 测试向量 1 公钥/签名逐字节一致，
  `crypto_ed25519_check` 正/负例正确。
- X25519 备选路径：RFC 7748 向量（见 port 层注释）。

升级任一库后必须重跑同等验证，并核对许可证头仍在。
