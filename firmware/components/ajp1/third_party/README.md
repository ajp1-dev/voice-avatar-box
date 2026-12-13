# AJP1 vendored 第三方密码库

第③b期引入。现只剩 Monocypher 一个库，**原样 vendored**（未改
任何一行上游源码），升级时整目录替换并重新跑主机交叉验证
（见文末）。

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

## P-256 不再 vendored（micro-ecc 已移除）

- 第③b期曾 vendored micro-ecc v2.1（tag `v2.1`，commit
  `180c3b8e318209d279a6b65d7fb907c1588fd9ee`，BSD-2-Clause）
  做 SPAKE2+ 的 P-256 群运算：经典版 v1.x 的 VLI API 没有
  点加法，v2.x 才有 `uECC_point_add`，但 v2.x 已不是单文件，
  vendored 源码约 1.9 MB（`comb_tables.inc` / `verify_tables.inc`
  为大头，绝大部分被 `#if` 守卫、不进固件，但仓库体积实打实）。
- **用户决定去掉这 1.9 MB**：P-256 改用 ESP-IDF 自带 mbedTLS
  的 ECP secp256r1（`mbedtls_ecp_mul` 标量乘、
  `mbedtls_ecp_muladd(1*P+1*Q)` 点加——mbedTLS 无公开
  `ecp_add`），实现见 `../port/esp32/ajp1_crypto_mbedtls.c`，
  接口语义（标量 mod n、无穷远拒绝、点校验）与主机 OpenSSL
  实现对齐。依赖 `CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED`
  （ESP-IDF Kconfig 默认 y；未启用时 port 层 fail-closed，
  打开 `CONFIG_ELDER_AJP1_ENABLE` 时编译期 `#error` 明示，
  覆盖写法见 elder Kconfig help）。
- 常量时间：mbedTLS ECP 非严格常时，传 `esp_fill_random`
  做库内盲化是可做到的上限，与 micro-ecc 通用 C 路径
  （Z 盲化、`uECC_CONSTANT_TIME=0`）同级，细节见 port 层注释。

## 主机交叉验证（2026-12-13，拉取当日）

拉取当日以本机 gcc 编译验证（micro-ecc 部分为历史记录，该库
已移除，见上节；P-256 接口语义现由主机 OpenSSL 实现 +
`tools/test_ajp1_host/` 向量测试持续验收，ESP32 侧 mbedTLS
实现待 CI 固件构建与真机配对验证）：

- P-256（历史，micro-ecc 封装）：G / 2G / 3G / 5G / 随机标量乘
  与纯 Python 独立实现逐字节一致；标量 0、n → 无穷远（失败）；
  1、n−1、n−2、n+1 边缘正确；G+(−G) → 无穷远；篡改点被拒绝。
- Ed25519：RFC 8032 测试向量 1 公钥/签名逐字节一致，
  `crypto_ed25519_check` 正/负例正确。
- X25519 备选路径：RFC 7748 向量（见 port 层注释）。

升级 Monocypher 后必须重跑同等验证，并核对许可证头仍在。
