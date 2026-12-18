# OTA 防回滚与镜像校验（评估表 #23）

## 现状核实（2026-12-18）

- 固件 `firmware/xiaozhi/main/ota.cc`：版本逐段严格大于才升级，但上游
  `firmware.force==1` 无条件置 `has_new_version_=true`，可装任意旧版。
- 后端（ajp1-backend）：`_firmware_section()` 只下发 `{version, url}`，
  全仓无下发 `force` 的路径（已核全部 OTA 响应构造处：已绑定/未绑定
  两条路径共用同一函数）。
- 镜像校验：`esp_ota_write` + `esp_ota_end`（整镜像校验和/哈希）+
  `MarkCurrentVersionValid` 防砖；无签名校验配置
  （`sdkconfig.defaults*` 无 Secure Boot / Flash Encryption /
  anti-rollback 配置；有 `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`
  防砖回滚与双 OTA 分区）。
- 通道：默认 OTA URL 为 https，esp-tls 挂 crt bundle 校验证书链+主机名
  （`main/net/esp/esp_ssl.cc`）；但固件下载 URL 与 NVS `ota_url` 此前
  可为 http 明文，无方案门。

## 已实现（代码层，未真机验证）

判定逻辑在 elder 组件 `elder_ota_guard.c/.h`（sync 上游不碰），
`ota.cc` 只薄调用（`elder-ota-anti-rollback` 标记，
`merge_to_xiaozhi.py --check` 守）。

1. **防降级水位**：NVS `elder_ota/hwm` 存已证明可启动的最高版本，
   只在 `MarkCurrentVersionValid`（当前版本启动并完成版本检查）时
   抬升，单调只升不降、重启不倒退。候选低于水位或低于当前版本
   一律拒；`force=1` 只允许同版本重装。手动 URL 升级（MCP）同门。
   与防砖回滚的区别：新镜像启动失败 bootloader 切回旧分区不受
   影响，水位不抬到失败版本，不锁死后续合法升级。
2. **镜像本体复核**：下载时校验 app desc magic、镜像版本过守卫、
   服务端路径下镜像版本必须等于宣称版本；`esp_ota_end` 整镜像
   校验失败不设启动分区；落盘后读回分区 app desc 复核版本一致
   才 `esp_ota_set_boot_partition`。
3. **通道**：OTA 检查与下载 URL 只许 https；明文 http 仅 Kconfig
   `ELDER_OTA_ALLOW_PLAINTEXT_HTTP`（默认关、日志明说）。
   开发降级覆盖 `ELDER_OTA_ALLOW_DOWNGRADE` 同样默认关。
4. 主机测试 `tools/test_elder_host` T23（19 条）：旧版拒、force
   旧版拒、水位不倒退、正常升级放行、同版本策略、畸形版本
   fail-closed、http 默认拒；变异（force 放行）4 条变红已验。

## 镜像签名（Secure Boot V2）——待作者决策，未启用

`esp_ota_end` 在启用 Secure Boot V2 后自动验签名块（RSA-3072 /
ECDSA P-256），签名不对拒绝设启动分区；bootloader 启动时亦验签。
本仓**不生成、不存放生产签名密钥**，启用前作者须决策：

| 决策项 | 选项与影响 |
|---|---|
| 密钥保管 | 自签密钥离线保管（硬件令牌/离线机）最稳；放 CI Secrets 方便但 CI 失陷=可签任意固件。密钥丢失=存量设备永远无法再 OTA 到新签名固件（只能物理重刷且 eFuse 已烧则重刷也须同钥签名） |
| eFuse 烧录 | 首次启动烧 `SECURE_BOOT_EN` + 公钥摘要，**不可逆**；烧错/丢钥设备变砖。须先在牺牲板上全流程演练（签名镜像 OTA、未签名镜像被拒、回滚分区行为） |
| 与 Flash Encryption 关系 | 两者独立但常同开：Secure Boot 防装未授权固件，Flash Encryption 防读 Flash 提取密钥（评估 #3）。同开时 NVS 需加密分区规划、烧录流程改加密烧录，维修/返厂流程受影响 |
| 防回滚 eFuse | `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` + app `secure_version` 是硬件级单调下限，比 NVS 水位强（擦 NVS 也降不回去），但 secure_version 每次抬升烧 eFuse 位、次数有限（32 位），只在安全修复版抬升 |

启用步骤（决策后，量产配置单独 sdkconfig，不进默认开发配置）：

1. 离线生成签名密钥（`espsecure.py generate_signing_key`），
   公钥摘要随 bootloader 烧入 eFuse（`CONFIG_SECURE_BOOT_V2_ENABLED=y`、
   `CONFIG_SECURE_BOOT_SIGNING_KEY` 指向离线保管路径，CI 只注入
   构建期、不入库）。
2. 构建签名 app 镜像，OTA 分发签名版；`esp_ota_end` 验签钩子
   已在位，无需改 ota.cc。
3. 牺牲板演练：正常 OTA、篡改镜像被拒、旧版签名镜像被水位拒、
   启动失败防砖切回；全过再量产烧 eFuse。
4. 如同开 Flash Encryption 与 anti-rollback eFuse，另出量产
   烧录/维修手册后再动。

## 未覆盖

- 真机未验：水位落盘、force 旧版真机拒绝、https 门对存量部署
  （若固件托管是 http，升级后 OTA 将被拒，须先迁 https 或开
  开发覆盖）均待真机/部署核对。
- NVS 水位可被物理擦除（恢复出厂）重置——硬件级防线靠上面的
  Secure Boot + anti-rollback eFuse，属作者决策项。
