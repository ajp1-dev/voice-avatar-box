# AJP1 核心层主机测试（第③a期向量/负例 + 第③b期配对/注册表/网关）。
#
# 核心层纯 C11 零平台依赖，主机侧加密原语用 OpenSSL 注入
# （port/host/ajp1_crypto_openssl.c）；ESP32 侧 mbedTLS+Monocypher
# 实现在 port/esp32，接口同一份 ajp1_crypto.h。
# CI：elder-host-test.yml 的 ajp1-host-test job（含防假绿组标题断言）。
#
# 七个测试二进制各带 main：
#   test_ajp1_host            ③a 向量逐字节/负例/重放回绕
#   test_pair                 L2 SPAKE2+ 四步握手/退避/级别策略（V4/V6）
#   test_registry_gateway     注册表/双槽/网关分发/真握手接线
#   test_mqtt                 ③c MQTT 桥纯逻辑（翻译/队列/命令/节流）
#   test_pair_limit           全局未认证限速/资源上限/优先道
#   test_relay                §11 中继拆封封装（默认关门控）
#   test_crl                  §13 CRL 纯逻辑（向量12）
#   test_rekey_gw             §8.6 Rekey 网关状态机对跑（V7 dump）
#   test_rekey_dev            §8.6 Rekey 设备状态机（V8/V9/V11）
# cross_check.py 另行比对 C dump 与 Python 参考（verify_vectors.py）。

CC ?= gcc
AJP1 := ../../firmware/components/ajp1
CFLAGS := -std=c11 -Wall -Wextra -Werror -O2 -I$(AJP1)/include
# OpenSSL 3 对 EC 低层 API 标 deprecated，主机 port 已知情使用
PORT_CFLAGS := $(CFLAGS) -Wno-deprecated-declarations

CORE_SRCS := $(AJP1)/src/ajp1_frame.c \
             $(AJP1)/src/ajp1_cbor.c \
             $(AJP1)/src/ajp1_keys.c \
             $(AJP1)/src/ajp1_replay.c \
             $(AJP1)/src/ajp1_crypto_util.c \
             $(AJP1)/src/ajp1_pair.c \
             $(AJP1)/src/ajp1_pair_crypto.c \
             $(AJP1)/src/ajp1_pair_dev.c \
             $(AJP1)/src/ajp1_pair_backoff.c \
             $(AJP1)/src/ajp1_pair_ratelimit.c \
             $(AJP1)/src/ajp1_crl.c \
             $(AJP1)/src/ajp1_registry.c \
             $(AJP1)/src/ajp1_registry_ser.c \
             $(AJP1)/src/ajp1_dual_slot.c \
             $(AJP1)/src/ajp1_rekey.c \
             $(AJP1)/src/ajp1_rekey_dev.c \
             $(AJP1)/src/ajp1_rekey_dev_rx.c \
             $(AJP1)/src/ajp1_rekey_dev_cmd.c \
             $(AJP1)/src/ajp1_rekey_dev_ser.c \
             $(AJP1)/src/ajp1_gateway.c \
             $(AJP1)/src/ajp1_gateway_data.c \
             $(AJP1)/src/ajp1_gateway_cbor.c \
             $(AJP1)/src/ajp1_gateway_cmd.c \
             $(AJP1)/src/ajp1_gateway_rekey.c \
             $(AJP1)/src/ajp1_gateway_relay.c \
             $(AJP1)/src/ajp1_mqtt_json.c \
             $(AJP1)/src/ajp1_mqtt_cmd.c \
             $(AJP1)/src/ajp1_mqtt_queue.c \
             $(AJP1)/src/ajp1_mqtt_conn.c \
             $(AJP1)/src/ajp1_mqtt_dedup.c \
             $(AJP1)/src/ajp1_local_alarm.c
PORT_SRCS := $(AJP1)/port/host/ajp1_crypto_openssl.c

TESTS := test_ajp1_host test_pair test_registry_gateway test_mqtt \
         test_pair_limit test_relay test_crl test_rekey_gw \
         test_rekey_dev

all: $(TESTS)
	./test_ajp1_host
	./test_pair
	./test_registry_gateway
	./test_mqtt
	./test_pair_limit
	./test_relay
	./test_crl
	./test_rekey_gw
	./test_rekey_dev

test_ajp1_host: test_ajp1_host.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_pair: test_pair.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_registry_gateway: test_registry_gateway.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_mqtt: test_mqtt.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_pair_limit: test_pair_limit.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_relay: test_relay.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_crl: test_crl.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_rekey_gw: test_rekey_gw.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

test_rekey_dev: test_rekey_dev.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

clean:
	rm -f $(TESTS)

.PHONY: all clean
