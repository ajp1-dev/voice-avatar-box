# AJP1 核心层主机测试（第③a期）——向量逐字节 + 负例 + 重放/回绕判定。
#
# 核心层纯 C11 零平台依赖，主机侧加密原语用 OpenSSL 注入
# （port/host/ajp1_crypto_openssl.c）；ESP32 侧 mbedTLS+Monocypher+
# micro-ecc 实现③b 补，接口同一份 ajp1_crypto.h。
# CI：elder-host-test.yml 的 ajp1-host-test job（含防假绿组标题断言）。

CC ?= gcc
AJP1 := ../../firmware/components/ajp1
CFLAGS := -std=c11 -Wall -Wextra -Werror -O2 -I$(AJP1)/include
# OpenSSL 3 对 EC 低层 API 标 deprecated，主机 port 已知情使用
PORT_CFLAGS := $(CFLAGS) -Wno-deprecated-declarations

CORE_SRCS := $(AJP1)/src/ajp1_frame.c \
             $(AJP1)/src/ajp1_cbor.c \
             $(AJP1)/src/ajp1_keys.c \
             $(AJP1)/src/ajp1_replay.c \
             $(AJP1)/src/ajp1_crypto_util.c
PORT_SRCS := $(AJP1)/port/host/ajp1_crypto_openssl.c

all: test_ajp1_host
	./test_ajp1_host

test_ajp1_host: test_ajp1_host.c $(CORE_SRCS) $(PORT_SRCS)
	$(CC) $(PORT_CFLAGS) -o $@ $^ -lcrypto

clean:
	rm -f test_ajp1_host

.PHONY: all clean
