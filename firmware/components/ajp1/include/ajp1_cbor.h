/*
 * AJP1 最小 CBOR 编解码（线级 v0.4 §8.1 确定性编码）。
 *
 * 只支持规范用到的类型：uint / negint / bytes / text / array /
 * map / bool / null。编码恒为确定性最短形式；解码严格拒绝：
 * 非最短形式、不定长、保留附加信息、浮点/标签/其他 simple 值、
 * 重复或非升序的 map 整数键、嵌套深度 >2、text 超过 32 字节、
 * 尾随字节。零动态分配：编码写调用方缓冲，解码填调用方节点池，
 * bytes/text 节点指向原输入缓冲（不拷贝，生命周期随输入）。
 */
#ifndef AJP1_CBOR_H
#define AJP1_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ajp1_frame.h" /* enum ajp1_err */

#ifdef __cplusplus
extern "C" {
#endif

#define AJP1_CBOR_MAX_DEPTH 2u   /* §8.1 最大嵌套深度 */
#define AJP1_CBOR_MAX_TEXT  32u  /* §8.1 字符串最长 32 字节 */

/* ---------------- 编码 ---------------- */
struct ajp1_cbor_writer {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    bool     err; /* 缓冲不足后置位，后续写全部变 no-op */
};

void ajp1_cbor_writer_init(struct ajp1_cbor_writer *w,
                           uint8_t *buf, size_t cap);
void ajp1_cbor_put_uint(struct ajp1_cbor_writer *w, uint64_t v);
void ajp1_cbor_put_int(struct ajp1_cbor_writer *w, int64_t v);
void ajp1_cbor_put_bytes(struct ajp1_cbor_writer *w,
                         const uint8_t *data, size_t len);
void ajp1_cbor_put_text(struct ajp1_cbor_writer *w,
                        const char *text, size_t len);
void ajp1_cbor_put_bool(struct ajp1_cbor_writer *w, bool v);
void ajp1_cbor_put_null(struct ajp1_cbor_writer *w);
void ajp1_cbor_put_array_hdr(struct ajp1_cbor_writer *w, size_t count);
void ajp1_cbor_put_map_hdr(struct ajp1_cbor_writer *w, size_t pairs);
/* 完成：成功返回写入字节数，失败（缓冲不足）返回 0。 */
size_t ajp1_cbor_writer_finish(const struct ajp1_cbor_writer *w);

/* ---------------- 解码 ---------------- */
enum ajp1_cbor_type {
    AJP1_CBOR_UINT,
    AJP1_CBOR_NEGINT, /* i 为实际负值 */
    AJP1_CBOR_BYTES,
    AJP1_CBOR_TEXT,
    AJP1_CBOR_ARRAY,  /* count = 元素数，子节点紧随其后（前序） */
    AJP1_CBOR_MAP,    /* count = 键值对数，子节点为 k,v,k,v... */
    AJP1_CBOR_BOOL,   /* i = 0/1 */
    AJP1_CBOR_NULL,
};

struct ajp1_cbor_node {
    uint8_t        type;  /* enum ajp1_cbor_type */
    int64_t        i;     /* UINT/NEGINT/BOOL 的值（UINT 超 int64 拒绝） */
    const uint8_t *bytes; /* BYTES/TEXT 指向输入缓冲 */
    uint32_t       len;   /* BYTES/TEXT 字节数 */
    uint32_t       count; /* ARRAY 元素数 / MAP 对数 */
};

/*
 * 解码一整份 CBOR 文档到节点池（前序排列，根在 nodes[0]）。
 * 成功返回 AJP1_OK 并写 *used_nodes；输入必须被完整消费。
 * 节点池不足返回 AJP1_ERR_ARG（调用方给太小，不是对方的错）。
 */
enum ajp1_err ajp1_cbor_decode(const uint8_t *buf, size_t len,
                               struct ajp1_cbor_node *nodes, size_t node_cap,
                               size_t *used_nodes);

/* 跳过以 idx 为根的子树，返回其后第一个节点下标。 */
size_t ajp1_cbor_skip(const struct ajp1_cbor_node *nodes, size_t idx);

/* 在 map 节点中按整数键查找，返回值节点下标，未找到返回 -1。 */
long ajp1_cbor_map_get(const struct ajp1_cbor_node *nodes, size_t map_idx,
                       int64_t key);

#ifdef __cplusplus
}
#endif
#endif /* AJP1_CBOR_H */
