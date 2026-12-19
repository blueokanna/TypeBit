#ifndef TYPEBIT_H
#define TYPEBIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TypeBitEngine TypeBitEngine;

enum {
    FFI_OK = 0,
    FFI_ERR = -1,
    FFI_WOULD_BLOCK = -2,
    FFI_NOT_FOUND = -3,
    FFI_INVALID = -4,
    FFI_BUFFER_TOO_SMALL = -5
};

/* ip4 points to four octets in network order. Ports use host byte order.
 * Callback buffers and UTF-8 strings are valid only during the call. */
typedef struct HostCbs {
    void *ctx;
    uint64_t (*now_ms)(void *ctx);
    void (*fill_random)(void *ctx, uint8_t *buf, size_t len);
    void (*log)(void *ctx, int level, const char *message);
    int (*http_get)(void *ctx, const char *url, uint64_t timeout_ms,
                    uint8_t *out, size_t cap, size_t *written);
    int (*tcp_connect)(void *ctx, const uint8_t *ip4, uint16_t port, uint32_t *out_id);
    int (*tcp_connect_done)(void *ctx, uint32_t id);
    int (*tcp_send)(void *ctx, uint32_t id, const uint8_t *data, size_t len, size_t *sent);
    int (*tcp_recv)(void *ctx, uint32_t id, uint8_t *buf, size_t cap, size_t *got);
    void (*tcp_close)(void *ctx, uint32_t id);
    int (*udp_open)(void *ctx, uint16_t port);
    int (*udp_send)(void *ctx, const uint8_t *ip4, uint16_t port, const uint8_t *data, size_t len);
    int (*udp_recv)(void *ctx, uint8_t *buf, size_t cap, uint8_t *ip4, uint16_t *port, size_t *got);
    /* Return a nonnegative disk handle on success, a negative error on failure. */
    int (*disk_open)(void *ctx, const char *path);
    int (*disk_read)(void *ctx, uint32_t id, uint64_t off, uint8_t *buf, size_t cap, size_t *got);
    int (*disk_write)(void *ctx, uint32_t id, uint64_t off, const uint8_t *data, size_t len);
    int (*disk_prealloc)(void *ctx, uint32_t id, uint64_t size);
    int (*disk_flush)(void *ctx, uint32_t id);
    void (*disk_close)(void *ctx, uint32_t id);
    /* Optional. Use NULL when DNS resolution is unavailable. */
    int (*resolve_host)(void *ctx, const char *host, uint16_t port, uint8_t *ip4, uint16_t *out_port);
} HostCbs;

/* The engine copies the table. Keep ctx and the callbacks valid until free.
 * Serialize calls on each handle. Callbacks must not re-enter the engine. */
TypeBitEngine *typebit_engine_new(const HostCbs *cbs, uint16_t listen_port,
                                 uint64_t cache_bytes, int dht_enabled);
void typebit_engine_free(TypeBitEngine *engine);

/* Pass a writable 32-byte buffer and length pointer, or NULL for both.
 * The returned hash length is 20 bytes for v1 and 32 for v2. */
int typebit_engine_add_torrent(TypeBitEngine *engine, const uint8_t *data, size_t len,
                               const char *save_dir, uint8_t *out_hash, size_t *out_hash_len);
int typebit_engine_add_magnet(TypeBitEngine *engine, const char *uri, const char *save_dir,
                              uint8_t *out_hash, size_t *out_hash_len);
int typebit_engine_start(TypeBitEngine *engine, const uint8_t *hash, size_t hash_len);
int typebit_engine_pause(TypeBitEngine *engine, const uint8_t *hash, size_t hash_len);
/* Returns FFI_NOT_FOUND for an unknown hash and FFI_ERR for a failed session. */
int typebit_engine_resume(TypeBitEngine *engine, const uint8_t *hash, size_t hash_len);
int typebit_engine_remove(TypeBitEngine *engine, const uint8_t *hash, size_t hash_len);
int typebit_engine_progress(TypeBitEngine *engine, const uint8_t *hash, size_t hash_len, double *out);
int typebit_engine_tick(TypeBitEngine *engine);
/* Returns the encoded byte count, 0 if empty, or a negative error.
 * FFI_BUFFER_TOO_SMALL leaves the event queued and the output untouched. */
int typebit_engine_take_event(TypeBitEngine *engine, uint8_t *out, size_t out_cap);

#ifdef __cplusplus
}
#endif
#endif
