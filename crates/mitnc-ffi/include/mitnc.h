#ifndef MITNC_H
#define MITNC_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct mitnc_header { const char *key; const char *value; } mitnc_header_t;
/* mode_flags: 0=enforce, 1=audit, 2=strict. Returns 0, 77, or -1 on error. */
int32_t mitnc_check_local(uint32_t mode_flags);
/* Caller provides valid readable strings, terminated within 8193 bytes.
 * headers_len<=128, payload_len<=1048576. Zero array/payload length allows NULL.
 * These functions cannot validate arbitrary non-null pointer ownership. */
int32_t mitnc_check_request(const char *peer_ip, const mitnc_header_t *headers,
    size_t headers_len, const uint8_t *payload, size_t payload_len, uint32_t mode_flags);
/* Thread-local borrowed result; do not free. Valid until next check or thread exit. */
const char *mitnc_last_decision_json(void);
#ifdef __cplusplus
}
#endif
#endif
