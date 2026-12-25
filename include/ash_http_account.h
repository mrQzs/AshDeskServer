#ifndef ASH_HTTP_ACCOUNT_H
#define ASH_HTTP_ACCOUNT_H

#include "ash_account.h"
#include "ash_audit.h"
#include "ash_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ASH_HTTP_ACC_MAX_BODY_BYTES   65536u
#define ASH_HTTP_SYNC_MAX_BODY_BYTES  262144u

typedef struct {
    const char        *bind_ip;              /* Default "127.0.0.1" */
    uint16_t           port;                 /* 0 = disabled, 65535 = ephemeral auto port */
    ash_ep_t           trusted_proxy;        /* Optional proxy IP whose X-Forwarded-For / X-Real-IP is trusted */
    bool               trust_loopback_proxy; /* True in production (default); false forces direct peer IP on loopback */
    ash_account_svc_t *acc_svc;              /* Non-owning pointer; must outlive ash_http_account_t */
    const char        *terms_url;            /* Optional; defaults to "/terms" */
    const char        *privacy_url;          /* Optional; defaults to "/privacy" */
    uint32_t           request_deadline_ms;  /* Whole-request read deadline (headers + body); 0 = 30000 */
    ash_audit_logger_t *audit_log;           /* Optional non-owning structured auth-failure audit logger */
} ash_http_account_cfg_t;

typedef struct ash_http_account_s ash_http_account_t;

void ash_http_account_cfg_defaults(ash_http_account_cfg_t *cfg);

ash_http_account_t *ash_http_account_start(const ash_http_account_cfg_t *cfg);
void                ash_http_account_stop(ash_http_account_t *srv);
uint16_t            ash_http_account_port(const ash_http_account_t *srv);

/* Variable-length Base64 decoder (standard or URL-safe, optional '=' padding). */
bool ash_http_base64_decode(const char *str, uint8_t *out, size_t cap, size_t *out_len);

/* Resolves client IP ONLY when peer is trusted_proxy or loopback: the rightmost untrusted X-Forwarded-For hop (the
 * one the nearest proxy appended), else X-Real-IP, else the peer itself. */
void ash_http_account_resolve_client_ip(const ash_ep_t *peer,
                                        const ash_ep_t *trusted_proxy,
                                        bool trust_loopback,
                                        const char *xff,
                                        const char *xreal,
                                        char *out,
                                        size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* ASH_HTTP_ACCOUNT_H */
