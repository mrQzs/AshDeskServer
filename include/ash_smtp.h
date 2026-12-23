#ifndef ASH_SMTP_H
#define ASH_SMTP_H

#include "ash_account.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ASH_SMTP_TLS_AUTO     = 0, /* :465 -> SMTPS, :587 -> STARTTLS, other/25 -> NONE */
    ASH_SMTP_TLS_NONE     = 1, /* Plaintext SMTP */
    ASH_SMTP_TLS_STARTTLS = 2, /* Explicit STARTTLS upgrade (default port 587; fail-closed if absent) */
    ASH_SMTP_TLS_SMTPS    = 3  /* Implicit TLS from connect (default port 465) */
} ash_smtp_tls_t;

typedef struct {
    const char    *server;          /* "<host>:<Port>" or "<host>" (default port: 465 SMTPS, 587 STARTTLS, 25 AUTO/NONE) */
    const char    *from;            /* Sender address (e.g. "noreply@ashdesk.local") */
    const char    *user;            /* Optional AUTH PLAIN / AUTH LOGIN username */
    const char    *pass;            /* Optional AUTH PLAIN / AUTH LOGIN password */
    uint32_t       timeout_ms;      /* Connect/IO timeout per operation (0 => 5000 ms) */
    ash_smtp_tls_t tls_mode;        /* Default AUTO */
    bool           skip_tls_verify; /* Default false (strict CA + hostname check); true disables verification */
    const char    *ca_file;         /* Optional PEM CA bundle/root file for TLS verification */
} ash_smtp_cfg_t;

void ash_smtp_cfg_defaults(ash_smtp_cfg_t *cfg);

/* Resolves effective TLS mode (NONE / STARTTLS / SMTPS) and target port from cfg->server & cfg->tls_mode.
 * Returns ASH_SMTP_TLS_NONE on invalid input. */
ash_smtp_tls_t ash_smtp_resolve_mode(const ash_smtp_cfg_t *cfg, uint16_t *out_port);

/* Sends a 6-digit verification email synchronously with strict timeout, TLS, & header-injection guards.
 * Never acquires account mutexes. Returns true only when SMTP accepts DATA with 2xx. */
bool ash_smtp_send_otp(const ash_smtp_cfg_t *cfg,
                       const char *to_email,
                       ash_acc_otp_purpose_t purpose,
                       const char *code6);

#ifdef __cplusplus
}
#endif

#endif /* ASH_SMTP_H */
