#ifndef ASH_SMTP_H
#define ASH_SMTP_H

#include "ash_account.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *server;     /* "<IP>:<Port>" or "<host>:<Port>" (default port 25 if omitted) */
    const char *from;       /* Sender address (e.g. "noreply@ashdesk.local") */
    const char *user;       /* Optional AUTH PLAIN username */
    const char *pass;       /* Optional AUTH PLAIN password */
    uint32_t    timeout_ms; /* Connect/IO timeout per operation (0 => 5000 ms) */
} ash_smtp_cfg_t;

/* Sends a 6-digit verification email synchronously with strict timeout & header-injection guards.
 * Never acquires account mutexes. Returns true only when SMTP accepts DATA with 2xx. */
bool ash_smtp_send_otp(const ash_smtp_cfg_t *cfg,
                       const char *to_email,
                       ash_acc_otp_purpose_t purpose,
                       const char *code6);

#ifdef __cplusplus
}
#endif

#endif /* ASH_SMTP_H */
