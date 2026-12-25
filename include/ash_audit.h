#ifndef ASH_AUDIT_H
#define ASH_AUDIT_H

#include "ash_common.h"

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    ash_mutex_t    mu;
    FILE          *fp;
    char           path[512];
    bool           fallback_stderr;
    bool           open_failed;
    bool           initialized;
    ash_atomic_u64 lines_written;
    ash_atomic_u64 write_errors;
} ash_audit_logger_t;

bool ash_audit_init(ash_audit_logger_t *log, const char *path);
bool ash_audit_reopen(ash_audit_logger_t *log);
void ash_audit_destroy(ash_audit_logger_t *log);

void ash_audit_mask_account(const char *account, char *out, size_t cap);
void ash_audit_mask_device(const char *device, char *out, size_t cap);

void ash_audit_log_auth_fail(ash_audit_logger_t *log,
                             const char *component,
                             const char *reason,
                             const char *ip,
                             const char *account,
                             const char *device);

void ash_audit_log_auth_fail_ep(ash_audit_logger_t *log,
                                const char *component,
                                const char *reason,
                                const ash_ep_t *ep,
                                const char *account,
                                const char *device);

#ifdef __cplusplus
}
#endif

#endif /* ASH_AUDIT_H */
