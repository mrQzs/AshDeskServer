#include "ash_audit.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#endif

static FILE *audit_open_append(const char *path) {
    if ((path == NULL) || (path[0] == '\0')) return NULL;
#ifdef _WIN32
    HANDLE h = CreateFileA(path,
                           FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL,
                           OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL,
                           NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    int fd = _open_osfhandle((intptr_t)h, _O_WRONLY | _O_APPEND);
    if (fd < 0) {
        CloseHandle(h);
        return NULL;
    }
    FILE *fp = _fdopen(fd, "ab");
    if (fp == NULL) {
        _close(fd);
        return NULL;
    }
    return fp;
#else
    int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags, 0640);
    if (fd < 0) return NULL;
    FILE *fp = fdopen(fd, "ab");
    if (fp == NULL) {
        close(fd);
        return NULL;
    }
    return fp;
#endif
}

static bool is_stderr_target(const char *path) {
    return (path == NULL) || (path[0] == '\0') ||
           (strcmp(path, "-") == 0) || (strcmp(path, "stderr") == 0);
}

static void sanitize_token(const char *in, char *out, size_t cap, const char *fallback) {
    if ((out == NULL) || (cap == 0u)) return;
    if (in == NULL) {
        snprintf(out, cap, "%s", (fallback != NULL) ? fallback : "-");
        return;
    }
    size_t j = 0u;
    for (size_t i = 0u; (in[i] != '\0') && ((j + 1u) < cap); ++i) {
        uint8_t c = (uint8_t)in[i];
        if ((c <= 0x20u) || (c >= 0x7Fu) || (c == (uint8_t)'=') ||
            (c == (uint8_t)'\\') || (c == (uint8_t)'"')) {
            continue;
        }
        out[j++] = (char)c;
    }
    out[j] = '\0';
    if (j == 0u) {
        snprintf(out, cap, "%s", (fallback != NULL) ? fallback : "-");
    }
}

static void mask_short_token(const char *clean, size_t len, char *out, size_t cap) {
    if (len == 0u) {
        snprintf(out, cap, "-");
    } else if (len <= 2u) {
        snprintf(out, cap, "***");
    } else if (len <= 5u) {
        snprintf(out, cap, "%c***", clean[0]);
    } else {
        snprintf(out, cap, "%c%c***%c%c", clean[0], clean[1], clean[len - 2u], clean[len - 1u]);
    }
}

bool ash_audit_init(ash_audit_logger_t *log, const char *path) {
    if (log == NULL) return false;
    memset(log, 0, sizeof(*log));
    ash_mutex_init(&log->mu);
    ash_atomic_init(&log->lines_written, 0ULL);
    ash_atomic_init(&log->write_errors, 0ULL);
    log->initialized = true;

    if (is_stderr_target(path)) {
        log->fallback_stderr = true;
        log->fp              = NULL;
        return true;
    }

    size_t plen = strlen(path);
    if (plen >= sizeof(log->path)) {
        log->open_failed     = true;
        log->fallback_stderr = true;
        fprintf(stderr, "ash_audit: path too long, falling back to stderr\n");
        return false;
    }
    memcpy(log->path, path, plen + 1u);

    log->fp = audit_open_append(log->path);
    if (log->fp == NULL) {
        log->open_failed     = true;
        log->fallback_stderr = true;
        fprintf(stderr, "ash_audit: failed to open '%s', falling back to stderr\n", log->path);
        return false;
    }

    log->fallback_stderr = false;
    log->open_failed     = false;
    return true;
}

bool ash_audit_reopen(ash_audit_logger_t *log) {
    if ((log == NULL) || !log->initialized) return false;

    ash_mutex_lock(&log->mu);
    if (log->path[0] == '\0') {
        bool ok = !log->open_failed && log->fallback_stderr;
        ash_mutex_unlock(&log->mu);
        return ok;
    }

    if (log->fp != NULL) {
        (void)fflush(log->fp);
        (void)fclose(log->fp);
        log->fp = NULL;
    }

    log->fp = audit_open_append(log->path);
    if (log->fp == NULL) {
        log->open_failed     = true;
        log->fallback_stderr = true;
        ash_mutex_unlock(&log->mu);
        return false;
    }

    log->open_failed     = false;
    log->fallback_stderr = false;
    ash_mutex_unlock(&log->mu);
    return true;
}

void ash_audit_destroy(ash_audit_logger_t *log) {
    if ((log == NULL) || !log->initialized) return;

    ash_mutex_lock(&log->mu);
    if (log->fp != NULL) {
        (void)fflush(log->fp);
        (void)fclose(log->fp);
        log->fp = NULL;
    }
    log->initialized = false;
    ash_mutex_unlock(&log->mu);

    ash_mutex_destroy(&log->mu);
}

void ash_audit_mask_account(const char *account, char *out, size_t cap) {
    if ((out == NULL) || (cap == 0u)) return;
    if ((account == NULL) || (account[0] == '\0')) {
        snprintf(out, cap, "-");
        return;
    }

    char clean[256];
    sanitize_token(account, clean, sizeof(clean), "");
    size_t len = strlen(clean);
    if (len == 0u) {
        snprintf(out, cap, "-");
        return;
    }

    const char *at = strchr(clean, '@');
    if ((at != NULL) && (at > clean) && (at[1] != '\0')) {
        size_t local_len = (size_t)(at - clean);
        const char *domain = at + 1;
        if (local_len == 1u) {
            snprintf(out, cap, "*@%s", domain);
        } else if (local_len == 2u) {
            snprintf(out, cap, "%c*@%s", clean[0], domain);
        } else {
            snprintf(out, cap, "%c***%c@%s", clean[0], clean[local_len - 1u], domain);
        }
        return;
    }

    mask_short_token(clean, len, out, cap);
}

void ash_audit_mask_device(const char *device, char *out, size_t cap) {
    if ((out == NULL) || (cap == 0u)) return;
    if ((device == NULL) || (device[0] == '\0')) {
        snprintf(out, cap, "-");
        return;
    }

    char clean[128];
    sanitize_token(device, clean, sizeof(clean), "");
    size_t len = strlen(clean);
    mask_short_token(clean, len, out, cap);
}

static void format_utc_iso8601(uint64_t wall_ms, char out[32]) {
    time_t sec = (time_t)(wall_ms / 1000ULL);
    unsigned ms = (unsigned)(wall_ms % 1000ULL);
    struct tm tm_utc;
    memset(&tm_utc, 0, sizeof(tm_utc));
    bool ok = false;
#ifdef _WIN32
    ok = (gmtime_s(&tm_utc, &sec) == 0);
#else
    ok = (gmtime_r(&sec, &tm_utc) != NULL);
#endif
    if (!ok) {
        snprintf(out, 32u, "1970-01-01T00:00:00.000Z");
        return;
    }
    snprintf(out, 32u, "%04d-%02d-%02dT%02d:%02d:%02d.%03uZ",
             tm_utc.tm_year + 1900,
             tm_utc.tm_mon + 1,
             tm_utc.tm_mday,
             tm_utc.tm_hour,
             tm_utc.tm_min,
             tm_utc.tm_sec,
             ms);
}

void ash_audit_log_auth_fail(ash_audit_logger_t *log,
                             const char *component,
                             const char *reason,
                             const char *ip,
                             const char *account,
                             const char *device) {
    if ((log == NULL) || !log->initialized) return;

    char ts[32];
    char comp_s[32];
    char reason_s[64];
    char ip_s[64];
    char acct_m[256];
    char dev_m[128];

    format_utc_iso8601(ash_wall_ms(), ts);
    sanitize_token(component, comp_s, sizeof(comp_s), "unknown");
    sanitize_token(reason, reason_s, sizeof(reason_s), "auth_failed");
    sanitize_token(ip, ip_s, sizeof(ip_s), "0.0.0.0");
    ash_audit_mask_account(account, acct_m, sizeof(acct_m));
    ash_audit_mask_device(device, dev_m, sizeof(dev_m));

    char line[768];
    int n = snprintf(line, sizeof(line),
                     "%s AUTH_FAIL component=%s reason=%s ip=%s account=%s device=%s\n",
                     ts, comp_s, reason_s, ip_s, acct_m, dev_m);
    if (n <= 0) return;
    size_t len = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1u);
    if (line[len - 1u] != '\n') {
        line[len - 1u] = '\n';
    }

    ash_mutex_lock(&log->mu);
    if (!log->initialized) {
        ash_mutex_unlock(&log->mu);
        return;
    }
    FILE *out = (log->fallback_stderr || (log->fp == NULL)) ? stderr : log->fp;
    size_t wr = fwrite(line, 1u, len, out);
    int fl = fflush(out);
    if ((wr != len) || (fl != 0)) {
        (void)ash_atomic_inc(&log->write_errors);
        if (out != stderr) {
            (void)fwrite(line, 1u, len, stderr);
            (void)fflush(stderr);
        }
    } else {
        (void)ash_atomic_inc(&log->lines_written);
    }
    ash_mutex_unlock(&log->mu);
}

void ash_audit_log_auth_fail_ep(ash_audit_logger_t *log,
                                const char *component,
                                const char *reason,
                                const ash_ep_t *ep,
                                const char *account,
                                const char *device) {
    char ip_buf[64] = "0.0.0.0";
    if ((ep != NULL) && ((ep->fam == 4u) || (ep->fam == 6u))) {
        char tmp[64] = "0.0.0.0";
        if (inet_ntop((ep->fam == 4u) ? AF_INET : AF_INET6, ep->ip, tmp, (socklen_t)sizeof(tmp)) != NULL) {
            snprintf(ip_buf, sizeof(ip_buf), "%s", tmp);
        }
    }
    ash_audit_log_auth_fail(log, component, reason, ip_buf, account, device);
}
