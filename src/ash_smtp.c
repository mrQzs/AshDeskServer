#include "ash_smtp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#define SMTP_DEF_TIMEOUT_MS 5000u

static bool is_safe_header_str(const char *s, size_t max_len) {
    if ((s == NULL) || (s[0] == '\0')) return false;
    size_t len = 0u;
    while (s[len] != '\0') {
        uint8_t c = (uint8_t)s[len];
        if ((c < 0x20u) || (c == 0x7Fu) || (c == '<') || (c == '>')) return false;
        ++len;
        if (len > max_len) return false;
    }
    return true;
}

static bool is_valid_code6(const char *s) {
    if ((s == NULL) || (strlen(s) != ASH_ACC_OTP_LEN)) return false;
    for (size_t i = 0u; i < ASH_ACC_OTP_LEN; ++i) {
        if ((s[i] < '0') || (s[i] > '9')) return false;
    }
    return true;
}

static bool set_sock_blocking(ash_sock_t s, bool blocking) {
#ifdef _WIN32
    u_long mode = blocking ? 0UL : 1UL;
    return ioctlsocket(s, (long)FIONBIO, &mode) == 0;
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    int next = blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK);
    return fcntl(s, F_SETFL, next) == 0;
#endif
}

static void set_sock_timeouts(ash_sock_t s, uint32_t timeout_ms) {
#ifdef _WIN32
    DWORD tv = (DWORD)timeout_ms;
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, (int)sizeof(tv));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, (int)sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec  = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
#endif
}

static bool wait_connect(ash_sock_t s, uint32_t timeout_ms) {
#ifdef _WIN32
    WSAPOLLFD pfd;
    pfd.fd      = s;
    pfd.events  = POLLOUT;
    pfd.revents = 0;
    int rc = WSAPoll(&pfd, 1u, (int)timeout_ms);
    if ((rc <= 0) || ((pfd.revents & (POLLERR | POLLHUP)) != 0)) return false;
#else
    struct pollfd pfd;
    pfd.fd      = s;
    pfd.events  = POLLOUT;
    pfd.revents = 0;
    int rc = poll(&pfd, 1u, (int)timeout_ms);
    if ((rc <= 0) || ((pfd.revents & (POLLERR | POLLHUP)) != 0)) return false;
#endif
    int so_err = 0;
    socklen_t slen = (socklen_t)sizeof(so_err);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) != 0) return false;
    return so_err == 0;
}

static ash_sock_t smtp_connect(const char *server, uint32_t timeout_ms) {
    ash_ep_t ep;
    if (ash_ep_parse(server, 25u, &ep)) {
        struct sockaddr_in6 sa6;
        socklen_t salen = ash_ep_to_sockaddr6(&ep, &sa6);
        if (salen == 0) return ASH_INVALID_SOCK;
        int fam = AF_INET6;
        const struct sockaddr *sa = (const struct sockaddr *)&sa6;
        struct sockaddr_in sa4;
        if (ep.fam == 4u) {
            memset(&sa4, 0, sizeof(sa4));
            sa4.sin_family = AF_INET;
            sa4.sin_port   = htons(ep.port);
            memcpy(&sa4.sin_addr, ep.ip, 4u);
            fam   = AF_INET;
            sa    = (const struct sockaddr *)&sa4;
            salen = (socklen_t)sizeof(sa4);
        }
        ash_sock_t s = socket(fam, SOCK_STREAM, 0);
        if (s == ASH_INVALID_SOCK) return ASH_INVALID_SOCK;
        (void)set_sock_blocking(s, false);
        int rc = connect(s, sa, salen);
        if (rc != 0) {
#ifdef _WIN32
            int err = WSAGetLastError();
            if ((err != WSAEWOULDBLOCK) && (err != WSAEINPROGRESS)) {
                ash_sock_close(s);
                return ASH_INVALID_SOCK;
            }
#else
            if (errno != EINPROGRESS) {
                ash_sock_close(s);
                return ASH_INVALID_SOCK;
            }
#endif
            if (!wait_connect(s, timeout_ms)) {
                ash_sock_close(s);
                return ASH_INVALID_SOCK;
            }
        }
        (void)set_sock_blocking(s, true);
        set_sock_timeouts(s, timeout_ms);
        return s;
    }

    char host[256];
    char port_str[16] = "25";
    const char *colon = strrchr(server, ':');
    if (colon != NULL) {
        size_t hlen = (size_t)(colon - server);
        if ((hlen == 0u) || (hlen >= sizeof(host)) || (strlen(colon + 1) >= sizeof(port_str))) {
            return ASH_INVALID_SOCK;
        }
        memcpy(host, server, hlen);
        host[hlen] = '\0';
        snprintf(port_str, sizeof(port_str), "%s", colon + 1);
    } else {
        if (strlen(server) >= sizeof(host)) return ASH_INVALID_SOCK;
        snprintf(host, sizeof(host), "%s", server);
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0) return ASH_INVALID_SOCK;

    ash_sock_t sock = ASH_INVALID_SOCK;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        ash_sock_t s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == ASH_INVALID_SOCK) continue;
        (void)set_sock_blocking(s, false);
        int rc = connect(s, it->ai_addr, (socklen_t)it->ai_addrlen);
        bool connected = (rc == 0);
        if (!connected) {
#ifdef _WIN32
            int err = WSAGetLastError();
            if ((err == WSAEWOULDBLOCK) || (err == WSAEINPROGRESS)) {
                connected = wait_connect(s, timeout_ms);
            }
#else
            if (errno == EINPROGRESS) {
                connected = wait_connect(s, timeout_ms);
            }
#endif
        }
        if (connected) {
            (void)set_sock_blocking(s, true);
            set_sock_timeouts(s, timeout_ms);
            sock = s;
            break;
        }
        ash_sock_close(s);
    }
    freeaddrinfo(res);
    return sock;
}

static bool smtp_send_all(ash_sock_t s, const char *data, size_t len) {
    size_t off = 0u;
    while (off < len) {
        size_t rem = len - off;
        if (rem > 65536u) rem = 65536u;
#ifdef _WIN32
        int wr = send(s, data + off, (int)rem, 0);
#else
        ssize_t wr = send(s, data + off, rem, 0);
#endif
        if (wr <= 0) {
#ifndef _WIN32
            if ((wr < 0) && (errno == EINTR)) continue;
#endif
            return false;
        }
        off += (size_t)wr;
    }
    return true;
}

static bool smtp_read_reply(ash_sock_t s, int *out_code) {
    char line[512];
    size_t lpos = 0u;
    size_t total_bytes = 0u;
    uint32_t lines = 0u;

    for (;;) {
        char ch = 0;
#ifdef _WIN32
        int rd = recv(s, &ch, 1, 0);
#else
        ssize_t rd = recv(s, &ch, 1u, 0);
#endif
        if (rd <= 0) {
#ifndef _WIN32
            if ((rd < 0) && (errno == EINTR)) continue;
#endif
            return false;
        }
        total_bytes++;
        if (total_bytes > 32768u) return false;
        if (ch == '\r') continue;
        if (ch == '\n') {
            line[lpos] = '\0';
            if ((lpos >= 3u) &&
                (line[0] >= '0') && (line[0] <= '9') &&
                (line[1] >= '0') && (line[1] <= '9') &&
                (line[2] >= '0') && (line[2] <= '9')) {
                int code = ((line[0] - '0') * 100) + ((line[1] - '0') * 10) + (line[2] - '0');
                if ((lpos == 3u) || (line[3] == ' ')) {
                    *out_code = code;
                    return true;
                }
                /* Continuation line (e.g. "250-PIPELINING") */
                lpos = 0u;
                lines++;
                if (lines > 64u) return false;
                continue;
            }
            return false;
        }
        if (lpos + 1u < sizeof(line)) {
            line[lpos++] = ch;
        }
    }
}

static bool smtp_cmd_expect(ash_sock_t s, const char *cmd, int expected_code) {
    if ((cmd != NULL) && !smtp_send_all(s, cmd, strlen(cmd))) return false;
    int code = 0;
    if (!smtp_read_reply(s, &code)) return false;
    return code == expected_code;
}

bool ash_smtp_send_otp(const ash_smtp_cfg_t *cfg,
                       const char *to_email,
                       ash_acc_otp_purpose_t purpose,
                       const char *code6) {
    if ((cfg == NULL) || (cfg->server == NULL) || (cfg->server[0] == '\0') ||
        !is_safe_header_str(cfg->from, 254u) ||
        !is_safe_header_str(to_email, 254u) ||
        !is_valid_code6(code6)) {
        return false;
    }

    uint32_t timeout_ms = (cfg->timeout_ms != 0u) ? cfg->timeout_ms : SMTP_DEF_TIMEOUT_MS;
    ash_sock_t s = smtp_connect(cfg->server, timeout_ms);
    if (s == ASH_INVALID_SOCK) return false;

    bool ok = false;
    int code = 0;
    if (!smtp_read_reply(s, &code) || (code != 220)) goto cleanup;

    if (!smtp_send_all(s, "EHLO ashdesk.local\r\n", 20u) || !smtp_read_reply(s, &code)) goto cleanup;
    if ((code == 500) || (code == 502)) {
        if (!smtp_cmd_expect(s, "HELO ashdesk.local\r\n", 250)) goto cleanup;
    } else if (code != 250) {
        goto cleanup;
    }

    bool has_user = (cfg->user != NULL) && (cfg->user[0] != '\0');
    bool has_pass = (cfg->pass != NULL) && (cfg->pass[0] != '\0');
    if (has_user || has_pass) {
        if (!has_user || !has_pass) goto cleanup;
        size_t ulen = strlen(cfg->user);
        size_t plen = strlen(cfg->pass);
        if ((ulen > 128u) || (plen > 128u)) goto cleanup;
        uint8_t plain[280];
        plain[0] = 0u;
        memcpy(plain + 1u, cfg->user, ulen);
        plain[1u + ulen] = 0u;
        memcpy(plain + 2u + ulen, cfg->pass, plen);
        size_t raw_len = 2u + ulen + plen;
        char b64[512];
        size_t b64_len = ash_base64_encode(plain, raw_len, true, b64, sizeof(b64));
        ash_secure_zero(plain, raw_len);
        if (b64_len == 0u) goto cleanup;

        char auth_cmd[540];
        int n = snprintf(auth_cmd, sizeof(auth_cmd), "AUTH PLAIN %s\r\n", b64);
        ash_secure_zero(b64, sizeof(b64));
        if ((n <= 0) || ((size_t)n >= sizeof(auth_cmd))) goto cleanup;
        bool auth_ok = smtp_cmd_expect(s, auth_cmd, 235);
        ash_secure_zero(auth_cmd, sizeof(auth_cmd));
        if (!auth_ok) goto cleanup;
    }

    char mail_cmd[320];
    int mn = snprintf(mail_cmd, sizeof(mail_cmd), "MAIL FROM:<%s>\r\n", cfg->from);
    if ((mn <= 0) || ((size_t)mn >= sizeof(mail_cmd)) || !smtp_cmd_expect(s, mail_cmd, 250)) goto cleanup;

    char rcpt_cmd[320];
    int rn = snprintf(rcpt_cmd, sizeof(rcpt_cmd), "RCPT TO:<%s>\r\n", to_email);
    if ((rn <= 0) || ((size_t)rn >= sizeof(rcpt_cmd))) goto cleanup;
    if (!smtp_send_all(s, rcpt_cmd, (size_t)rn) || !smtp_read_reply(s, &code)) goto cleanup;
    if ((code != 250) && (code != 251)) goto cleanup;

    if (!smtp_cmd_expect(s, "DATA\r\n", 354)) goto cleanup;

    const char *action_cn = (purpose == ASH_ACC_PURPOSE_RESET_PASSWORD)
                          ? "\xe9\x87\x8d\xe7\xbd\xae\xe5\xaf\x86\xe7\xa0\x81"
                          : "\xe6\xb3\xa8\xe5\x86\x8c\xe8\xb4\xa6\xe5\x8f\xb7";
    const char *action_en = (purpose == ASH_ACC_PURPOSE_RESET_PASSWORD)
                          ? "password reset"
                          : "account registration";
    char data_buf[1400];
    int dn = snprintf(data_buf, sizeof(data_buf),
        "From: <%s>\r\n"
        "To: <%s>\r\n"
        "Subject: AshDesk Verification Code: %s\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "AshDesk \xe9\xaa\x8c\xe8\xaf\x81\xe7\xa0\x81 / Verification Code (%s / %s):\r\n"
        "\r\n"
        "%s\r\n"
        "\r\n"
        "10 \xe5\x88\x86\xe9\x92\x9f\xe5\x86\x85\xe6\x9c\x89\xe6\x95\x88 / Valid for 10 minutes.\r\n"
        ".\r\n",
        cfg->from, to_email, code6, action_cn, action_en, code6);
    if ((dn <= 0) || ((size_t)dn >= sizeof(data_buf))) goto cleanup;
    if (!smtp_cmd_expect(s, data_buf, 250)) {
        ash_secure_zero(data_buf, sizeof(data_buf));
        goto cleanup;
    }
    ash_secure_zero(data_buf, sizeof(data_buf));

    (void)smtp_send_all(s, "QUIT\r\n", 6u);
    ok = true;

cleanup:
    ash_sock_close(s);
    return ok;
}
