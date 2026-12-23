#include "ash_smtp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <security.h>
#ifndef SCHANNEL_USE_BLACKLISTS
#define SCHANNEL_USE_BLACKLISTS
#endif
#include <schannel.h>
#include <wincrypt.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#define SMTP_DEF_TIMEOUT_MS 5000u

static char ascii_tolower(char c) {
    if ((c >= 'A') && (c <= 'Z')) return (char)(c + ('a' - 'A'));
    return c;
}

static bool ascii_ieq(const char *a, const char *b) {
    if ((a == NULL) || (b == NULL)) return false;
    while ((*a != '\0') && (*b != '\0')) {
        if (ascii_tolower(*a) != ascii_tolower(*b)) return false;
        ++a;
        ++b;
    }
    return (*a == '\0') && (*b == '\0');
}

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

static bool parse_port_u16(const char *s, uint16_t *out_port) {
    if ((s == NULL) || (s[0] == '\0')) return false;
    uint32_t acc = 0u;
    for (size_t i = 0u; s[i] != '\0'; ++i) {
        if ((s[i] < '0') || (s[i] > '9')) return false;
        acc = (acc * 10u) + (uint32_t)((uint8_t)s[i] - (uint8_t)'0');
        if (acc > 65535u) return false;
    }
    if (acc == 0u) return false;
    *out_port = (uint16_t)acc;
    return true;
}

static bool parse_smtp_server(const char *server,
                              uint16_t default_port,
                              char host[256],
                              uint16_t *out_port,
                              bool *out_is_ip) {
    if ((server == NULL) || (server[0] == '\0') || (default_port == 0u)) return false;
    uint16_t port = default_port;

    if (server[0] == '[') {
        const char *rb = strchr(server + 1, ']');
        if (rb == NULL) return false;
        size_t hlen = (size_t)(rb - (server + 1));
        if ((hlen == 0u) || (hlen >= 256u)) return false;
        memcpy(host, server + 1, hlen);
        host[hlen] = '\0';
        if (rb[1] == ':') {
            if (!parse_port_u16(rb + 2, &port)) return false;
        } else if (rb[1] != '\0') {
            return false;
        }
    } else {
        const char *first_colon = strchr(server, ':');
        const char *last_colon  = strrchr(server, ':');
        if ((first_colon != NULL) && (first_colon == last_colon)) {
            size_t hlen = (size_t)(first_colon - server);
            if ((hlen == 0u) || (hlen >= 256u)) return false;
            memcpy(host, server, hlen);
            host[hlen] = '\0';
            if (!parse_port_u16(first_colon + 1, &port)) return false;
        } else {
            size_t hlen = strlen(server);
            if ((hlen == 0u) || (hlen >= 256u)) return false;
            memcpy(host, server, hlen + 1u);
        }
    }

    for (size_t i = 0u; host[i] != '\0'; ++i) {
        uint8_t c = (uint8_t)host[i];
        if ((c <= 0x20u) || (c == 0x7Fu)) return false;
    }

    struct in_addr a4;
    struct in6_addr a6;
    bool is_ip = (inet_pton(AF_INET, host, &a4) == 1) || (inet_pton(AF_INET6, host, &a6) == 1);
    *out_port = port;
    if (out_is_ip != NULL) *out_is_ip = is_ip;
    return true;
}

void ash_smtp_cfg_defaults(ash_smtp_cfg_t *cfg) {
    if (cfg == NULL) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->timeout_ms      = SMTP_DEF_TIMEOUT_MS;
    cfg->tls_mode        = ASH_SMTP_TLS_AUTO;
    cfg->skip_tls_verify = false;
}

ash_smtp_tls_t ash_smtp_resolve_mode(const ash_smtp_cfg_t *cfg, uint16_t *out_port) {
    if (out_port != NULL) *out_port = 0u;
    if ((cfg == NULL) || (cfg->server == NULL) || (cfg->server[0] == '\0')) {
        return ASH_SMTP_TLS_NONE;
    }

    uint16_t def_port = 25u;
    if (cfg->tls_mode == ASH_SMTP_TLS_SMTPS) def_port = 465u;
    else if (cfg->tls_mode == ASH_SMTP_TLS_STARTTLS) def_port = 587u;

    char host[256];
    uint16_t port = 0u;
    if (!parse_smtp_server(cfg->server, def_port, host, &port, NULL)) {
        return ASH_SMTP_TLS_NONE;
    }
    if (out_port != NULL) *out_port = port;

    if (cfg->tls_mode == ASH_SMTP_TLS_SMTPS) return ASH_SMTP_TLS_SMTPS;
    if (cfg->tls_mode == ASH_SMTP_TLS_STARTTLS) return ASH_SMTP_TLS_STARTTLS;
    if (cfg->tls_mode == ASH_SMTP_TLS_NONE) return ASH_SMTP_TLS_NONE;

    if (port == 465u) return ASH_SMTP_TLS_SMTPS;
    if (port == 587u) return ASH_SMTP_TLS_STARTTLS;
    return ASH_SMTP_TLS_NONE;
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

static ash_sock_t smtp_connect_host_port(const char *host, uint16_t port, uint32_t timeout_ms) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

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

/* ---------------- Cross-Platform Transport (Plain / OpenSSL / Schannel) ---------------- */

typedef struct {
    ash_sock_t sock;
    bool       use_tls;
    uint8_t    rx_buf[18432];
    size_t     rx_pos;
    size_t     rx_len;
#ifdef _WIN32
    CredHandle                cred;
    bool                      has_cred;
    CtxtHandle                ctxt;
    bool                      has_ctxt;
    SecPkgContext_StreamSizes sizes;
    uint8_t                  *enc_buf;
    size_t                    enc_len;
    size_t                    enc_cap;
#else
    SSL_CTX *ssl_ctx;
    SSL     *ssl;
#endif
} smtp_conn_t;

static bool raw_send_all(ash_sock_t s, const uint8_t *data, size_t len) {
    size_t off = 0u;
    while (off < len) {
        size_t rem = len - off;
        if (rem > 65536u) rem = 65536u;
#ifdef _WIN32
        int wr = send(s, (const char *)(data + off), (int)rem, 0);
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

static int raw_recv_some(ash_sock_t s, uint8_t *buf, size_t cap) {
    for (;;) {
#ifdef _WIN32
        int rd = recv(s, (char *)buf, (int)cap, 0);
        return rd;
#else
        ssize_t rd = recv(s, buf, cap, 0);
        if ((rd < 0) && (errno == EINTR)) continue;
        return (int)rd;
#endif
    }
}

#ifdef _WIN32

static bool win_load_ca_store(const char *ca_file, HCERTSTORE *out_store) {
    *out_store = NULL;
    if ((ca_file == NULL) || (ca_file[0] == '\0')) return false;

    wchar_t wpath[1040];
    if (MultiByteToWideChar(CP_UTF8, 0u, ca_file, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0]))) <= 0) {
        return false;
    }
    FILE *f = _wfopen(wpath, L"rb");
    if (f == NULL) return false;
    if (fseek(f, 0L, SEEK_END) != 0) { fclose(f); return false; }
    long sz_l = ftell(f);
    if ((sz_l <= 0L) || (sz_l > 4L * 1024L * 1024L)) { fclose(f); return false; }
    if (fseek(f, 0L, SEEK_SET) != 0) { fclose(f); return false; }
    size_t sz = (size_t)sz_l;
    char *pem = (char *)malloc(sz + 1u);
    if (pem == NULL) { fclose(f); return false; }
    size_t rd = fread(pem, 1u, sz, f);
    fclose(f);
    if (rd != sz) { free(pem); return false; }
    pem[sz] = '\0';

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0u, 0u,
                                     CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (store == NULL) {
        free(pem);
        return false;
    }

    static const char k_begin[] = "-----BEGIN CERTIFICATE-----";
    static const char k_end[]   = "-----END CERTIFICATE-----";
    size_t added = 0u;
    const char *cursor = pem;
    for (;;) {
        const char *b = strstr(cursor, k_begin);
        if (b == NULL) break;
        const char *e = strstr(b + sizeof(k_begin) - 1u, k_end);
        if (e == NULL) break;
        const char *end_blk = e + sizeof(k_end) - 1u;
        DWORD blk_len = (DWORD)(end_blk - b);
        DWORD der_len = 0u;
        if (CryptStringToBinaryA(b, blk_len, CRYPT_STRING_BASE64HEADER, NULL, &der_len, NULL, NULL) &&
            (der_len > 0u) && (der_len <= 65536u)) {
            BYTE *der = (BYTE *)malloc(der_len);
            if (der != NULL) {
                if (CryptStringToBinaryA(b, blk_len, CRYPT_STRING_BASE64HEADER, der, &der_len, NULL, NULL) &&
                    CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                     der, der_len, CERT_STORE_ADD_REPLACE_EXISTING, NULL)) {
                    added++;
                }
                free(der);
            }
        }
        cursor = end_blk;
    }
    free(pem);

    if (added == 0u) {
        CertCloseStore(store, 0u);
        return false;
    }
    *out_store = store;
    return true;
}

static bool win_verify_peer_cert(smtp_conn_t *c, const char *host, const ash_smtp_cfg_t *cfg) {
    if (cfg->skip_tls_verify) return true;

    PCCERT_CONTEXT cert = NULL;
    if (QueryContextAttributesW(&c->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert) != SEC_E_OK ||
        (cert == NULL)) {
        return false;
    }

    HCERTSTORE custom_store = NULL;
    HCERTCHAINENGINE engine = NULL;
    if ((cfg->ca_file != NULL) && (cfg->ca_file[0] != '\0')) {
        if (!win_load_ca_store(cfg->ca_file, &custom_store)) {
            CertFreeCertificateContext(cert);
            return false;
        }
        CERT_CHAIN_ENGINE_CONFIG eng_cfg;
        memset(&eng_cfg, 0, sizeof(eng_cfg));
        eng_cfg.cbSize         = sizeof(eng_cfg);
        eng_cfg.hExclusiveRoot = custom_store;
        if (!CertCreateCertificateChainEngine(&eng_cfg, &engine)) {
            CertCloseStore(custom_store, 0u);
            CertFreeCertificateContext(cert);
            return false;
        }
    }

    CERT_CHAIN_PARA chain_para;
    memset(&chain_para, 0, sizeof(chain_para));
    chain_para.cbSize = sizeof(chain_para);

    PCCERT_CHAIN_CONTEXT chain = NULL;
    BOOL got_chain = CertGetCertificateChain(engine, cert, NULL, cert->hCertStore,
                                             &chain_para, 0u, NULL, &chain);
    bool ok = false;
    if (got_chain && (chain != NULL)) {
        wchar_t whost[256];
        if (MultiByteToWideChar(CP_UTF8, 0u, host, -1, whost, (int)(sizeof(whost) / sizeof(whost[0]))) > 0) {
            SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_pol;
            memset(&ssl_pol, 0, sizeof(ssl_pol));
            ssl_pol.cbSize         = sizeof(ssl_pol);
            ssl_pol.dwAuthType     = AUTHTYPE_SERVER;
            ssl_pol.pwszServerName = whost;

            CERT_CHAIN_POLICY_PARA pol_para;
            memset(&pol_para, 0, sizeof(pol_para));
            pol_para.cbSize            = sizeof(pol_para);
            pol_para.pvExtraPolicyPara = &ssl_pol;

            CERT_CHAIN_POLICY_STATUS pol_status;
            memset(&pol_status, 0, sizeof(pol_status));
            pol_status.cbSize = sizeof(pol_status);

            if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pol_para, &pol_status) &&
                (pol_status.dwError == 0u)) {
                ok = true;
            }
        }
        CertFreeCertificateChain(chain);
    }

    if (engine != NULL) CertFreeCertificateChainEngine(engine);
    if (custom_store != NULL) CertCloseStore(custom_store, 0u);
    CertFreeCertificateContext(cert);
    return ok;
}

static bool win_acquire_client_cred(CredHandle *out_cred) {
    TimeStamp ts;
#ifdef SCH_CREDENTIALS_VERSION
    TLS_PARAMETERS tls_param;
    memset(&tls_param, 0, sizeof(tls_param));
    tls_param.grbitDisabledProtocols = (DWORD)(SP_PROT_SSL2_CLIENT | SP_PROT_SSL3_CLIENT |
                                               SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT);
    SCH_CREDENTIALS sc5;
    memset(&sc5, 0, sizeof(sc5));
    sc5.dwVersion = SCH_CREDENTIALS_VERSION;
    sc5.dwFlags   = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION
#ifdef SCH_USE_STRONG_CRYPTO
                  | SCH_USE_STRONG_CRYPTO
#endif
                  ;
    sc5.cTlsParameters = 1u;
    sc5.pTlsParameters = &tls_param;
    if (AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND,
                                  NULL, &sc5, NULL, NULL, out_cred, &ts) == SEC_E_OK) {
        return true;
    }
#endif
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
#ifdef SP_PROT_TLS1_3_CLIENT
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
#else
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
#endif
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
    return AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND,
                                     NULL, &sc, NULL, NULL, out_cred, &ts) == SEC_E_OK;
}

static bool win_tls_handshake(smtp_conn_t *c, const char *host, bool is_ip, const ash_smtp_cfg_t *cfg) {
    TimeStamp ts;
    if (!win_acquire_client_cred(&c->cred)) {
        return false;
    }
    c->has_cred = true;

    wchar_t whost[256];
    wchar_t *target_name = NULL;
    if (!is_ip &&
        (MultiByteToWideChar(CP_UTF8, 0u, host, -1, whost, (int)(sizeof(whost) / sizeof(whost[0]))) > 0)) {
        target_name = whost;
    }

    DWORD flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                  ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                  ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |
                  ISC_REQ_MANUAL_CRED_VALIDATION;

    c->enc_cap = 32768u;
    c->enc_buf = (uint8_t *)malloc(c->enc_cap);
    if (c->enc_buf == NULL) return false;
    c->enc_len = 0u;

    bool first_call = true;
    SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;

    while ((st == SEC_I_CONTINUE_NEEDED) || (st == SEC_E_INCOMPLETE_MESSAGE)) {
        if (st == SEC_E_INCOMPLETE_MESSAGE || (!first_call && c->enc_len == 0u)) {
            if (c->enc_len >= c->enc_cap) {
                if (c->enc_cap >= 262144u) return false;
                size_t ncap = c->enc_cap * 2u;
                uint8_t *nb = (uint8_t *)realloc(c->enc_buf, ncap);
                if (nb == NULL) return false;
                c->enc_buf = nb;
                c->enc_cap = ncap;
            }
            int rd = raw_recv_some(c->sock, c->enc_buf + c->enc_len, c->enc_cap - c->enc_len);
            if (rd <= 0) return false;
            c->enc_len += (size_t)rd;
        }

        SecBuffer in_bufs[2];
        SecBufferDesc in_desc;
        in_bufs[0].pvBuffer   = c->enc_buf;
        in_bufs[0].cbBuffer   = (unsigned long)c->enc_len;
        in_bufs[0].BufferType = SECBUFFER_TOKEN;
        in_bufs[1].pvBuffer   = NULL;
        in_bufs[1].cbBuffer   = 0u;
        in_bufs[1].BufferType = SECBUFFER_EMPTY;
        in_desc.ulVersion     = SECBUFFER_VERSION;
        in_desc.cBuffers      = 2u;
        in_desc.pBuffers      = in_bufs;

        SecBuffer out_bufs[1];
        SecBufferDesc out_desc;
        out_bufs[0].pvBuffer   = NULL;
        out_bufs[0].cbBuffer   = 0u;
        out_bufs[0].BufferType = SECBUFFER_TOKEN;
        out_desc.ulVersion     = SECBUFFER_VERSION;
        out_desc.cBuffers      = 1u;
        out_desc.pBuffers      = out_bufs;

        DWORD out_flags = 0u;
        st = InitializeSecurityContextW(
            &c->cred,
            first_call ? NULL : &c->ctxt,
            target_name,
            flags,
            0u,
            0u,
            first_call ? NULL : &in_desc,
            0u,
            first_call ? &c->ctxt : NULL,
            &out_desc,
            &out_flags,
            &ts);
        if (first_call && ((st == SEC_E_OK) || (st == SEC_I_CONTINUE_NEEDED))) {
            c->has_ctxt = true;
        }
        first_call = false;

        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            if (out_bufs[0].pvBuffer != NULL) FreeContextBuffer(out_bufs[0].pvBuffer);
            continue;
        }

        if ((out_bufs[0].cbBuffer > 0u) && (out_bufs[0].pvBuffer != NULL)) {
            bool sent = raw_send_all(c->sock, (const uint8_t *)out_bufs[0].pvBuffer, out_bufs[0].cbBuffer);
            FreeContextBuffer(out_bufs[0].pvBuffer);
            if (!sent) return false;
        } else if (out_bufs[0].pvBuffer != NULL) {
            FreeContextBuffer(out_bufs[0].pvBuffer);
        }

        if ((st != SEC_E_OK) && (st != SEC_I_CONTINUE_NEEDED)) {
            return false;
        }

        if ((in_bufs[1].BufferType == SECBUFFER_EXTRA) && (in_bufs[1].cbBuffer > 0u) &&
            (in_bufs[1].cbBuffer <= c->enc_len)) {
            memmove(c->enc_buf, c->enc_buf + (c->enc_len - in_bufs[1].cbBuffer), in_bufs[1].cbBuffer);
            c->enc_len = in_bufs[1].cbBuffer;
        } else if (!first_call) {
            c->enc_len = 0u;
        }
    }

    if (st != SEC_E_OK) return false;
    if (QueryContextAttributesW(&c->ctxt, SECPKG_ATTR_STREAM_SIZES, &c->sizes) != SEC_E_OK) {
        return false;
    }
    if (!win_verify_peer_cert(c, host, cfg)) return false;

    c->use_tls = true;
    c->rx_pos  = 0u;
    c->rx_len  = 0u;
    return true;
}

static bool smtp_tls_send_win(smtp_conn_t *c, const uint8_t *data, size_t len) {
    size_t max_chunk = (c->sizes.cbMaximumMessage > 0u) ? (size_t)c->sizes.cbMaximumMessage : 16384u;
    size_t buf_sz = (size_t)c->sizes.cbHeader + max_chunk + (size_t)c->sizes.cbTrailer;
    uint8_t *msg = (uint8_t *)malloc(buf_sz);
    if (msg == NULL) return false;

    size_t off = 0u;
    bool ok = true;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > max_chunk) chunk = max_chunk;
        memcpy(msg + c->sizes.cbHeader, data + off, chunk);

        SecBuffer bufs[4];
        bufs[0].pvBuffer   = msg;
        bufs[0].cbBuffer   = c->sizes.cbHeader;
        bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
        bufs[1].pvBuffer   = msg + c->sizes.cbHeader;
        bufs[1].cbBuffer   = (unsigned long)chunk;
        bufs[1].BufferType = SECBUFFER_DATA;
        bufs[2].pvBuffer   = msg + c->sizes.cbHeader + chunk;
        bufs[2].cbBuffer   = c->sizes.cbTrailer;
        bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
        bufs[3].pvBuffer   = NULL;
        bufs[3].cbBuffer   = 0u;
        bufs[3].BufferType = SECBUFFER_EMPTY;

        SecBufferDesc desc;
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers  = 4u;
        desc.pBuffers  = bufs;

        if (EncryptMessage(&c->ctxt, 0u, &desc, 0u) != SEC_E_OK) {
            ok = false;
            break;
        }
        size_t total = (size_t)bufs[0].cbBuffer + (size_t)bufs[1].cbBuffer + (size_t)bufs[2].cbBuffer;
        if (!raw_send_all(c->sock, msg, total)) {
            ok = false;
            break;
        }
        off += chunk;
    }

    ash_secure_zero(msg, buf_sz);
    free(msg);
    return ok;
}

static bool win_tls_renegotiate(smtp_conn_t *c) {
    DWORD flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                  ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                  ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |
                  ISC_REQ_MANUAL_CRED_VALIDATION;
    TimeStamp ts;
    bool initial_step = true;
    bool need_recv = false;
    SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;

    while ((st == SEC_I_CONTINUE_NEEDED) || (st == SEC_E_INCOMPLETE_MESSAGE)) {
        if (need_recv) {
            if (c->enc_len >= c->enc_cap) {
                if (c->enc_cap >= 262144u) return false;
                size_t ncap = c->enc_cap * 2u;
                uint8_t *nb = (uint8_t *)realloc(c->enc_buf, ncap);
                if (nb == NULL) return false;
                c->enc_buf = nb;
                c->enc_cap = ncap;
            }
            int rd = raw_recv_some(c->sock, c->enc_buf + c->enc_len, c->enc_cap - c->enc_len);
            if (rd <= 0) return false;
            c->enc_len += (size_t)rd;
            need_recv = false;
        }

        SecBuffer in_bufs[2];
        SecBufferDesc in_desc;
        in_bufs[0].pvBuffer   = c->enc_buf;
        in_bufs[0].cbBuffer   = (unsigned long)c->enc_len;
        in_bufs[0].BufferType = SECBUFFER_TOKEN;
        in_bufs[1].pvBuffer   = NULL;
        in_bufs[1].cbBuffer   = 0u;
        in_bufs[1].BufferType = SECBUFFER_EMPTY;
        in_desc.ulVersion     = SECBUFFER_VERSION;
        in_desc.cBuffers      = 2u;
        in_desc.pBuffers      = in_bufs;

        SecBuffer out_bufs[1];
        SecBufferDesc out_desc;
        out_bufs[0].pvBuffer   = NULL;
        out_bufs[0].cbBuffer   = 0u;
        out_bufs[0].BufferType = SECBUFFER_TOKEN;
        out_desc.ulVersion     = SECBUFFER_VERSION;
        out_desc.cBuffers      = 1u;
        out_desc.pBuffers      = out_bufs;

        const bool pass_null_input = initial_step && (c->enc_len == 0u);
        initial_step = false;

        DWORD out_flags = 0u;
        st = InitializeSecurityContextW(&c->cred, &c->ctxt, NULL, flags, 0u, 0u,
                                        pass_null_input ? NULL : &in_desc, 0u, NULL,
                                        &out_desc, &out_flags, &ts);
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            if (out_bufs[0].pvBuffer != NULL) FreeContextBuffer(out_bufs[0].pvBuffer);
            need_recv = pass_null_input ? (c->enc_len == 0u) : true;
            continue;
        }
        if ((out_bufs[0].cbBuffer > 0u) && (out_bufs[0].pvBuffer != NULL)) {
            bool sent = raw_send_all(c->sock, (const uint8_t *)out_bufs[0].pvBuffer, out_bufs[0].cbBuffer);
            FreeContextBuffer(out_bufs[0].pvBuffer);
            if (!sent) return false;
        } else if (out_bufs[0].pvBuffer != NULL) {
            FreeContextBuffer(out_bufs[0].pvBuffer);
        }
        if ((st != SEC_E_OK) && (st != SEC_I_CONTINUE_NEEDED)) {
            return false;
        }
        if (!pass_null_input) {
            if ((in_bufs[1].BufferType == SECBUFFER_EXTRA) && (in_bufs[1].cbBuffer > 0u) &&
                (in_bufs[1].cbBuffer <= c->enc_len)) {
                memmove(c->enc_buf, c->enc_buf + (c->enc_len - in_bufs[1].cbBuffer), in_bufs[1].cbBuffer);
                c->enc_len = in_bufs[1].cbBuffer;
            } else {
                c->enc_len = 0u;
            }
        }
        if ((st == SEC_I_CONTINUE_NEEDED) && (c->enc_len == 0u)) {
            need_recv = true;
        }
    }
    return st == SEC_E_OK;
}

static bool smtp_tls_fill_rx_win(smtp_conn_t *c) {
    for (;;) {
        if (c->enc_len > 0u) {
            SecBuffer bufs[4];
            bufs[0].pvBuffer   = c->enc_buf;
            bufs[0].cbBuffer   = (unsigned long)c->enc_len;
            bufs[0].BufferType = SECBUFFER_DATA;
            bufs[1].BufferType = SECBUFFER_EMPTY;
            bufs[1].cbBuffer   = 0u;
            bufs[1].pvBuffer   = NULL;
            bufs[2].BufferType = SECBUFFER_EMPTY;
            bufs[2].cbBuffer   = 0u;
            bufs[2].pvBuffer   = NULL;
            bufs[3].BufferType = SECBUFFER_EMPTY;
            bufs[3].cbBuffer   = 0u;
            bufs[3].pvBuffer   = NULL;

            SecBufferDesc desc;
            desc.ulVersion = SECBUFFER_VERSION;
            desc.cBuffers  = 4u;
            desc.pBuffers  = bufs;

            SECURITY_STATUS st = DecryptMessage(&c->ctxt, &desc, 0u, NULL);
            if ((st == SEC_E_OK) || (st == SEC_I_RENEGOTIATE)) {
                size_t got = 0u;
                const uint8_t *plain = NULL;
                size_t extra = 0u;
                const uint8_t *extra_ptr = NULL;
                for (int i = 0; i < 4; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_DATA) {
                        plain = (const uint8_t *)bufs[i].pvBuffer;
                        got   = (size_t)bufs[i].cbBuffer;
                    } else if (bufs[i].BufferType == SECBUFFER_EXTRA) {
                        extra_ptr = (const uint8_t *)bufs[i].pvBuffer;
                        extra     = (size_t)bufs[i].cbBuffer;
                    }
                }
                if (got > 0u) {
                    if ((plain == NULL) || (got > sizeof(c->rx_buf))) return false;
                    memcpy(c->rx_buf, plain, got);
                    c->rx_pos = 0u;
                    c->rx_len = got;
                }
                if ((extra > 0u) && (extra_ptr != NULL) && (extra <= c->enc_len)) {
                    memmove(c->enc_buf, extra_ptr, extra);
                    c->enc_len = extra;
                } else {
                    c->enc_len = 0u;
                }
                if (st == SEC_I_RENEGOTIATE) {
                    if (!win_tls_renegotiate(c)) return false;
                }
                if (got > 0u) {
                    return true;
                }
                continue;
            }
            if (st != SEC_E_INCOMPLETE_MESSAGE) {
                return false;
            }
        }

        if (c->enc_len >= c->enc_cap) {
            if (c->enc_cap >= 262144u) return false;
            size_t ncap = c->enc_cap * 2u;
            uint8_t *nb = (uint8_t *)realloc(c->enc_buf, ncap);
            if (nb == NULL) return false;
            c->enc_buf = nb;
            c->enc_cap = ncap;
        }
        int rd = raw_recv_some(c->sock, c->enc_buf + c->enc_len, c->enc_cap - c->enc_len);
        if (rd <= 0) return false;
        c->enc_len += (size_t)rd;
    }
}

#else /* POSIX OpenSSL */

static bool posix_tls_handshake(smtp_conn_t *c, const char *host, bool is_ip, const ash_smtp_cfg_t *cfg) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) return false;

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return false;
    }

    if (!cfg->skip_tls_verify) {
        if ((cfg->ca_file != NULL) && (cfg->ca_file[0] != '\0')) {
            if (SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL) != 1) {
                SSL_CTX_free(ctx);
                return false;
            }
        } else {
            if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
                SSL_CTX_free(ctx);
                return false;
            }
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        SSL_CTX_free(ctx);
        return false;
    }

    if (!is_ip) {
        (void)SSL_set_tlsext_host_name(ssl, host);
    }
    if (!cfg->skip_tls_verify) {
        int host_ok = 0;
        if (is_ip) {
            X509_VERIFY_PARAM *vpm = SSL_get0_param(ssl);
            host_ok = (vpm != NULL) ? X509_VERIFY_PARAM_set1_ip_asc(vpm, host) : 0;
        } else {
            host_ok = SSL_set1_host(ssl, host);
        }
        if (host_ok != 1) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return false;
        }
    }

    if (SSL_set_fd(ssl, c->sock) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return false;
    }

    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return false;
    }

    if (!cfg->skip_tls_verify) {
        X509 *peer = SSL_get1_peer_certificate(ssl);
        long vr = SSL_get_verify_result(ssl);
        bool verified = (peer != NULL) && (vr == X509_V_OK);
        if (peer != NULL) X509_free(peer);
        if (!verified) {
            (void)SSL_shutdown(ssl);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return false;
        }
    }

    c->ssl_ctx = ctx;
    c->ssl     = ssl;
    c->use_tls = true;
    c->rx_pos  = 0u;
    c->rx_len  = 0u;
    return true;
}

#endif

static bool smtp_tls_upgrade(smtp_conn_t *c, const char *host, bool is_ip, const ash_smtp_cfg_t *cfg) {
#ifdef _WIN32
    return win_tls_handshake(c, host, is_ip, cfg);
#else
    return posix_tls_handshake(c, host, is_ip, cfg);
#endif
}

static bool smtp_send_all(smtp_conn_t *c, const char *data, size_t len) {
    if (!c->use_tls) {
        return raw_send_all(c->sock, (const uint8_t *)data, len);
    }
#ifdef _WIN32
    return smtp_tls_send_win(c, (const uint8_t *)data, len);
#else
    size_t off = 0u;
    while (off < len) {
        int wr = SSL_write(c->ssl, data + off, (int)(len - off));
        if (wr <= 0) return false;
        off += (size_t)wr;
    }
    return true;
#endif
}

static bool smtp_read_byte(smtp_conn_t *c, char *out) {
    if (c->rx_pos < c->rx_len) {
        *out = (char)c->rx_buf[c->rx_pos++];
        return true;
    }
    if (!c->use_tls) {
        int rd = raw_recv_some(c->sock, c->rx_buf, sizeof(c->rx_buf));
        if (rd <= 0) return false;
        c->rx_pos = 1u;
        c->rx_len = (size_t)rd;
        *out = (char)c->rx_buf[0];
        return true;
    }
#ifdef _WIN32
    if (!smtp_tls_fill_rx_win(c)) return false;
    *out = (char)c->rx_buf[c->rx_pos++];
    return true;
#else
    int rd = SSL_read(c->ssl, c->rx_buf, (int)sizeof(c->rx_buf));
    if (rd <= 0) return false;
    c->rx_pos = 1u;
    c->rx_len = (size_t)rd;
    *out = (char)c->rx_buf[0];
    return true;
#endif
}

static void smtp_conn_close(smtp_conn_t *c) {
#ifdef _WIN32
    if (c->has_ctxt) {
        DeleteSecurityContext(&c->ctxt);
        c->has_ctxt = false;
    }
    if (c->has_cred) {
        FreeCredentialsHandle(&c->cred);
        c->has_cred = false;
    }
    if (c->enc_buf != NULL) {
        ash_secure_zero(c->enc_buf, c->enc_cap);
        free(c->enc_buf);
        c->enc_buf = NULL;
    }
#else
    if (c->ssl != NULL) {
        (void)SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ssl_ctx != NULL) {
        SSL_CTX_free(c->ssl_ctx);
        c->ssl_ctx = NULL;
    }
#endif
    ash_secure_zero(c->rx_buf, sizeof(c->rx_buf));
    if (c->sock != ASH_INVALID_SOCK) {
        ash_sock_close(c->sock);
        c->sock = ASH_INVALID_SOCK;
    }
}

/* ---------------- SMTP Reply & Capability Parsing ---------------- */

typedef struct {
    bool has_starttls;
    bool has_auth_plain;
    bool has_auth_login;
} smtp_ehlo_caps_t;

static void parse_ehlo_line(const char *ext, smtp_ehlo_caps_t *caps) {
    if ((ext == NULL) || (caps == NULL)) return;
    while ((*ext == ' ') || (*ext == '\t')) ++ext;
    if (*ext == '\0') return;

    char buf[512];
    size_t elen = strlen(ext);
    if (elen >= sizeof(buf)) elen = sizeof(buf) - 1u;
    memcpy(buf, ext, elen);
    buf[elen] = '\0';

    /* Split on whitespace and '=' to inspect extension keyword and AUTH mechanisms */
    char *tokens[32];
    size_t ntok = 0u;
    size_t i = 0u;
    while ((buf[i] != '\0') && (ntok < 32u)) {
        while ((buf[i] == ' ') || (buf[i] == '\t') || (buf[i] == '=')) ++i;
        if (buf[i] == '\0') break;
        tokens[ntok++] = &buf[i];
        while ((buf[i] != '\0') && (buf[i] != ' ') && (buf[i] != '\t') && (buf[i] != '=')) ++i;
        if (buf[i] != '\0') buf[i++] = '\0';
    }
    if (ntok == 0u) return;

    if (ascii_ieq(tokens[0], "STARTTLS")) {
        caps->has_starttls = true;
    } else if (ascii_ieq(tokens[0], "AUTH")) {
        for (size_t t = 1u; t < ntok; ++t) {
            if (ascii_ieq(tokens[t], "PLAIN")) caps->has_auth_plain = true;
            else if (ascii_ieq(tokens[t], "LOGIN")) caps->has_auth_login = true;
        }
    }
}

static bool smtp_read_reply_ex(smtp_conn_t *c, int *out_code, smtp_ehlo_caps_t *caps) {
    char line[512];
    size_t lpos = 0u;
    size_t total_bytes = 0u;
    uint32_t lines = 0u;
    if (caps != NULL) memset(caps, 0, sizeof(*caps));

    for (;;) {
        char ch = 0;
        if (!smtp_read_byte(c, &ch)) return false;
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
                if ((caps != NULL) && (code == 250) && (lpos > 4u)) {
                    parse_ehlo_line(line + 4u, caps);
                }
                if ((lpos == 3u) || (line[3] == ' ')) {
                    *out_code = code;
                    return true;
                }
                if (line[3] != '-') return false;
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

static bool smtp_read_reply(smtp_conn_t *c, int *out_code) {
    return smtp_read_reply_ex(c, out_code, NULL);
}

static bool smtp_cmd_expect(smtp_conn_t *c, const char *cmd, int expected_code) {
    if ((cmd != NULL) && !smtp_send_all(c, cmd, strlen(cmd))) return false;
    int code = 0;
    if (!smtp_read_reply(c, &code)) return false;
    return code == expected_code;
}

static bool smtp_send_auth(smtp_conn_t *c,
                           const smtp_ehlo_caps_t *caps,
                           const char *user,
                           const char *pass) {
    size_t ulen = strlen(user);
    size_t plen = strlen(pass);
    if ((ulen > 128u) || (plen > 128u)) return false;

    if (caps->has_auth_plain || !caps->has_auth_login) {
        uint8_t plain[280];
        plain[0] = 0u;
        memcpy(plain + 1u, user, ulen);
        plain[1u + ulen] = 0u;
        memcpy(plain + 2u + ulen, pass, plen);
        size_t raw_len = 2u + ulen + plen;
        char b64[512];
        size_t b64_len = ash_base64_encode(plain, raw_len, true, b64, sizeof(b64));
        ash_secure_zero(plain, raw_len);
        if (b64_len == 0u) return false;

        char auth_cmd[540];
        int n = snprintf(auth_cmd, sizeof(auth_cmd), "AUTH PLAIN %s\r\n", b64);
        ash_secure_zero(b64, sizeof(b64));
        if ((n <= 0) || ((size_t)n >= sizeof(auth_cmd))) return false;
        bool ok = smtp_cmd_expect(c, auth_cmd, 235);
        ash_secure_zero(auth_cmd, sizeof(auth_cmd));
        return ok;
    }

    /* AUTH LOGIN (RFC 4954 challenge-response) */
    if (!smtp_cmd_expect(c, "AUTH LOGIN\r\n", 334)) return false;

    char b64_u[256];
    size_t ul = ash_base64_encode((const uint8_t *)user, ulen, true, b64_u, sizeof(b64_u));
    if (ul == 0u) return false;
    char cmd_u[272];
    int nu = snprintf(cmd_u, sizeof(cmd_u), "%s\r\n", b64_u);
    ash_secure_zero(b64_u, sizeof(b64_u));
    if ((nu <= 0) || ((size_t)nu >= sizeof(cmd_u))) return false;
    bool u_ok = smtp_cmd_expect(c, cmd_u, 334);
    ash_secure_zero(cmd_u, sizeof(cmd_u));
    if (!u_ok) return false;

    char b64_p[256];
    size_t pl = ash_base64_encode((const uint8_t *)pass, plen, true, b64_p, sizeof(b64_p));
    if (pl == 0u) return false;
    char cmd_p[272];
    int np = snprintf(cmd_p, sizeof(cmd_p), "%s\r\n", b64_p);
    ash_secure_zero(b64_p, sizeof(b64_p));
    if ((np <= 0) || ((size_t)np >= sizeof(cmd_p))) return false;
    bool p_ok = smtp_cmd_expect(c, cmd_p, 235);
    ash_secure_zero(cmd_p, sizeof(cmd_p));
    return p_ok;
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

    uint16_t def_port = 25u;
    if (cfg->tls_mode == ASH_SMTP_TLS_SMTPS) def_port = 465u;
    else if (cfg->tls_mode == ASH_SMTP_TLS_STARTTLS) def_port = 587u;

    char host[256];
    uint16_t port = 0u;
    bool is_ip = false;
    if (!parse_smtp_server(cfg->server, def_port, host, &port, &is_ip)) return false;
    ash_smtp_tls_t eff_mode = ash_smtp_resolve_mode(cfg, NULL);

    uint32_t timeout_ms = (cfg->timeout_ms != 0u) ? cfg->timeout_ms : SMTP_DEF_TIMEOUT_MS;

    smtp_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.sock = smtp_connect_host_port(host, port, timeout_ms);
    if (conn.sock == ASH_INVALID_SOCK) return false;

    bool ok = false;
    int code = 0;
    smtp_ehlo_caps_t caps;
    memset(&caps, 0, sizeof(caps));

    if (eff_mode == ASH_SMTP_TLS_SMTPS) {
        if (!smtp_tls_upgrade(&conn, host, is_ip, cfg)) goto cleanup;
    }

    if (!smtp_read_reply(&conn, &code) || (code != 220)) goto cleanup;

    if (!smtp_send_all(&conn, "EHLO ashdesk.local\r\n", 20u) ||
        !smtp_read_reply_ex(&conn, &code, &caps)) {
        goto cleanup;
    }
    if ((code == 500) || (code == 502)) {
        /* Never downgrade STARTTLS to HELO without STARTTLS capability */
        if (eff_mode == ASH_SMTP_TLS_STARTTLS) goto cleanup;
        if (!smtp_cmd_expect(&conn, "HELO ashdesk.local\r\n", 250)) goto cleanup;
    } else if (code != 250) {
        goto cleanup;
    }

    if (eff_mode == ASH_SMTP_TLS_STARTTLS) {
        if (!caps.has_starttls) goto cleanup; /* Fail closed: never send AUTH in plaintext */
        if (!smtp_cmd_expect(&conn, "STARTTLS\r\n", 220)) goto cleanup;
        if (conn.rx_pos != conn.rx_len) goto cleanup; /* Reject pre-TLS response stuffing (RFC 3207 §4) */
        if (!smtp_tls_upgrade(&conn, host, is_ip, cfg)) goto cleanup;
        memset(&caps, 0, sizeof(caps));
        if (!smtp_send_all(&conn, "EHLO ashdesk.local\r\n", 20u) ||
            !smtp_read_reply_ex(&conn, &code, &caps) || (code != 250)) {
            goto cleanup;
        }
    }

    bool has_user = (cfg->user != NULL) && (cfg->user[0] != '\0');
    bool has_pass = (cfg->pass != NULL) && (cfg->pass[0] != '\0');
    if (has_user || has_pass) {
        if (!has_user || !has_pass) goto cleanup;
        if (!smtp_send_auth(&conn, &caps, cfg->user, cfg->pass)) goto cleanup;
    }

    char mail_cmd[320];
    int mn = snprintf(mail_cmd, sizeof(mail_cmd), "MAIL FROM:<%s>\r\n", cfg->from);
    if ((mn <= 0) || ((size_t)mn >= sizeof(mail_cmd)) || !smtp_cmd_expect(&conn, mail_cmd, 250)) goto cleanup;

    char rcpt_cmd[320];
    int rn = snprintf(rcpt_cmd, sizeof(rcpt_cmd), "RCPT TO:<%s>\r\n", to_email);
    if ((rn <= 0) || ((size_t)rn >= sizeof(rcpt_cmd))) goto cleanup;
    if (!smtp_send_all(&conn, rcpt_cmd, (size_t)rn) || !smtp_read_reply(&conn, &code)) goto cleanup;
    if ((code != 250) && (code != 251)) goto cleanup;

    if (!smtp_cmd_expect(&conn, "DATA\r\n", 354)) goto cleanup;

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
    if (!smtp_cmd_expect(&conn, data_buf, 250)) {
        ash_secure_zero(data_buf, sizeof(data_buf));
        goto cleanup;
    }
    ash_secure_zero(data_buf, sizeof(data_buf));

    (void)smtp_send_all(&conn, "QUIT\r\n", 6u);
    ok = true;

cleanup:
    smtp_conn_close(&conn);
    return ok;
}
