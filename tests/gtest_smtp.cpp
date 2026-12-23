#include <gtest/gtest.h>

#include "ash_common.h"
#include "ash_crypto.h"
#include "ash_smtp.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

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
#include <netinet/in.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

bool tcp_send_str(ash_sock_t s, const std::string &str) {
    size_t off = 0u;
    while (off < str.size()) {
#ifdef _WIN32
        int wr = send(s, str.data() + off, static_cast<int>(str.size() - off), 0);
#else
        ssize_t wr = send(s, str.data() + off, str.size() - off, 0);
#endif
        if (wr <= 0) return false;
        off += static_cast<size_t>(wr);
    }
    return true;
}

bool tcp_recv_line(ash_sock_t s, std::string &out) {
    out.clear();
    char ch = 0;
    while (out.size() < 2048u) {
#ifdef _WIN32
        int rd = recv(s, &ch, 1, 0);
#else
        ssize_t rd = recv(s, &ch, 1u, 0);
#endif
        if (rd <= 0) return false;
        if (ch == '\r') continue;
        if (ch == '\n') return true;
        out.push_back(ch);
    }
    return false;
}

std::string b64_encode_str(const std::string &s) {
    std::vector<char> buf(((s.size() + 2u) / 3u) * 4u + 8u);
    const size_t n = ash_base64_encode(reinterpret_cast<const uint8_t *>(s.data()),
                                       s.size(), true, buf.data(), buf.size());
    return std::string(buf.data(), n);
}

enum class PlainMockBehavior {
    kAuthPlain,
    kAuthLoginOnly,
    kNoStarttls,
    kRejectStarttls,
    kStarttlsStuffed
};

class PlainMockSmtp {
public:
    explicit PlainMockSmtp(PlainMockBehavior behavior) : behavior_(behavior) {
        listen_fd_ = ash_tcp_listen("127.0.0.1", 0u, false, 8);
        if (listen_fd_ != ASH_INVALID_SOCK) {
            port_ = ash_sock_bound_port(listen_fd_);
            th_   = std::thread([this]() { run(); });
        }
    }

    ~PlainMockSmtp() { stop(); }

    uint16_t port() const { return port_; }
    std::string address() const { return "127.0.0.1:" + std::to_string(port_); }

    bool saw_auth_or_mail() {
        std::lock_guard<std::mutex> lk(mu_);
        return saw_auth_or_mail_;
    }

    bool saw_auth_login() {
        std::lock_guard<std::mutex> lk(mu_);
        return saw_auth_login_;
    }

    std::string last_code() {
        std::lock_guard<std::mutex> lk(mu_);
        return last_code_;
    }

    void stop() {
        if (stopping_.exchange(true)) return;
        if (th_.joinable()) th_.join();
        if (listen_fd_ != ASH_INVALID_SOCK) {
            ash_sock_close(listen_fd_);
            listen_fd_ = ASH_INVALID_SOCK;
        }
    }

private:
    void handle_conn(ash_sock_t c) {
        (void)tcp_send_str(c, "220 plain-mock ESMTP\r\n");
        std::string line;
        bool in_data = false;
        int login_stage = 0;
        std::string data_buf;
        std::string got_user, got_pass;

        while (tcp_recv_line(c, line)) {
            if (in_data) {
                if (line == ".") {
                    in_data = false;
                    const std::string tag = "Subject: AshDesk Verification Code: ";
                    const size_t pos = data_buf.find(tag);
                    if (pos != std::string::npos && pos + tag.size() + 6u <= data_buf.size()) {
                        std::lock_guard<std::mutex> lk(mu_);
                        last_code_ = data_buf.substr(pos + tag.size(), 6u);
                    }
                    (void)tcp_send_str(c, "250 Queued\r\n");
                    data_buf.clear();
                } else {
                    data_buf += line + "\n";
                }
                continue;
            }

            if (login_stage == 1) {
                got_user = line;
                login_stage = 2;
                (void)tcp_send_str(c, "334 UGFzc3dvcmQ6\r\n");
                continue;
            }
            if (login_stage == 2) {
                got_pass = line;
                login_stage = 0;
                if (got_user == b64_encode_str("smtpuser") && got_pass == b64_encode_str("smtppass")) {
                    (void)tcp_send_str(c, "235 Auth ok\r\n");
                } else {
                    (void)tcp_send_str(c, "535 Auth failed\r\n");
                }
                continue;
            }

            if (line.rfind("EHLO", 0u) == 0u) {
                if (behavior_ == PlainMockBehavior::kAuthPlain) {
                    (void)tcp_send_str(c, "250-plain-mock\r\n250 AUTH PLAIN\r\n");
                } else if (behavior_ == PlainMockBehavior::kAuthLoginOnly) {
                    (void)tcp_send_str(c, "250-plain-mock\r\n250 AUTH LOGIN\r\n");
                } else if (behavior_ == PlainMockBehavior::kNoStarttls) {
                    (void)tcp_send_str(c, "250-plain-mock\r\n250 AUTH PLAIN\r\n");
                } else {
                    (void)tcp_send_str(c, "250-plain-mock\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n");
                }
            } else if (line == "STARTTLS") {
                if (behavior_ == PlainMockBehavior::kStarttlsStuffed) {
                    (void)tcp_send_str(c, "220 Ready to start TLS\r\n250 INJECTED\r\n");
                    uint8_t peek_buf[8]{};
#ifdef _WIN32
                    const int rd = recv(c, reinterpret_cast<char *>(peek_buf), static_cast<int>(sizeof(peek_buf)), 0);
#else
                    const ssize_t rd = recv(c, peek_buf, sizeof(peek_buf), 0);
#endif
                    if (rd > 0) {
                        std::lock_guard<std::mutex> lk(mu_);
                        saw_auth_or_mail_ = true;
                    }
                    break;
                }
                (void)tcp_send_str(c, "454 TLS not available\r\n");
            } else if (line.rfind("AUTH PLAIN ", 0u) == 0u) {
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    saw_auth_or_mail_ = true;
                }
                const std::string want = b64_encode_str(std::string("\0smtpuser\0smtppass", 18u));
                if (line.substr(11u) == want) {
                    (void)tcp_send_str(c, "235 Auth ok\r\n");
                } else {
                    (void)tcp_send_str(c, "535 Auth failed\r\n");
                }
            } else if (line == "AUTH LOGIN") {
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    saw_auth_or_mail_ = true;
                    saw_auth_login_ = true;
                }
                login_stage = 1;
                (void)tcp_send_str(c, "334 VXNlcm5hbWU6\r\n");
            } else if (line.rfind("MAIL FROM", 0u) == 0u) {
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    saw_auth_or_mail_ = true;
                }
                (void)tcp_send_str(c, "250 OK\r\n");
            } else if (line.rfind("RCPT TO", 0u) == 0u) {
                (void)tcp_send_str(c, "250 OK\r\n");
            } else if (line == "DATA") {
                in_data = true;
                (void)tcp_send_str(c, "354 End data\r\n");
            } else if (line == "QUIT") {
                (void)tcp_send_str(c, "221 Bye\r\n");
                break;
            } else {
                (void)tcp_send_str(c, "502 Unrecognized\r\n");
            }
        }
        ash_sock_close(c);
    }

    void run() {
        std::vector<std::thread> conns;
        while (!stopping_.load()) {
#ifdef _WIN32
            WSAPOLLFD pfd{};
            pfd.fd     = listen_fd_;
            pfd.events = POLLRDNORM;
            int rc = WSAPoll(&pfd, 1u, 30);
#else
            pollfd pfd{};
            pfd.fd     = listen_fd_;
            pfd.events = POLLIN;
            int rc = poll(&pfd, 1u, 30);
#endif
            if (rc > 0) {
                sockaddr_storage ss{};
                socklen_t sl = static_cast<socklen_t>(sizeof(ss));
                ash_sock_t c = accept(listen_fd_, reinterpret_cast<sockaddr *>(&ss), &sl);
                if (c != ASH_INVALID_SOCK) {
#ifdef _WIN32
                    u_long nb = 0UL;
                    (void)ioctlsocket(c, (long)FIONBIO, &nb);
#endif
                    conns.emplace_back([this, c]() { handle_conn(c); });
                }
            }
        }
        for (auto &t : conns) {
            if (t.joinable()) t.join();
        }
    }

    PlainMockBehavior behavior_;
    ash_sock_t        listen_fd_ = ASH_INVALID_SOCK;
    uint16_t          port_      = 0u;
    std::atomic<bool> stopping_{ false };
    std::thread       th_;
    std::mutex        mu_;
    bool              saw_auth_or_mail_ = false;
    bool              saw_auth_login_   = false;
    std::string       last_code_;
};

#ifndef _WIN32

struct EphemeralCert {
    std::string cert_pem_path;
    std::string key_pem_path;

    ~EphemeralCert() {
        std::error_code ec;
        if (!cert_pem_path.empty()) std::filesystem::remove(cert_pem_path, ec);
        if (!key_pem_path.empty()) std::filesystem::remove(key_pem_path, ec);
    }
};

bool generate_self_signed_cert(const std::string &prefix,
                               const char *cn,
                               const char *san_ext,
                               EphemeralCert &out) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    if (pkey == nullptr) return false;

    X509 *x509 = X509_new();
    if (x509 == nullptr) {
        EVP_PKEY_free(pkey);
        return false;
    }

    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), -60);
    X509_gmtime_adj(X509_getm_notAfter(x509), 3600);
    X509_set_pubkey(x509, pkey);

    X509_NAME *name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(cn), -1, -1, 0);
    X509_set_issuer_name(x509, name);

    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x509, x509, nullptr, nullptr, 0);

    auto add_ext = [&](int nid, const char *val) -> bool {
        X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, val);
        if (ext == nullptr) return false;
        const int ok = X509_add_ext(x509, ext, -1);
        X509_EXTENSION_free(ext);
        return ok == 1;
    };

    bool ok = add_ext(NID_basic_constraints, "critical,CA:TRUE") &&
              add_ext(NID_key_usage, "critical,digitalSignature,keyCertSign") &&
              add_ext(NID_subject_alt_name, san_ext) &&
              (X509_sign(x509, pkey, EVP_sha256()) > 0);

    const std::filesystem::path dir = std::filesystem::temp_directory_path();
    out.cert_pem_path = (dir / (prefix + "_cert.pem")).string();
    out.key_pem_path  = (dir / (prefix + "_key.pem")).string();

    if (ok) {
        FILE *fc = std::fopen(out.cert_pem_path.c_str(), "wb");
        FILE *fk = std::fopen(out.key_pem_path.c_str(), "wb");
        if (fc == nullptr || fk == nullptr ||
            PEM_write_X509(fc, x509) != 1 ||
            PEM_write_PrivateKey(fk, pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
            ok = false;
        }
        if (fc != nullptr) std::fclose(fc);
        if (fk != nullptr) std::fclose(fk);
    }

    X509_free(x509);
    EVP_PKEY_free(pkey);
    return ok;
}

enum class TlsMockMode {
    kSmtpsAuthPlain,
    kStarttlsAuthLogin
};

class TlsMockSmtp {
public:
    TlsMockSmtp(TlsMockMode mode, const std::string &cert_pem, const std::string &key_pem)
        : mode_(mode) {
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_ == nullptr) return;
        if (SSL_CTX_use_certificate_chain_file(ctx_, cert_pem.c_str()) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx_, key_pem.c_str(), SSL_FILETYPE_PEM) != 1) {
            SSL_CTX_free(ctx_);
            ctx_ = nullptr;
            return;
        }
        listen_fd_ = ash_tcp_listen("127.0.0.1", 0u, false, 8);
        if (listen_fd_ != ASH_INVALID_SOCK) {
            port_ = ash_sock_bound_port(listen_fd_);
            th_   = std::thread([this]() { run(); });
        }
    }

    ~TlsMockSmtp() {
        stop();
        if (ctx_ != nullptr) {
            SSL_CTX_free(ctx_);
            ctx_ = nullptr;
        }
    }

    uint16_t port() const { return port_; }

    std::string last_code() {
        std::lock_guard<std::mutex> lk(mu_);
        return last_code_;
    }

    int ehlo_count() {
        std::lock_guard<std::mutex> lk(mu_);
        return ehlo_count_;
    }

    bool used_auth_login() {
        std::lock_guard<std::mutex> lk(mu_);
        return used_auth_login_;
    }

    void stop() {
        if (stopping_.exchange(true)) return;
        if (th_.joinable()) th_.join();
        if (listen_fd_ != ASH_INVALID_SOCK) {
            ash_sock_close(listen_fd_);
            listen_fd_ = ASH_INVALID_SOCK;
        }
    }

private:
    static bool send_io(ash_sock_t s, SSL *ssl, const std::string &msg) {
        if (ssl == nullptr) return tcp_send_str(s, msg);
        size_t off = 0u;
        while (off < msg.size()) {
            int wr = SSL_write(ssl, msg.data() + off, static_cast<int>(msg.size() - off));
            if (wr <= 0) return false;
            off += static_cast<size_t>(wr);
        }
        return true;
    }

    static bool recv_line_io(ash_sock_t s, SSL *ssl, std::string &line) {
        if (ssl == nullptr) return tcp_recv_line(s, line);
        line.clear();
        char ch = 0;
        while (line.size() < 2048u) {
            int rd = SSL_read(ssl, &ch, 1);
            if (rd <= 0) return false;
            if (ch == '\r') continue;
            if (ch == '\n') return true;
            line.push_back(ch);
        }
        return false;
    }

    void handle_conn(ash_sock_t c) {
        SSL *ssl = nullptr;
        if (mode_ == TlsMockMode::kSmtpsAuthPlain) {
            ssl = SSL_new(ctx_);
            if (ssl == nullptr || SSL_set_fd(ssl, c) != 1 || SSL_accept(ssl) != 1) {
                if (ssl != nullptr) SSL_free(ssl);
                ash_sock_close(c);
                return;
            }
        }

        (void)send_io(c, ssl, "220 tls-mock ESMTP\r\n");

        std::string line;
        bool in_data = false;
        int login_stage = 0;
        std::string data_buf;
        std::string got_user, got_pass;

        while (recv_line_io(c, ssl, line)) {
            if (in_data) {
                if (line == ".") {
                    in_data = false;
                    const std::string tag = "Subject: AshDesk Verification Code: ";
                    const size_t pos = data_buf.find(tag);
                    if (pos != std::string::npos && pos + tag.size() + 6u <= data_buf.size()) {
                        std::lock_guard<std::mutex> lk(mu_);
                        last_code_ = data_buf.substr(pos + tag.size(), 6u);
                    }
                    (void)send_io(c, ssl, "250 Queued\r\n");
                    data_buf.clear();
                } else {
                    data_buf += line + "\n";
                }
                continue;
            }

            if (login_stage == 1) {
                got_user = line;
                login_stage = 2;
                (void)send_io(c, ssl, "334 UGFzc3dvcmQ6\r\n");
                continue;
            }
            if (login_stage == 2) {
                got_pass = line;
                login_stage = 0;
                if (got_user == b64_encode_str("alice") && got_pass == b64_encode_str("s3cr3t")) {
                    (void)send_io(c, ssl, "235 Auth ok\r\n");
                } else {
                    (void)send_io(c, ssl, "535 Auth failed\r\n");
                }
                continue;
            }

            if (line.rfind("EHLO", 0u) == 0u) {
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    ehlo_count_++;
                }
                if (ssl == nullptr) {
                    /* Plaintext phase: advertise STARTTLS only (no AUTH before TLS) */
                    (void)send_io(c, ssl, "250-tls-mock\r\n250 STARTTLS\r\n");
                } else if (mode_ == TlsMockMode::kSmtpsAuthPlain) {
                    (void)send_io(c, ssl, "250-tls-mock\r\n250 AUTH PLAIN\r\n");
                } else {
                    /* Encrypted STARTTLS phase: advertise AUTH LOGIN only */
                    (void)send_io(c, ssl, "250-tls-mock\r\n250 AUTH LOGIN\r\n");
                }
            } else if (line == "STARTTLS" && ssl == nullptr) {
                if (!send_io(c, ssl, "220 Ready to start TLS\r\n")) break;
                ssl = SSL_new(ctx_);
                if (ssl == nullptr || SSL_set_fd(ssl, c) != 1 || SSL_accept(ssl) != 1) {
                    if (ssl != nullptr) {
                        SSL_free(ssl);
                        ssl = nullptr;
                    }
                    break;
                }
            } else if (line.rfind("AUTH PLAIN ", 0u) == 0u) {
                if (ssl == nullptr) {
                    (void)send_io(c, ssl, "530 Must issue STARTTLS first\r\n");
                    continue;
                }
                const std::string want = b64_encode_str(std::string("\0alice\0s3cr3t", 13u));
                if (line.substr(11u) == want) {
                    (void)send_io(c, ssl, "235 Auth ok\r\n");
                } else {
                    (void)send_io(c, ssl, "535 Auth failed\r\n");
                }
            } else if (line == "AUTH LOGIN") {
                if (ssl == nullptr) {
                    (void)send_io(c, ssl, "530 Must issue STARTTLS first\r\n");
                    continue;
                }
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    used_auth_login_ = true;
                }
                login_stage = 1;
                (void)send_io(c, ssl, "334 VXNlcm5hbWU6\r\n");
            } else if (line.rfind("MAIL FROM", 0u) == 0u || line.rfind("RCPT TO", 0u) == 0u) {
                (void)send_io(c, ssl, "250 OK\r\n");
            } else if (line == "DATA") {
                in_data = true;
                (void)send_io(c, ssl, "354 End data\r\n");
            } else if (line == "QUIT") {
                (void)send_io(c, ssl, "221 Bye\r\n");
                break;
            } else {
                (void)send_io(c, ssl, "502 Unrecognized\r\n");
            }
        }

        if (ssl != nullptr) {
            (void)SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        ash_sock_close(c);
    }

    void run() {
        std::vector<std::thread> conns;
        while (!stopping_.load()) {
            pollfd pfd{};
            pfd.fd     = listen_fd_;
            pfd.events = POLLIN;
            if (poll(&pfd, 1u, 30) > 0) {
                sockaddr_storage ss{};
                socklen_t sl = static_cast<socklen_t>(sizeof(ss));
                ash_sock_t c = accept(listen_fd_, reinterpret_cast<sockaddr *>(&ss), &sl);
                if (c != ASH_INVALID_SOCK) {
                    conns.emplace_back([this, c]() { handle_conn(c); });
                }
            }
        }
        for (auto &t : conns) {
            if (t.joinable()) t.join();
        }
    }

    TlsMockMode       mode_;
    SSL_CTX          *ctx_       = nullptr;
    ash_sock_t        listen_fd_ = ASH_INVALID_SOCK;
    uint16_t          port_      = 0u;
    std::atomic<bool> stopping_{ false };
    std::thread       th_;
    std::mutex        mu_;
    int               ehlo_count_      = 0;
    bool              used_auth_login_ = false;
    std::string       last_code_;
};

#endif /* !_WIN32 */

} // namespace

TEST(SmtpTls, DefaultConfigFailClosedAndPortResolution) {
    ash_smtp_cfg_t zero_cfg{};
    EXPECT_EQ(zero_cfg.tls_mode, ASH_SMTP_TLS_AUTO);
    EXPECT_FALSE(zero_cfg.skip_tls_verify);

    ash_smtp_cfg_t def{};
    ash_smtp_cfg_defaults(&def);
    EXPECT_EQ(def.tls_mode, ASH_SMTP_TLS_AUTO);
    EXPECT_FALSE(def.skip_tls_verify);
    EXPECT_EQ(def.timeout_ms, 5000u);

    uint16_t port = 0u;

    def.server = "smtp.example.com";
    def.tls_mode = ASH_SMTP_TLS_SMTPS;
    EXPECT_EQ(ash_smtp_resolve_mode(&def, &port), ASH_SMTP_TLS_SMTPS);
    EXPECT_EQ(port, 465u);

    def.tls_mode = ASH_SMTP_TLS_STARTTLS;
    EXPECT_EQ(ash_smtp_resolve_mode(&def, &port), ASH_SMTP_TLS_STARTTLS);
    EXPECT_EQ(port, 587u);

    def.tls_mode = ASH_SMTP_TLS_AUTO;
    EXPECT_EQ(ash_smtp_resolve_mode(&def, &port), ASH_SMTP_TLS_NONE);
    EXPECT_EQ(port, 25u);

    def.server = "smtp.example.com:465";
    EXPECT_EQ(ash_smtp_resolve_mode(&def, &port), ASH_SMTP_TLS_SMTPS);
    EXPECT_EQ(port, 465u);

    def.server = "smtp.example.com:587";
    EXPECT_EQ(ash_smtp_resolve_mode(&def, &port), ASH_SMTP_TLS_STARTTLS);
    EXPECT_EQ(port, 587u);

    def.server = "[::1]:465";
    EXPECT_EQ(ash_smtp_resolve_mode(&def, &port), ASH_SMTP_TLS_SMTPS);
    EXPECT_EQ(port, 465u);

    def.server = "127.0.0.1:587";
    def.tls_mode = ASH_SMTP_TLS_NONE;
    EXPECT_EQ(ash_smtp_resolve_mode(&def, &port), ASH_SMTP_TLS_NONE);
    EXPECT_EQ(port, 587u);
}

TEST(SmtpTls, InputValidationAndHeaderInjectionRejected) {
    ash_smtp_cfg_t cfg{};
    ash_smtp_cfg_defaults(&cfg);
    cfg.server = "127.0.0.1:25";
    cfg.from   = "noreply@ashdesk.local";

    EXPECT_FALSE(ash_smtp_send_otp(nullptr, "user@example.com", ASH_ACC_PURPOSE_REGISTER, "123456"));
    EXPECT_FALSE(ash_smtp_send_otp(&cfg, "user@example.com\r\nBcc: evil@example.com",
                                   ASH_ACC_PURPOSE_REGISTER, "123456"));
    EXPECT_FALSE(ash_smtp_send_otp(&cfg, "user<bad>@example.com", ASH_ACC_PURPOSE_REGISTER, "123456"));
    EXPECT_FALSE(ash_smtp_send_otp(&cfg, "user@example.com", ASH_ACC_PURPOSE_REGISTER, "12345"));
    EXPECT_FALSE(ash_smtp_send_otp(&cfg, "user@example.com", ASH_ACC_PURPOSE_REGISTER, "12345a"));

    cfg.from = "bad\nfrom@ashdesk.local";
    EXPECT_FALSE(ash_smtp_send_otp(&cfg, "user@example.com", ASH_ACC_PURPOSE_REGISTER, "123456"));
}

TEST(SmtpTls, PlainLoopbackAuthPlainAndAuthLoginDelivery) {
    ASSERT_TRUE(ash_net_init());

    {
        PlainMockSmtp mock(PlainMockBehavior::kAuthPlain);
        ASSERT_NE(mock.port(), 0u);
        const std::string addr = mock.address();

        ash_smtp_cfg_t cfg{};
        ash_smtp_cfg_defaults(&cfg);
        cfg.server   = addr.c_str();
        cfg.from     = "noreply@ashdesk.local";
        cfg.user     = "smtpuser";
        cfg.pass     = "smtppass";
        cfg.tls_mode = ASH_SMTP_TLS_NONE;

        EXPECT_TRUE(ash_smtp_send_otp(&cfg, "u@example.com", ASH_ACC_PURPOSE_REGISTER, "246810"));
        EXPECT_EQ(mock.last_code(), "246810");
        EXPECT_FALSE(mock.saw_auth_login());
        mock.stop();
    }

    {
        PlainMockSmtp mock(PlainMockBehavior::kAuthLoginOnly);
        ASSERT_NE(mock.port(), 0u);
        const std::string addr = mock.address();

        ash_smtp_cfg_t cfg{};
        ash_smtp_cfg_defaults(&cfg);
        cfg.server   = addr.c_str();
        cfg.from     = "noreply@ashdesk.local";
        cfg.user     = "smtpuser";
        cfg.pass     = "smtppass";
        cfg.tls_mode = ASH_SMTP_TLS_NONE;

        EXPECT_TRUE(ash_smtp_send_otp(&cfg, "u@example.com", ASH_ACC_PURPOSE_RESET_PASSWORD, "135791"));
        EXPECT_EQ(mock.last_code(), "135791");
        EXPECT_TRUE(mock.saw_auth_login());
        mock.stop();
    }
}

TEST(SmtpTls, StarttlsFailsClosedWithoutDowngradeWhenMissingOrRejected) {
    ASSERT_TRUE(ash_net_init());

    for (PlainMockBehavior beh : { PlainMockBehavior::kNoStarttls,
                                   PlainMockBehavior::kRejectStarttls,
                                   PlainMockBehavior::kStarttlsStuffed }) {
        PlainMockSmtp mock(beh);
        ASSERT_NE(mock.port(), 0u);
        const std::string addr = mock.address();

        ash_smtp_cfg_t cfg{};
        ash_smtp_cfg_defaults(&cfg);
        cfg.server   = addr.c_str();
        cfg.from     = "noreply@ashdesk.local";
        cfg.user     = "smtpuser";
        cfg.pass     = "smtppass";
        cfg.tls_mode = ASH_SMTP_TLS_STARTTLS;

        EXPECT_FALSE(ash_smtp_send_otp(&cfg, "u@example.com", ASH_ACC_PURPOSE_REGISTER, "999888"));
        EXPECT_FALSE(mock.saw_auth_or_mail());
        mock.stop();
    }
}

#ifdef _WIN32

struct WinEphemeralCert {
    std::wstring     container_name;
    PCCERT_CONTEXT   cert = nullptr;
    std::string      cert_pem_path;

    ~WinEphemeralCert() {
        if (cert != nullptr) {
            CertFreeCertificateContext(cert);
            cert = nullptr;
        }
        if (!container_name.empty()) {
            HCRYPTPROV h_del = 0u;
            (void)CryptAcquireContextW(&h_del, container_name.c_str(), MS_ENH_RSA_AES_PROV_W,
                                       PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
        }
        if (!cert_pem_path.empty()) {
            std::error_code ec;
            std::filesystem::remove(cert_pem_path, ec);
        }
    }
};

static bool win_generate_self_signed_cert(const char *tag,
                                          const char *cn,
                                          const wchar_t *san_dns,
                                          bool include_loopback_ip,
                                          WinEphemeralCert &out) {
    static std::atomic<uint32_t> g_cert_seq{ 0u };
    const uint32_t seq = g_cert_seq.fetch_add(1u) + 1u;
    wchar_t cname[128]{};
    swprintf(cname, sizeof(cname) / sizeof(cname[0]), L"AshDeskGtest_%lu_%u",
             static_cast<unsigned long>(GetCurrentProcessId()), static_cast<unsigned>(seq));
    out.container_name = cname;

    HCRYPTPROV h_del = 0u;
    (void)CryptAcquireContextW(&h_del, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);

    HCRYPTPROV h_prov = 0u;
    if (!CryptAcquireContextW(&h_prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                              CRYPT_NEWKEYSET | CRYPT_SILENT)) {
        return false;
    }

    HCRYPTKEY h_key = 0u;
    if (!CryptGenKey(h_prov, AT_KEYEXCHANGE, (2048u << 16u) | CRYPT_EXPORTABLE, &h_key)) {
        CryptReleaseContext(h_prov, 0u);
        return false;
    }
    CryptDestroyKey(h_key);

    std::string x500 = std::string("CN=") + cn;
    BYTE subj_buf[256]{};
    DWORD subj_len = sizeof(subj_buf);
    if (!CertStrToNameA(X509_ASN_ENCODING, x500.c_str(), CERT_X500_NAME_STR, nullptr,
                        subj_buf, &subj_len, nullptr)) {
        CryptReleaseContext(h_prov, 0u);
        return false;
    }
    CERT_NAME_BLOB subj_blob{ subj_len, subj_buf };

    CRYPT_KEY_PROV_INFO kpi{};
    kpi.pwszContainerName = const_cast<LPWSTR>(out.container_name.c_str());
    kpi.pwszProvName      = const_cast<LPWSTR>(MS_ENH_RSA_AES_PROV_W);
    kpi.dwProvType        = PROV_RSA_AES;
    kpi.dwFlags           = CRYPT_SILENT;
    kpi.dwKeySpec         = AT_KEYEXCHANGE;

    CERT_ALT_NAME_ENTRY alt_entries[2]{};
    DWORD alt_count = 0u;
    if (san_dns != nullptr && san_dns[0] != L'\0') {
        alt_entries[alt_count].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
        alt_entries[alt_count].pwszDNSName     = const_cast<LPWSTR>(san_dns);
        alt_count++;
    }
    BYTE loopback_ip[4] = { 127u, 0u, 0u, 1u };
    if (include_loopback_ip) {
        alt_entries[alt_count].dwAltNameChoice          = CERT_ALT_NAME_IP_ADDRESS;
        alt_entries[alt_count].IPAddress.cbData         = 4u;
        alt_entries[alt_count].IPAddress.pbData         = loopback_ip;
        alt_count++;
    }

    BYTE *san_der = nullptr;
    DWORD san_der_len = 0u;
    CERT_ALT_NAME_INFO alt_info{ alt_count, alt_entries };
    CERT_EXTENSION exts[1]{};
    CERT_EXTENSIONS ext_list{};
    if (alt_count > 0u) {
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &alt_info,
                                 CRYPT_ENCODE_ALLOC_FLAG, nullptr, &san_der, &san_der_len)) {
            CryptReleaseContext(h_prov, 0u);
            return false;
        }
        exts[0].pszObjId        = const_cast<LPSTR>(szOID_SUBJECT_ALT_NAME2);
        exts[0].fCritical       = FALSE;
        exts[0].Value.cbData    = san_der_len;
        exts[0].Value.pbData    = san_der;
        ext_list.cExtension     = 1u;
        ext_list.rgExtension    = exts;
    }

    CRYPT_ALGORITHM_IDENTIFIER sig_alg{};
    sig_alg.pszObjId = const_cast<LPSTR>(szOID_RSA_SHA256RSA);

    PCCERT_CONTEXT ctx = CertCreateSelfSignCertificate(
        h_prov, &subj_blob, 0u, &kpi, &sig_alg, nullptr, nullptr,
        (alt_count > 0u) ? &ext_list : nullptr);
    if (san_der != nullptr) LocalFree(san_der);
    CryptReleaseContext(h_prov, 0u);
    if (ctx == nullptr) return false;

    DWORD pem_len = 0u;
    if (!CryptBinaryToStringA(ctx->pbCertEncoded, ctx->cbCertEncoded,
                              CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, nullptr, &pem_len)) {
        CertFreeCertificateContext(ctx);
        return false;
    }
    std::vector<char> pem(pem_len + 1u, '\0');
    if (!CryptBinaryToStringA(ctx->pbCertEncoded, ctx->cbCertEncoded,
                              CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, pem.data(), &pem_len)) {
        CertFreeCertificateContext(ctx);
        return false;
    }

    const std::filesystem::path pem_path =
        std::filesystem::temp_directory_path() /
        (std::string(tag) + "_" + std::to_string(GetCurrentProcessId()) + "_" + std::to_string(seq) + ".crt");
    FILE *fp = fopen(pem_path.string().c_str(), "wb");
    if (fp == nullptr) {
        CertFreeCertificateContext(ctx);
        return false;
    }
    const size_t wr = fwrite(pem.data(), 1u, pem_len, fp);
    fclose(fp);
    if (wr != pem_len) {
        CertFreeCertificateContext(ctx);
        return false;
    }

    out.cert          = ctx;
    out.cert_pem_path = pem_path.string();
    return true;
}

enum class WinTlsMockMode {
    kSmtpsAuthPlain,
    kStarttlsAuthLoginCoalesced,
    kSmtpsTls13Only,
    kStarttlsTls13Only
};

class WinSchannelMockSmtp {
public:
    WinSchannelMockSmtp(WinTlsMockMode mode, PCCERT_CONTEXT cert) : mode_(mode), cert_(cert) {
        listen_fd_ = ash_tcp_listen("127.0.0.1", 0u, false, 8);
        if (listen_fd_ != ASH_INVALID_SOCK) {
            port_ = ash_sock_bound_port(listen_fd_);
            th_   = std::thread([this]() { run(); });
        }
    }

    ~WinSchannelMockSmtp() { stop(); }

    uint16_t port() const { return port_; }

    std::string last_code() {
        std::lock_guard<std::mutex> lk(mu_);
        return last_code_;
    }

    int ehlo_count() {
        std::lock_guard<std::mutex> lk(mu_);
        return ehlo_count_;
    }

    bool used_auth_login() {
        std::lock_guard<std::mutex> lk(mu_);
        return used_auth_login_;
    }

    DWORD last_protocol() {
        std::lock_guard<std::mutex> lk(mu_);
        return last_proto_;
    }

    static bool server_tls13_supported(PCCERT_CONTEXT cert) {
#ifdef SCH_CREDENTIALS_VERSION
        TLS_PARAMETERS tp{};
        tp.grbitDisabledProtocols = static_cast<DWORD>(
            SP_PROT_SSL2_SERVER | SP_PROT_SSL3_SERVER |
            SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_1_SERVER | SP_PROT_TLS1_2_SERVER);
        SCH_CREDENTIALS sc5{};
        sc5.dwVersion      = SCH_CREDENTIALS_VERSION;
        sc5.cCreds         = 1u;
        sc5.paCred         = &cert;
        sc5.dwFlags        = SCH_CRED_NO_SYSTEM_MAPPER;
        sc5.cTlsParameters = 1u;
        sc5.pTlsParameters = &tp;
        CredHandle cred{};
        TimeStamp ts{};
        if (AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_INBOUND,
                                      nullptr, &sc5, nullptr, nullptr, &cred, &ts) == SEC_E_OK) {
            FreeCredentialsHandle(&cred);
            return true;
        }
#else
        (void)cert;
#endif
        return false;
    }

    void stop() {
        if (stop_.exchange(true)) return;
        if (th_.joinable()) th_.join();
        if (listen_fd_ != ASH_INVALID_SOCK) {
            ash_sock_close(listen_fd_);
            listen_fd_ = ASH_INVALID_SOCK;
        }
    }

private:
    struct SChannelServerSess {
        CredHandle                cred{};
        bool                      has_cred = false;
        CtxtHandle                ctxt{};
        bool                      has_ctxt = false;
        SecPkgContext_StreamSizes sizes{};
        std::vector<uint8_t>      enc_buf;
        std::string               rx_plain;

        ~SChannelServerSess() {
            if (has_ctxt) DeleteSecurityContext(&ctxt);
            if (has_cred) FreeCredentialsHandle(&cred);
        }
    };

    static bool send_raw(ash_sock_t s, const uint8_t *data, size_t len) {
        size_t off = 0u;
        while (off < len) {
            int wr = send(s, reinterpret_cast<const char *>(data + off), static_cast<int>(len - off), 0);
            if (wr <= 0) return false;
            off += static_cast<size_t>(wr);
        }
        return true;
    }

    bool accept_tls(ash_sock_t s, SChannelServerSess &sess) {
        const bool tls13_only = (mode_ == WinTlsMockMode::kSmtpsTls13Only) ||
                                (mode_ == WinTlsMockMode::kStarttlsTls13Only);
        TimeStamp ts{};
        if (tls13_only) {
#ifdef SCH_CREDENTIALS_VERSION
            TLS_PARAMETERS tp{};
            tp.grbitDisabledProtocols = static_cast<DWORD>(
                SP_PROT_SSL2_SERVER | SP_PROT_SSL3_SERVER |
                SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_1_SERVER | SP_PROT_TLS1_2_SERVER);
            SCH_CREDENTIALS sc5{};
            sc5.dwVersion      = SCH_CREDENTIALS_VERSION;
            sc5.cCreds         = 1u;
            sc5.paCred         = &cert_;
            sc5.dwFlags        = SCH_CRED_NO_SYSTEM_MAPPER;
            sc5.cTlsParameters = 1u;
            sc5.pTlsParameters = &tp;
            if (AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_INBOUND,
                                          nullptr, &sc5, nullptr, nullptr, &sess.cred, &ts) != SEC_E_OK) {
                return false;
            }
#else
            return false;
#endif
        } else {
            SCHANNEL_CRED sc{};
            sc.dwVersion = SCHANNEL_CRED_VERSION;
            sc.cCreds    = 1u;
            sc.paCred    = &cert_;
            sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
            sc.dwFlags   = SCH_CRED_NO_SYSTEM_MAPPER;
            if (AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_INBOUND,
                                          nullptr, &sc, nullptr, nullptr, &sess.cred, &ts) != SEC_E_OK) {
                return false;
            }
        }
        sess.has_cred = true;

        bool first_call = true;
        SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
        DWORD flags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |
                      ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR |
                      ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

        while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (st == SEC_E_INCOMPLETE_MESSAGE || sess.enc_buf.empty()) {
                uint8_t tmp[16384];
                int rd = recv(s, reinterpret_cast<char *>(tmp), static_cast<int>(sizeof(tmp)), 0);
                if (rd <= 0) return false;
                sess.enc_buf.insert(sess.enc_buf.end(), tmp, tmp + rd);
            }

            SecBuffer in_bufs[2]{};
            in_bufs[0].pvBuffer   = sess.enc_buf.data();
            in_bufs[0].cbBuffer   = static_cast<unsigned long>(sess.enc_buf.size());
            in_bufs[0].BufferType = SECBUFFER_TOKEN;
            in_bufs[1].BufferType = SECBUFFER_EMPTY;
            SecBufferDesc in_desc{ SECBUFFER_VERSION, 2u, in_bufs };

            SecBuffer out_bufs[1]{};
            out_bufs[0].BufferType = SECBUFFER_TOKEN;
            SecBufferDesc out_desc{ SECBUFFER_VERSION, 1u, out_bufs };

            DWORD out_flags = 0u;
            st = AcceptSecurityContext(&sess.cred, first_call ? nullptr : &sess.ctxt,
                                       &in_desc, flags, SECURITY_NATIVE_DREP,
                                       &sess.ctxt, &out_desc, &out_flags, &ts);

            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                if (out_bufs[0].pvBuffer != nullptr) FreeContextBuffer(out_bufs[0].pvBuffer);
                continue;
            }
            if (first_call && ((st == SEC_E_OK) || (st == SEC_I_CONTINUE_NEEDED))) {
                sess.has_ctxt = true;
            }
            first_call = false;

            if (out_bufs[0].cbBuffer > 0u && out_bufs[0].pvBuffer != nullptr) {
                const bool sent = send_raw(s, static_cast<const uint8_t *>(out_bufs[0].pvBuffer),
                                           out_bufs[0].cbBuffer);
                FreeContextBuffer(out_bufs[0].pvBuffer);
                if (!sent) return false;
            } else if (out_bufs[0].pvBuffer != nullptr) {
                FreeContextBuffer(out_bufs[0].pvBuffer);
            }

            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) return false;

            if (in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0u &&
                in_bufs[1].cbBuffer <= sess.enc_buf.size()) {
                const size_t keep = static_cast<size_t>(in_bufs[1].cbBuffer);
                sess.enc_buf.erase(sess.enc_buf.begin(),
                                   sess.enc_buf.end() - static_cast<std::ptrdiff_t>(keep));
            } else {
                sess.enc_buf.clear();
            }
        }

        if (st != SEC_E_OK) return false;
        SecPkgContext_ConnectionInfo ci{};
        if (QueryContextAttributesW(&sess.ctxt, SECPKG_ATTR_CONNECTION_INFO, &ci) == SEC_E_OK) {
            std::lock_guard<std::mutex> lk(mu_);
            last_proto_ = ci.dwProtocol;
        }
        return QueryContextAttributesW(&sess.ctxt, SECPKG_ATTR_STREAM_SIZES, &sess.sizes) == SEC_E_OK;
    }

    static bool encrypt_record(SChannelServerSess &sess, const std::string &str, std::vector<uint8_t> &out) {
        const size_t hdr = sess.sizes.cbHeader;
        const size_t trl = sess.sizes.cbTrailer;
        std::vector<uint8_t> buf(hdr + str.size() + trl);
        if (!str.empty()) std::memcpy(buf.data() + hdr, str.data(), str.size());

        SecBuffer bufs[4]{};
        bufs[0] = { static_cast<unsigned long>(hdr), SECBUFFER_STREAM_HEADER, buf.data() };
        bufs[1] = { static_cast<unsigned long>(str.size()), SECBUFFER_DATA, buf.data() + hdr };
        bufs[2] = { static_cast<unsigned long>(trl), SECBUFFER_STREAM_TRAILER, buf.data() + hdr + str.size() };
        bufs[3] = { 0u, SECBUFFER_EMPTY, nullptr };
        SecBufferDesc desc{ SECBUFFER_VERSION, 4u, bufs };
        if (EncryptMessage(&sess.ctxt, 0u, &desc, 0u) != SEC_E_OK) return false;
        const size_t total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
        out.insert(out.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(total));
        return true;
    }

    bool send_io(ash_sock_t s, SChannelServerSess *sess, const std::string &str) {
        if (sess == nullptr) return send_raw(s, reinterpret_cast<const uint8_t *>(str.data()), str.size());
        std::vector<uint8_t> rec;
        if (!encrypt_record(*sess, str, rec)) return false;
        return send_raw(s, rec.data(), rec.size());
    }

    bool send_coalesced_two_records(ash_sock_t s, SChannelServerSess *sess,
                                    const std::string &r1, const std::string &r2) {
        if (sess == nullptr) return send_io(s, nullptr, r1 + r2);
        std::vector<uint8_t> combined;
        if (!encrypt_record(*sess, r1, combined)) return false;
        if (!encrypt_record(*sess, r2, combined)) return false;
        return send_raw(s, combined.data(), combined.size());
    }

    bool recv_line_io(ash_sock_t s, SChannelServerSess *sess, std::string &out) {
        if (sess == nullptr) return tcp_recv_line(s, out);
        out.clear();
        for (;;) {
            const size_t nl = sess->rx_plain.find('\n');
            if (nl != std::string::npos) {
                out = sess->rx_plain.substr(0u, nl);
                sess->rx_plain.erase(0u, nl + 1u);
                if (!out.empty() && out.back() == '\r') out.pop_back();
                return true;
            }
            if (!sess->enc_buf.empty()) {
                SecBuffer bufs[4]{};
                bufs[0] = { static_cast<unsigned long>(sess->enc_buf.size()), SECBUFFER_DATA, sess->enc_buf.data() };
                bufs[1].BufferType = SECBUFFER_EMPTY;
                bufs[2].BufferType = SECBUFFER_EMPTY;
                bufs[3].BufferType = SECBUFFER_EMPTY;
                SecBufferDesc desc{ SECBUFFER_VERSION, 4u, bufs };
                SECURITY_STATUS st = DecryptMessage(&sess->ctxt, &desc, 0u, nullptr);
                if (st == SEC_E_OK) {
                    const char *plain = nullptr;
                    size_t got = 0u;
                    const uint8_t *extra_ptr = nullptr;
                    size_t extra = 0u;
                    for (int i = 0; i < 4; ++i) {
                        if (bufs[i].BufferType == SECBUFFER_DATA) {
                            plain = static_cast<const char *>(bufs[i].pvBuffer);
                            got   = static_cast<size_t>(bufs[i].cbBuffer);
                        } else if (bufs[i].BufferType == SECBUFFER_EXTRA) {
                            extra_ptr = static_cast<const uint8_t *>(bufs[i].pvBuffer);
                            extra     = static_cast<size_t>(bufs[i].cbBuffer);
                        }
                    }
                    if (got > 0u && plain != nullptr) sess->rx_plain.append(plain, got);
                    if (extra > 0u && extra_ptr != nullptr && extra <= sess->enc_buf.size()) {
                        const size_t off = static_cast<size_t>(extra_ptr - sess->enc_buf.data());
                        sess->enc_buf.erase(sess->enc_buf.begin(),
                                           sess->enc_buf.begin() + static_cast<std::ptrdiff_t>(off));
                        sess->enc_buf.resize(extra);
                    } else {
                        sess->enc_buf.clear();
                    }
                    continue;
                }
                if (st != SEC_E_INCOMPLETE_MESSAGE) return false;
            }
            uint8_t tmp[16384];
            int rd = recv(s, reinterpret_cast<char *>(tmp), static_cast<int>(sizeof(tmp)), 0);
            if (rd <= 0) return false;
            sess->enc_buf.insert(sess->enc_buf.end(), tmp, tmp + rd);
        }
    }

    void handle_conn(ash_sock_t c) {
        SChannelServerSess tls_sess;
        SChannelServerSess *active = nullptr;

        if (mode_ == WinTlsMockMode::kSmtpsAuthPlain || mode_ == WinTlsMockMode::kSmtpsTls13Only) {
            if (!accept_tls(c, tls_sess)) {
                ash_sock_close(c);
                return;
            }
            active = &tls_sess;
        }

        (void)send_io(c, active, "220 tls-mock ESMTP\r\n");

        std::string line;
        bool in_data = false;
        int login_stage = 0;
        std::string data_buf;
        std::string got_user, got_pass;

        while (recv_line_io(c, active, line)) {
            if (in_data) {
                if (line == ".") {
                    in_data = false;
                    const std::string tag = "Subject: AshDesk Verification Code: ";
                    const size_t pos = data_buf.find(tag);
                    if (pos != std::string::npos && pos + tag.size() + 6u <= data_buf.size()) {
                        std::lock_guard<std::mutex> lk(mu_);
                        last_code_ = data_buf.substr(pos + tag.size(), 6u);
                    }
                    (void)send_io(c, active, "250 Queued\r\n");
                    data_buf.clear();
                } else {
                    data_buf += line + "\n";
                }
                continue;
            }

            if (login_stage == 1) {
                got_user = line;
                login_stage = 2;
                (void)send_io(c, active, "334 UGFzc3dvcmQ6\r\n");
                continue;
            }
            if (login_stage == 2) {
                got_pass = line;
                login_stage = 0;
                if (got_user == b64_encode_str("alice") && got_pass == b64_encode_str("s3cr3t")) {
                    (void)send_io(c, active, "235 Auth ok\r\n");
                } else {
                    (void)send_io(c, active, "535 Auth failed\r\n");
                }
                continue;
            }

            if (line.rfind("EHLO", 0u) == 0u) {
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    ehlo_count_++;
                }
                if (active == nullptr) {
                    (void)send_io(c, active, "250-tls-mock\r\n250 STARTTLS\r\n");
                } else if (mode_ == WinTlsMockMode::kSmtpsAuthPlain ||
                           mode_ == WinTlsMockMode::kSmtpsTls13Only) {
                    (void)send_io(c, active, "250-tls-mock\r\n250 AUTH PLAIN\r\n");
                } else {
                    /* Send two back-to-back TLS records in one TCP send to exercise SECBUFFER_EXTRA */
                    (void)send_coalesced_two_records(c, active, "250-tls-mock\r\n", "250 AUTH LOGIN\r\n");
                }
            } else if (line == "STARTTLS" && active == nullptr) {
                if (!send_io(c, nullptr, "220 Ready to start TLS\r\n")) break;
                if (!accept_tls(c, tls_sess)) break;
                active = &tls_sess;
            } else if (line.rfind("AUTH PLAIN ", 0u) == 0u) {
                if (active == nullptr) {
                    (void)send_io(c, active, "530 Must issue STARTTLS first\r\n");
                    continue;
                }
                const std::string want = b64_encode_str(std::string("\0alice\0s3cr3t", 13u));
                if (line.substr(11u) == want) {
                    (void)send_io(c, active, "235 Auth ok\r\n");
                } else {
                    (void)send_io(c, active, "535 Auth failed\r\n");
                }
            } else if (line == "AUTH LOGIN") {
                if (active == nullptr) {
                    (void)send_io(c, active, "530 Must issue STARTTLS first\r\n");
                    continue;
                }
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    used_auth_login_ = true;
                }
                login_stage = 1;
                (void)send_io(c, active, "334 VXNlcm5hbWU6\r\n");
            } else if (line.rfind("MAIL FROM", 0u) == 0u || line.rfind("RCPT TO", 0u) == 0u) {
                (void)send_io(c, active, "250 OK\r\n");
            } else if (line == "DATA") {
                in_data = true;
                data_buf.clear();
                (void)send_io(c, active, "354 End data with <CR><LF>.<CR><LF>\r\n");
            } else if (line == "QUIT") {
                (void)send_io(c, active, "221 Bye\r\n");
                break;
            } else {
                (void)send_io(c, active, "500 Unknown\r\n");
            }
        }
        ash_sock_close(c);
    }

    void run() {
        while (!stop_.load()) {
            WSAPOLLFD pfd{};
            pfd.fd     = listen_fd_;
            pfd.events = POLLRDNORM;
            int rc = WSAPoll(&pfd, 1u, 30);
            if (rc <= 0) continue;
            ash_sock_t c = accept(listen_fd_, nullptr, nullptr);
            if (c == ASH_INVALID_SOCK) continue;
            u_long nb = 0UL;
            (void)ioctlsocket(c, (long)FIONBIO, &nb);
            handle_conn(c);
        }
    }

    WinTlsMockMode    mode_;
    PCCERT_CONTEXT    cert_;
    ash_sock_t        listen_fd_ = ASH_INVALID_SOCK;
    uint16_t          port_      = 0u;
    std::atomic<bool> stop_{ false };
    std::thread       th_;
    std::mutex        mu_;
    std::string       last_code_;
    int               ehlo_count_      = 0;
    bool              used_auth_login_ = false;
    DWORD             last_proto_      = 0u;
};

TEST(SmtpTls, WindowsSchannelSmtpsStarttlsExtraBufferAndVerificationGuards) {
    ASSERT_TRUE(ash_net_init());

    WinEphemeralCert good_cert;
    ASSERT_TRUE(win_generate_self_signed_cert("ash_winsmtp_good", "localhost", L"localhost", true, good_cert));

    /* 1. SMTPS + AUTH PLAIN + ca_file + skip_tls_verify */
    {
        WinSchannelMockSmtp mock(WinTlsMockMode::kSmtpsAuthPlain, good_cert.cert);
        ASSERT_NE(mock.port(), 0u);
        const std::string ip_addr = "127.0.0.1:" + std::to_string(mock.port());
        const std::string lo_addr = "localhost:" + std::to_string(mock.port());

        ash_smtp_cfg_t cfg_untrusted{};
        ash_smtp_cfg_defaults(&cfg_untrusted);
        cfg_untrusted.server   = ip_addr.c_str();
        cfg_untrusted.from     = "noreply@ashdesk.local";
        cfg_untrusted.user     = "alice";
        cfg_untrusted.pass     = "s3cr3t";
        cfg_untrusted.tls_mode = ASH_SMTP_TLS_SMTPS;
        EXPECT_FALSE(ash_smtp_send_otp(&cfg_untrusted, "bob@example.com", ASH_ACC_PURPOSE_REGISTER, "112233"));

        ash_smtp_cfg_t cfg_ok = cfg_untrusted;
        cfg_ok.ca_file = good_cert.cert_pem_path.c_str();
        EXPECT_TRUE(ash_smtp_send_otp(&cfg_ok, "bob@example.com", ASH_ACC_PURPOSE_REGISTER, "445566"));
        EXPECT_EQ(mock.last_code(), "445566");

        cfg_ok.server = lo_addr.c_str();
        EXPECT_TRUE(ash_smtp_send_otp(&cfg_ok, "bob@example.com", ASH_ACC_PURPOSE_RESET_PASSWORD, "778899"));
        EXPECT_EQ(mock.last_code(), "778899");

        cfg_untrusted.skip_tls_verify = true;
        EXPECT_TRUE(ash_smtp_send_otp(&cfg_untrusted, "bob@example.com", ASH_ACC_PURPOSE_REGISTER, "102030"));
        EXPECT_EQ(mock.last_code(), "102030");
        mock.stop();
    }

    /* 2. STARTTLS + coalesced TLS records (SECBUFFER_EXTRA > 0) + re-EHLO + AUTH LOGIN */
    {
        WinSchannelMockSmtp mock(WinTlsMockMode::kStarttlsAuthLoginCoalesced, good_cert.cert);
        ASSERT_NE(mock.port(), 0u);
        const std::string lo_addr = "localhost:" + std::to_string(mock.port());

        ash_smtp_cfg_t cfg{};
        ash_smtp_cfg_defaults(&cfg);
        cfg.server   = lo_addr.c_str();
        cfg.from     = "noreply@ashdesk.local";
        cfg.user     = "alice";
        cfg.pass     = "s3cr3t";
        cfg.tls_mode = ASH_SMTP_TLS_STARTTLS;
        cfg.ca_file  = good_cert.cert_pem_path.c_str();

        ASSERT_TRUE(ash_smtp_send_otp(&cfg, "carol@example.com", ASH_ACC_PURPOSE_REGISTER, "654321"));
        EXPECT_EQ(mock.last_code(), "654321");
        EXPECT_EQ(mock.ehlo_count(), 2);
        EXPECT_TRUE(mock.used_auth_login());
        mock.stop();
    }

    /* 3. Hostname mismatch rejected even when custom ca_file is trusted */
    {
        WinEphemeralCert wrong_cert;
        ASSERT_TRUE(win_generate_self_signed_cert("ash_winsmtp_wrong", "wrong.example.com",
                                                  L"wrong.example.com", false, wrong_cert));
        WinSchannelMockSmtp wrong_mock(WinTlsMockMode::kSmtpsAuthPlain, wrong_cert.cert);
        ASSERT_NE(wrong_mock.port(), 0u);
        const std::string lo_addr = "localhost:" + std::to_string(wrong_mock.port());

        ash_smtp_cfg_t cfg{};
        ash_smtp_cfg_defaults(&cfg);
        cfg.server   = lo_addr.c_str();
        cfg.from     = "noreply@ashdesk.local";
        cfg.user     = "alice";
        cfg.pass     = "s3cr3t";
        cfg.tls_mode = ASH_SMTP_TLS_SMTPS;
        cfg.ca_file  = wrong_cert.cert_pem_path.c_str();
        EXPECT_FALSE(ash_smtp_send_otp(&cfg, "carol@example.com", ASH_ACC_PURPOSE_REGISTER, "654321"));
        wrong_mock.stop();
    }

    /* 4. Native TLS 1.3-only SMTPS & STARTTLS negotiation + post-handshake ticket handling */
    if (WinSchannelMockSmtp::server_tls13_supported(good_cert.cert)) {
        {
            WinSchannelMockSmtp mock13(WinTlsMockMode::kSmtpsTls13Only, good_cert.cert);
            ASSERT_NE(mock13.port(), 0u);
            const std::string lo_addr = "localhost:" + std::to_string(mock13.port());

            ash_smtp_cfg_t cfg{};
            ash_smtp_cfg_defaults(&cfg);
            cfg.server   = lo_addr.c_str();
            cfg.from     = "noreply@ashdesk.local";
            cfg.user     = "alice";
            cfg.pass     = "s3cr3t";
            cfg.tls_mode = ASH_SMTP_TLS_SMTPS;
            cfg.ca_file  = good_cert.cert_pem_path.c_str();

            if (ash_smtp_send_otp(&cfg, "tls13@example.com", ASH_ACC_PURPOSE_REGISTER, "131313")) {
                EXPECT_EQ(mock13.last_code(), "131313");
#ifdef SP_PROT_TLS1_3_SERVER
                EXPECT_EQ(mock13.last_protocol(), static_cast<DWORD>(SP_PROT_TLS1_3_SERVER));
#endif
            } else {
                /* Windows OS builds where TLS 1.3 Server role is disabled in registry fail AcceptSecurityContext */
                EXPECT_EQ(mock13.last_protocol(), 0u);
            }
            mock13.stop();
        }
        {
            WinSchannelMockSmtp mock13_stls(WinTlsMockMode::kStarttlsTls13Only, good_cert.cert);
            ASSERT_NE(mock13_stls.port(), 0u);
            const std::string lo_addr = "localhost:" + std::to_string(mock13_stls.port());

            ash_smtp_cfg_t cfg{};
            ash_smtp_cfg_defaults(&cfg);
            cfg.server   = lo_addr.c_str();
            cfg.from     = "noreply@ashdesk.local";
            cfg.user     = "alice";
            cfg.pass     = "s3cr3t";
            cfg.tls_mode = ASH_SMTP_TLS_STARTTLS;
            cfg.ca_file  = good_cert.cert_pem_path.c_str();

            if (ash_smtp_send_otp(&cfg, "tls13s@example.com", ASH_ACC_PURPOSE_RESET_PASSWORD, "313131")) {
                EXPECT_EQ(mock13_stls.last_code(), "313131");
                EXPECT_EQ(mock13_stls.ehlo_count(), 2);
                EXPECT_TRUE(mock13_stls.used_auth_login());
#ifdef SP_PROT_TLS1_3_SERVER
                EXPECT_EQ(mock13_stls.last_protocol(), static_cast<DWORD>(SP_PROT_TLS1_3_SERVER));
#endif
            } else {
                EXPECT_EQ(mock13_stls.last_protocol(), 0u);
            }
            mock13_stls.stop();
        }
    }
}

#else /* !_WIN32 */

TEST(SmtpTls, SmtpsHandshakeCustomCaAuthPlainAndVerificationGuards) {
    ASSERT_TRUE(ash_net_init());

    EphemeralCert good_cert;
    ASSERT_TRUE(generate_self_signed_cert("ash_smtp_good", "localhost", "DNS:localhost,IP:127.0.0.1", good_cert));

    TlsMockSmtp mock(TlsMockMode::kSmtpsAuthPlain, good_cert.cert_pem_path, good_cert.key_pem_path);
    ASSERT_NE(mock.port(), 0u);
    const std::string ip_addr = "127.0.0.1:" + std::to_string(mock.port());
    const std::string lo_addr = "localhost:" + std::to_string(mock.port());

    /* 1. Untrusted self-signed cert rejected when skip_tls_verify == false and ca_file == nullptr */
    ash_smtp_cfg_t cfg_untrusted{};
    ash_smtp_cfg_defaults(&cfg_untrusted);
    cfg_untrusted.server   = ip_addr.c_str();
    cfg_untrusted.from     = "noreply@ashdesk.local";
    cfg_untrusted.user     = "alice";
    cfg_untrusted.pass     = "s3cr3t";
    cfg_untrusted.tls_mode = ASH_SMTP_TLS_SMTPS;
    EXPECT_FALSE(ash_smtp_send_otp(&cfg_untrusted, "bob@example.com", ASH_ACC_PURPOSE_REGISTER, "112233"));

    /* 2. Custom ca_file + IP SAN succeeds */
    ash_smtp_cfg_t cfg_ok = cfg_untrusted;
    cfg_ok.ca_file = good_cert.cert_pem_path.c_str();
    EXPECT_TRUE(ash_smtp_send_otp(&cfg_ok, "bob@example.com", ASH_ACC_PURPOSE_REGISTER, "445566"));
    EXPECT_EQ(mock.last_code(), "445566");

    /* 3. Custom ca_file + DNS:localhost SNI succeeds */
    cfg_ok.server = lo_addr.c_str();
    EXPECT_TRUE(ash_smtp_send_otp(&cfg_ok, "bob@example.com", ASH_ACC_PURPOSE_RESET_PASSWORD, "778899"));
    EXPECT_EQ(mock.last_code(), "778899");

    /* 4. Explicit skip_tls_verify == true succeeds without ca_file */
    cfg_untrusted.skip_tls_verify = true;
    EXPECT_TRUE(ash_smtp_send_otp(&cfg_untrusted, "bob@example.com", ASH_ACC_PURPOSE_REGISTER, "102030"));
    EXPECT_EQ(mock.last_code(), "102030");

    mock.stop();
}

TEST(SmtpTls, StarttlsUpgradeReEhloAuthLoginAndHostnameMismatchRejection) {
    ASSERT_TRUE(ash_net_init());

    EphemeralCert good_cert;
    ASSERT_TRUE(generate_self_signed_cert("ash_smtp_stls", "localhost", "DNS:localhost,IP:127.0.0.1", good_cert));

    TlsMockSmtp mock(TlsMockMode::kStarttlsAuthLogin, good_cert.cert_pem_path, good_cert.key_pem_path);
    ASSERT_NE(mock.port(), 0u);
    const std::string lo_addr = "localhost:" + std::to_string(mock.port());

    ash_smtp_cfg_t cfg{};
    ash_smtp_cfg_defaults(&cfg);
    cfg.server   = lo_addr.c_str();
    cfg.from     = "noreply@ashdesk.local";
    cfg.user     = "alice";
    cfg.pass     = "s3cr3t";
    cfg.tls_mode = ASH_SMTP_TLS_STARTTLS;
    cfg.ca_file  = good_cert.cert_pem_path.c_str();

    ASSERT_TRUE(ash_smtp_send_otp(&cfg, "carol@example.com", ASH_ACC_PURPOSE_REGISTER, "654321"));
    EXPECT_EQ(mock.last_code(), "654321");
    EXPECT_EQ(mock.ehlo_count(), 2); /* EHLO before STARTTLS + EHLO after TLS upgrade */
    EXPECT_TRUE(mock.used_auth_login());
    mock.stop();

    /* Wrong hostname SAN rejected even when CA is trusted */
    EphemeralCert wrong_cert;
    ASSERT_TRUE(generate_self_signed_cert("ash_smtp_wrong", "wrong.example.com", "DNS:wrong.example.com", wrong_cert));
    TlsMockSmtp wrong_mock(TlsMockMode::kStarttlsAuthLogin, wrong_cert.cert_pem_path, wrong_cert.key_pem_path);
    ASSERT_NE(wrong_mock.port(), 0u);
    const std::string wrong_addr = "localhost:" + std::to_string(wrong_mock.port());

    cfg.server  = wrong_addr.c_str();
    cfg.ca_file = wrong_cert.cert_pem_path.c_str();
    EXPECT_FALSE(ash_smtp_send_otp(&cfg, "carol@example.com", ASH_ACC_PURPOSE_REGISTER, "654321"));
    wrong_mock.stop();
}

#endif /* !_WIN32 */
