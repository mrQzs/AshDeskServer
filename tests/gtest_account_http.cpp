#include <gtest/gtest.h>

#include "ash_account.h"
#include "ash_common.h"
#include "ash_crypto.h"
#include "ash_http_account.h"
#include "ash_server.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

struct HttpResp {
    int         status = 0;
    std::string headers;
    std::string body;
};

ash_sock_t connect_loopback_tcp(uint16_t port) {
    ash_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == ASH_INVALID_SOCK) return ASH_INVALID_SOCK;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, reinterpret_cast<const sockaddr *>(&addr), static_cast<socklen_t>(sizeof(addr))) != 0) {
        ash_sock_close(s);
        return ASH_INVALID_SOCK;
    }
    return s;
}

bool send_raw_all(ash_sock_t s, const char *p, size_t len) {
    size_t off = 0u;
    while (off < len) {
        size_t rem = len - off;
#ifdef _WIN32
        int wr = send(s, p + off, static_cast<int>(rem), 0);
#else
        ssize_t wr = send(s, p + off, rem, 0);
#endif
        if (wr <= 0) return false;
        off += static_cast<size_t>(wr);
    }
    return true;
}

/* Sends `prefix`, then one byte every 100 ms. Returns how long the server took to close the connection, or -1 if it was
 * still open after give_up_ms. The server never answers a half-sent request, so "readable" means "closed". */
int64_t drip_until_closed_ms(uint16_t port, const std::string &prefix, int64_t give_up_ms) {
    ash_sock_t s = connect_loopback_tcp(port);
    if (s == ASH_INVALID_SOCK) return -2;
    (void)send_raw_all(s, prefix.data(), prefix.size());
    const auto t0 = std::chrono::steady_clock::now();
    int64_t result = -1;
    for (;;) {
        const int64_t elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        if (elapsed >= give_up_ms) break;
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s, &rf);
        timeval tv{};
        tv.tv_usec = 100 * 1000;
        if (select(static_cast<int>(s) + 1, &rf, nullptr, nullptr, &tv) > 0) {
            result = elapsed;
            break;
        }
        (void)send_raw_all(s, "a", 1u);
    }
    ash_sock_close(s);
    return result;
}

HttpResp http_raw_exchange(uint16_t port, const std::string &raw_request) {
    HttpResp out{};
    ash_sock_t s = connect_loopback_tcp(port);
    if (s == ASH_INVALID_SOCK) return out;
    (void)send_raw_all(s, raw_request.data(), raw_request.size());

    std::string raw;
    char buf[4096];
    for (;;) {
#ifdef _WIN32
        int rd = recv(s, buf, static_cast<int>(sizeof(buf)), 0);
#else
        ssize_t rd = recv(s, buf, sizeof(buf), 0);
#endif
        if (rd <= 0) break;
        raw.append(buf, static_cast<size_t>(rd));
    }
    ash_sock_close(s);

    const size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return out;
    out.headers = raw.substr(0u, sep);
    out.body    = raw.substr(sep + 4u);
    const size_t sp = out.headers.find(' ');
    if (sp != std::string::npos) {
        out.status = std::atoi(out.headers.c_str() + sp + 1u);
    }
    return out;
}

HttpResp http_call(uint16_t port,
                   const std::string &method,
                   const std::string &path,
                   const std::string &body,
                   const std::string &extra_headers = {}) {
    std::string req = method + " " + path + " HTTP/1.1\r\n"
                      "Host: 127.0.0.1:" + std::to_string(port) + "\r\n"
                      "Connection: close\r\n" +
                      extra_headers;
    if (!body.empty() || method == "POST" || method == "PUT") {
        req += "Content-Type: application/json\r\n"
               "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n" + body;
    return http_raw_exchange(port, req);
}

std::string json_get_str(const std::string &json, const std::string &key) {
    const std::string needle = "\"" + key + "\":\"";
    const size_t pos = json.find(needle);
    if (pos == std::string::npos) return {};
    const size_t start = pos + needle.size();
    const size_t end   = json.find('"', start);
    if (end == std::string::npos) return {};
    return json.substr(start, end - start);
}

uint64_t json_get_u64(const std::string &json, const std::string &key) {
    const std::string needle = "\"" + key + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string::npos) return 0ULL;
    return std::strtoull(json.c_str() + pos + needle.size(), nullptr, 10);
}

std::string to_b64(const uint8_t *data, size_t len) {
    char buf[256]{};
    const size_t n = ash_base64_encode(data, len, true, buf, sizeof(buf));
    return std::string(buf, n);
}

class MockSmtpServer {
public:
    explicit MockSmtpServer(uint32_t greeting_delay_ms = 0u)
        : delay_ms_(greeting_delay_ms) {
        listen_fd_ = ash_tcp_listen("127.0.0.1", 0u, false, 16);
        if (listen_fd_ != ASH_INVALID_SOCK) {
            port_ = ash_sock_bound_port(listen_fd_);
            th_   = std::thread([this]() { run(); });
        }
    }

    ~MockSmtpServer() {
        stop();
    }

    uint16_t port() const { return port_; }
    std::string address() const { return "127.0.0.1:" + std::to_string(port_); }

    std::string last_code() {
        std::lock_guard<std::mutex> lk(mu_);
        return last_code_;
    }

    int received_count() {
        std::lock_guard<std::mutex> lk(mu_);
        return count_;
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
    static bool recv_line(ash_sock_t c, std::string &line) {
        line.clear();
        char ch = 0;
        while (line.size() < 2048u) {
#ifdef _WIN32
            int rd = recv(c, &ch, 1, 0);
#else
            ssize_t rd = recv(c, &ch, 1u, 0);
#endif
            if (rd <= 0) return false;
            if (ch == '\r') continue;
            if (ch == '\n') return true;
            line.push_back(ch);
        }
        return false;
    }

    void handle_conn(ash_sock_t c) {
        if (delay_ms_ > 0u) {
            ash_sleep_ms(delay_ms_);
            if (stopping_.load()) {
                ash_sock_close(c);
                return;
            }
        }
        send_raw_all(c, "220 mock-smtp ready\r\n", 21u);
        std::string line;
        bool in_data = false;
        std::string data_buf;
        while (recv_line(c, line)) {
            if (!in_data) {
                if (line.rfind("EHLO", 0u) == 0u || line.rfind("HELO", 0u) == 0u) {
                    send_raw_all(c, "250 OK\r\n", 8u);
                } else if (line.rfind("MAIL FROM", 0u) == 0u || line.rfind("RCPT TO", 0u) == 0u) {
                    send_raw_all(c, "250 OK\r\n", 8u);
                } else if (line == "DATA") {
                    in_data = true;
                    send_raw_all(c, "354 End data with <CR><LF>.<CR><LF>\r\n", 37u);
                } else if (line == "QUIT") {
                    send_raw_all(c, "221 Bye\r\n", 9u);
                    break;
                } else {
                    send_raw_all(c, "250 OK\r\n", 8u);
                }
            } else {
                if (line == ".") {
                    in_data = false;
                    const std::string tag = "Subject: AshDesk Verification Code: ";
                    const size_t pos = data_buf.find(tag);
                    if (pos != std::string::npos && pos + tag.size() + 6u <= data_buf.size()) {
                        std::lock_guard<std::mutex> lk(mu_);
                        last_code_ = data_buf.substr(pos + tag.size(), 6u);
                        count_++;
                    }
                    send_raw_all(c, "250 Queued\r\n", 12u);
                    data_buf.clear();
                } else {
                    data_buf += line + "\n";
                }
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
                    u_long nonblock = 0UL;
                    (void)ioctlsocket(c, (long)FIONBIO, &nonblock);
#endif
                    conns.emplace_back([this, c]() { handle_conn(c); });
                }
            }
        }
        for (auto &t : conns) {
            if (t.joinable()) t.join();
        }
    }

    ash_sock_t        listen_fd_ = ASH_INVALID_SOCK;
    uint16_t          port_      = 0u;
    uint32_t          delay_ms_  = 0u;
    std::atomic<bool> stopping_{ false };
    std::thread       th_;
    std::mutex        mu_;
    std::string       last_code_;
    int               count_     = 0;
};

} // namespace

TEST(AccountHttpEndpoints, AllTwelveRestRoutesAndMetaTermsPrivacyMetricsWorkEndToEnd) {
    ASSERT_TRUE(ash_net_init());
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_http_acc.db";
    std::error_code ec;
    fs::remove(db_file, ec);
    const std::string db_str = db_file.string();

    MockSmtpServer smtp(0u);
    ASSERT_NE(smtp.port(), 0u);
    const std::string smtp_addr = smtp.address();

    ash_server_cfg_t cfg{};
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip              = "127.0.0.1";
    cfg.udp_port             = 0u;
    cfg.enable_nat_probe     = false;
    cfg.metrics_port         = 65535u;
    cfg.account_port         = 65535u;
    cfg.account_bind_ip      = "127.0.0.1";
    cfg.account_db_path      = db_str.c_str();
    cfg.smtp_server          = smtp_addr.c_str();
    cfg.smtp_from            = "noreply@ashdesk.local";
    cfg.terms_url            = "https://example.org/terms";
    cfg.privacy_url          = "https://example.org/privacy";
    cfg.account_pbkdf2_iters = 1000u;

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const uint16_t acc_port = ash_server_account_port(srv);
    const uint16_t met_port = ash_server_metrics_port(srv);
    ASSERT_NE(acc_port, 0u);
    ASSERT_NE(met_port, 0u);

    /* 1. GET /api/v1/account/meta + /terms + /privacy */
    const HttpResp r_meta = http_call(acc_port, "GET", "/api/v1/account/meta", "");
    EXPECT_EQ(r_meta.status, 200);
    EXPECT_EQ(json_get_str(r_meta.body, "terms_url"), "https://example.org/terms");
    EXPECT_EQ(json_get_str(r_meta.body, "privacy_url"), "https://example.org/privacy");
    EXPECT_EQ(http_call(acc_port, "GET", "/terms", "").status, 200);
    EXPECT_EQ(http_call(acc_port, "GET", "/privacy", "").status, 200);

    /* 2. POST /send-code -> Mock SMTP captures 6-digit code */
    const HttpResp r_sc = http_call(acc_port, "POST", "/api/v1/account/send-code",
                                    "{\"email\":\"alex@example.com\",\"purpose\":\"register\"}");
    ASSERT_EQ(r_sc.status, 200);
    for (int waited_ms = 0; (smtp.received_count() < 1) && (waited_ms < 5000); waited_ms += 10) {
        ash_sleep_ms(10u);
    }
    EXPECT_EQ(smtp.received_count(), 1);
    const std::string code1 = smtp.last_code();
    ASSERT_EQ(code1.size(), 6u);

    /* 3. POST /register */
    uint8_t salt[16];
    uint8_t ver1[32];
    uint8_t env1[24];
    std::memset(salt, 0x11u, sizeof(salt));
    std::memset(ver1, 0x22u, sizeof(ver1));
    std::memset(env1, 0x33u, sizeof(env1));
    const std::string reg_body =
        "{\"email\":\"alex@example.com\",\"code\":\"" + code1 + "\","
        "\"kdf\":{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(salt, 16u) + "\",\"m\":32768,\"t\":6,\"p\":4},"
        "\"auth_verifier\":\"" + to_b64(ver1, 32u) + "\","
        "\"cfg_key_envelope\":\"" + to_b64(env1, 24u) + "\","
        "\"cfg_key_epoch\":1,"
        "\"device\":{\"device_id\":\"dev-win-1\",\"device_name\":\"WinPC\",\"device_code\":\"123456789\",\"platform\":\"windows\"},"
        "\"keep_signed_in\":true}";
    const HttpResp r_reg = http_call(acc_port, "POST", "/api/v1/account/register", reg_body);
    ASSERT_EQ(r_reg.status, 200);
    EXPECT_EQ(json_get_u64(r_reg.body, "cfg_key_epoch"), 1ULL);
    const std::string tokA = json_get_str(r_reg.body, "access_token");
    const std::string refA = json_get_str(r_reg.body, "refresh_token");
    ASSERT_FALSE(tokA.empty());
    ASSERT_FALSE(refA.empty());

    /* 4. POST /prelogin */
    const HttpResp r_pre = http_call(acc_port, "POST", "/api/v1/account/prelogin",
                                     "{\"email\":\"alex@example.com\"}");
    ASSERT_EQ(r_pre.status, 200);
    EXPECT_EQ(json_get_str(r_pre.body, "kdf_alg"), "argon2id");
    EXPECT_EQ(json_get_str(r_pre.body, "kdf_salt"), to_b64(salt, 16u));

    /* 5. POST /login (wrong & valid Device B) */
    uint8_t bad_ver[32];
    std::memset(bad_ver, 0x99u, sizeof(bad_ver));
    const std::string bad_login =
        "{\"email\":\"alex@example.com\",\"auth_verifier\":\"" + to_b64(bad_ver, 32u) + "\","
        "\"device\":{\"device_id\":\"dev-mac-2\",\"device_name\":\"MacBook\",\"device_code\":\"987654321\",\"platform\":\"macos\"},"
        "\"keep_signed_in\":true}";
    EXPECT_EQ(http_call(acc_port, "POST", "/api/v1/account/login", bad_login).status, 401);

    const std::string good_login =
        "{\"email\":\"alex@example.com\",\"auth_verifier\":\"" + to_b64(ver1, 32u) + "\","
        "\"device\":{\"device_id\":\"dev-mac-2\",\"device_name\":\"MacBook\",\"device_code\":\"987654321\",\"platform\":\"macos\"},"
        "\"keep_signed_in\":true}";
    const HttpResp r_logB = http_call(acc_port, "POST", "/api/v1/account/login", good_login);
    ASSERT_EQ(r_logB.status, 200);
    const std::string tokB = json_get_str(r_logB.body, "access_token");
    ASSERT_FALSE(tokB.empty());

    /* 6. POST /token/refresh */
    const HttpResp r_ref = http_call(acc_port, "POST", "/api/v1/account/token/refresh",
                                     "{\"refresh_token\":\"" + refA + "\"}");
    ASSERT_EQ(r_ref.status, 200);
    const std::string tokA2 = json_get_str(r_ref.body, "access_token");
    ASSERT_FALSE(tokA2.empty());
    ASSERT_NE(tokA2, tokA);

    /* 7. GET /devices */
    const std::string authA2 = "Authorization: Bearer " + tokA2 + "\r\n";
    const HttpResp r_devs = http_call(acc_port, "GET", "/api/v1/account/devices", "", authA2);
    ASSERT_EQ(r_devs.status, 200);
    EXPECT_NE(r_devs.body.find("dev-win-1"), std::string::npos);
    EXPECT_NE(r_devs.body.find("dev-mac-2"), std::string::npos);

    /* 8. POST /change-password (wrong old -> 401, correct old -> 200 & revokes B) */
    uint8_t ver2[32];
    std::memset(ver2, 0x44u, sizeof(ver2));
    const std::string chg_bad =
        "{\"auth_verifier_old\":\"" + to_b64(bad_ver, 32u) + "\","
        "\"kdf_new\":{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(salt, 16u) + "\",\"m\":32768,\"t\":6,\"p\":4},"
        "\"auth_verifier_new\":\"" + to_b64(ver2, 32u) + "\","
        "\"cfg_key_envelope_new\":\"" + to_b64(env1, 24u) + "\"}";
    const HttpResp r_cbad = http_call(acc_port, "POST", "/api/v1/account/change-password", chg_bad, authA2);
    EXPECT_EQ(r_cbad.status, 401);
    EXPECT_EQ(json_get_str(r_cbad.body, "error"), "current_password_wrong");

    const std::string chg_ok =
        "{\"auth_verifier_old\":\"" + to_b64(ver1, 32u) + "\","
        "\"kdf_new\":{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(salt, 16u) + "\",\"m\":32768,\"t\":6,\"p\":4},"
        "\"auth_verifier_new\":\"" + to_b64(ver2, 32u) + "\","
        "\"cfg_key_envelope_new\":\"" + to_b64(env1, 24u) + "\"}";
    const HttpResp r_cok = http_call(acc_port, "POST", "/api/v1/account/change-password", chg_ok, authA2);
    ASSERT_EQ(r_cok.status, 200);
    EXPECT_EQ(json_get_u64(r_cok.body, "cfg_key_epoch"), 1ULL);

    const HttpResp r_b_rev = http_call(acc_port, "GET", "/api/v1/account/devices", "",
                                       "Authorization: Bearer " + tokB + "\r\n");
    EXPECT_EQ(r_b_rev.status, 401);
    EXPECT_EQ(json_get_str(r_b_rev.body, "error"), "session_revoked");

    /* 9. DELETE /devices/{id} (self -> 400; fresh device C -> 200 & device_revoked) */
    EXPECT_EQ(http_call(acc_port, "DELETE", "/api/v1/account/devices/dev-win-1", "", authA2).status, 400);
    const std::string loginC =
        "{\"email\":\"alex@example.com\",\"auth_verifier\":\"" + to_b64(ver2, 32u) + "\","
        "\"device\":{\"device_id\":\"dev-lin-3\",\"device_name\":\"LinuxBox\",\"device_code\":\"555666777\",\"platform\":\"linux\"},"
        "\"keep_signed_in\":true}";
    const HttpResp r_logC = http_call(acc_port, "POST", "/api/v1/account/login", loginC);
    ASSERT_EQ(r_logC.status, 200);
    const std::string tokC = json_get_str(r_logC.body, "access_token");
    EXPECT_EQ(http_call(acc_port, "DELETE", "/api/v1/account/devices/dev-lin-3", "", authA2).status, 200);
    const HttpResp r_c_rev = http_call(acc_port, "GET", "/api/v1/account/devices", "",
                                       "Authorization: Bearer " + tokC + "\r\n");
    EXPECT_EQ(r_c_rev.status, 401);
    EXPECT_EQ(json_get_str(r_c_rev.body, "error"), "device_revoked");

    /* 10. Verify /logout and /metrics; reset-password HTTP flow tested below */
    /* 11. POST /logout */
    EXPECT_EQ(http_call(acc_port, "POST", "/api/v1/account/logout", "", authA2).status, 200);
    EXPECT_EQ(http_call(acc_port, "GET", "/api/v1/account/devices", "", authA2).status, 401);

    /* 12. GET /metrics exposes account metrics */
    const HttpResp r_met = http_call(met_port, "GET", "/metrics", "");
    EXPECT_EQ(r_met.status, 200);
    EXPECT_NE(r_met.body.find("ash_account_users_total 1"), std::string::npos);
    EXPECT_NE(r_met.body.find("ash_account_auth_failures_total 2"), std::string::npos);

    ash_server_destroy(srv);
    smtp.stop();
    fs::remove(db_file, ec);
}

TEST(AccountHttpSecurityAndConcurrency, SlowSmtpDoesNotBlockPreloginAndRejectsOversizedBodyOrSpoofedXff) {
    ASSERT_TRUE(ash_net_init());

    /* 1. Non-loopback peer cannot spoof XFF/X-Real-IP; trusted loopback takes the rightmost untrusted XFF hop
     *    (the one its nearest proxy appended) and falls back to X-Real-IP only when XFF has nothing usable */
    {
        ash_ep_t peer{};
        ASSERT_TRUE(ash_ep_parse("203.0.113.50:44321", 1u, &peer));
        char resolved[64]{};
        ash_http_account_resolve_client_ip(&peer, nullptr, true, "10.0.0.1", "10.0.0.2",
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "203.0.113.50");

        ash_ep_t lo{};
        ASSERT_TRUE(ash_ep_parse("127.0.0.1:44321", 1u, &lo));
        ash_http_account_resolve_client_ip(&lo, nullptr, true, "1.1.1.1, 198.51.100.7, 127.0.0.1", nullptr,
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "198.51.100.7");
        /* client-supplied X-Real-IP must not beat the hop the proxy appended to XFF */
        ash_http_account_resolve_client_ip(&lo, nullptr, true, "1.1.1.1, 198.51.100.7", "198.51.100.8",
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "198.51.100.7");
        ash_http_account_resolve_client_ip(&lo, nullptr, true, "10.0.0.9, 127.0.0.1", "7.7.7.7",
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "10.0.0.9");
        ash_http_account_resolve_client_ip(&lo, nullptr, true, nullptr, "198.51.100.8",
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "198.51.100.8");
        ash_http_account_resolve_client_ip(&lo, nullptr, true, "unknown", "198.51.100.8",
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "198.51.100.8");
        ash_http_account_resolve_client_ip(&lo, nullptr, true, nullptr, "not-an-ip",
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "127.0.0.1");
        /* an unparseable rightmost hop means the proxy appended nothing: the entries to its left are client data */
        ash_http_account_resolve_client_ip(&lo, nullptr, true, "7.7.7.7, garbage", nullptr,
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "127.0.0.1");

        ash_ep_t proxy{};
        ASSERT_TRUE(ash_ep_parse("192.0.2.10:443", 1u, &proxy));
        ash_http_account_resolve_client_ip(&proxy, &proxy, false, "1.1.1.1, 198.51.100.7", "7.7.7.7",
                                           resolved, sizeof(resolved));
        EXPECT_STREQ(resolved, "198.51.100.7");
    }

    /* 2. Slow SMTP (2500 ms) must not block concurrent /prelogin or /meta (< 1000 ms) */
    namespace fs = std::filesystem;
    const fs::path db_slow = fs::temp_directory_path() / "ash_gtest_http_slow.db";
    std::error_code ec;
    fs::remove(db_slow, ec);
    const std::string db_slow_str = db_slow.string();

    MockSmtpServer slow_smtp(2500u);
    ASSERT_NE(slow_smtp.port(), 0u);
    const std::string smtp_addr = slow_smtp.address();

    ash_server_cfg_t cfg{};
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip              = "127.0.0.1";
    cfg.udp_port             = 0u;
    cfg.enable_nat_probe     = false;
    cfg.account_port         = 65535u;
    cfg.account_bind_ip      = "127.0.0.1";
    cfg.account_db_path      = db_slow_str.c_str();
    cfg.smtp_server          = smtp_addr.c_str();
    cfg.smtp_from            = "noreply@ashdesk.local";
    cfg.account_pbkdf2_iters = 1000u;

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const uint16_t port = ash_server_account_port(srv);
    ASSERT_NE(port, 0u);

    HttpResp send_code_resp{};
    std::thread slow_req([&]() {
        send_code_resp = http_call(port, "POST", "/api/v1/account/send-code",
                                   "{\"email\":\"slow@example.com\",\"purpose\":\"register\"}");
    });

    ash_sleep_ms(120u);
    const auto t0 = std::chrono::steady_clock::now();
    const HttpResp r_pre  = http_call(port, "POST", "/api/v1/account/prelogin",
                                      "{\"email\":\"someone@example.com\"}");
    const HttpResp r_meta = http_call(port, "GET", "/api/v1/account/meta", "");
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    EXPECT_EQ(r_pre.status, 200);
    EXPECT_EQ(r_meta.status, 200);
    EXPECT_LT(elapsed_ms, 1000);

    /* Oversized body (> 64 KiB) rejected with 413 */
    const std::string big_req =
        "POST /api/v1/account/register HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: 70000\r\n"
        "Connection: close\r\n\r\n";
    EXPECT_EQ(http_raw_exchange(port, big_req).status, 413);

    /* CRLF in email rejected with 400 invalid_email */
    const HttpResp r_crlf = http_call(port, "POST", "/api/v1/account/send-code",
                                      "{\"email\":\"x@y.com\\r\\nBcc: a@b.c\",\"purpose\":\"register\"}");
    EXPECT_EQ(r_crlf.status, 400);
    EXPECT_EQ(json_get_str(r_crlf.body, "error"), "invalid_email");

    /* Malformed HTTP/JSON fuzz inputs must not crash server */
    (void)http_raw_exchange(port, "GARBAGE\r\n\r\n");
    (void)http_raw_exchange(port, "POST /api/v1/account/login HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    (void)http_call(port, "POST", "/api/v1/account/login", "{not-json");
    (void)http_call(port, "DELETE", "/api/v1/account/devices/%00bad", "");
    EXPECT_EQ(http_call(port, "GET", "/api/v1/account/meta", "").status, 200);

    slow_req.join();
    EXPECT_EQ(send_code_resp.status, 200);

    ash_server_destroy(srv);
    slow_smtp.stop();
    fs::remove(db_slow, ec);

    /* 3. Spoofed XFF when trust_loopback_proxy == false + E2E HTTP reset-password/verify & commit */
    struct ResetCtx {
        uint64_t    now_ms = 1700000000000ULL;
        std::string code;
    } rctx;
    ash_account_cfg_t acfg{};
    ash_account_cfg_defaults(&acfg);
    acfg.pbkdf2_iters           = 1000u;
    acfg.allow_otp_without_smtp = true;
    acfg.now_ms_fn              = [](void *c) { return static_cast<const ResetCtx *>(c)->now_ms; };
    acfg.on_otp_issued          = [](const char *, ash_acc_otp_purpose_t, const char *code6, void *c) {
        static_cast<ResetCtx *>(c)->code = code6 ? code6 : "";
    };
    acfg.user_ctx = &rctx;
    ash_account_svc_t *acc_svc = ash_account_create(&acfg);
    ASSERT_NE(acc_svc, nullptr);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port                 = 65535u;
    hcfg.trust_loopback_proxy = false;
    hcfg.acc_svc              = acc_svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t hport = ash_http_account_port(http);

    /* Register + reset-password/verify + reset-password/commit via HTTP */
    {
        uint8_t salt[16], v1[32], v2[32], e1[20], e2[20];
        std::memset(salt, 0x11u, sizeof(salt));
        std::memset(v1, 0x22u, sizeof(v1));
        std::memset(v2, 0x33u, sizeof(v2));
        std::memset(e1, 0x44u, sizeof(e1));
        std::memset(e2, 0x55u, sizeof(e2));

        ASSERT_EQ(http_call(hport, "POST", "/api/v1/account/send-code",
                            "{\"email\":\"rst@example.com\",\"purpose\":\"register\"}",
                            "X-Forwarded-For: 10.9.0.1\r\n").status, 200);
        const std::string reg_json =
            "{\"email\":\"rst@example.com\",\"code\":\"" + rctx.code + "\","
            "\"kdf\":{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(salt, 16u) + "\",\"m\":32768,\"t\":6,\"p\":4},"
            "\"auth_verifier\":\"" + to_b64(v1, 32u) + "\",\"cfg_key_envelope\":\"" + to_b64(e1, 20u) + "\","
            "\"cfg_key_epoch\":1,\"device\":{\"device_id\":\"d1\",\"device_name\":\"PC\",\"platform\":\"windows\"},\"keep_signed_in\":true}";
        const HttpResp r_reg = http_call(hport, "POST", "/api/v1/account/register", reg_json);
        ASSERT_EQ(r_reg.status, 200);
        const std::string old_tok = json_get_str(r_reg.body, "access_token");

        rctx.now_ms += 65000ULL;
        ASSERT_EQ(http_call(hport, "POST", "/api/v1/account/send-code",
                            "{\"email\":\"rst@example.com\",\"purpose\":\"reset_password\"}",
                            "X-Forwarded-For: 10.9.0.2\r\n").status, 200);
        const HttpResp r_ver = http_call(hport, "POST", "/api/v1/account/reset-password/verify",
                                         "{\"email\":\"rst@example.com\",\"code\":\"" + rctx.code + "\"}");
        ASSERT_EQ(r_ver.status, 200);
        const std::string ticket = json_get_str(r_ver.body, "reset_ticket");
        ASSERT_FALSE(ticket.empty());

        const std::string commit_json =
            "{\"email\":\"rst@example.com\",\"reset_ticket\":\"" + ticket + "\","
            "\"kdf\":{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(salt, 16u) + "\",\"m\":32768,\"t\":6,\"p\":4},"
            "\"auth_verifier\":\"" + to_b64(v2, 32u) + "\",\"cfg_key_envelope\":\"" + to_b64(e2, 20u) + "\","
            "\"replaces_cfg_key\":true,\"device\":{\"device_id\":\"d2\",\"device_name\":\"Blank\",\"platform\":\"macos\"},\"keep_signed_in\":true}";
        const HttpResp r_com = http_call(hport, "POST", "/api/v1/account/reset-password/commit", commit_json);
        ASSERT_EQ(r_com.status, 200);
        EXPECT_EQ(json_get_u64(r_com.body, "cfg_key_epoch"), 2ULL);
        EXPECT_EQ(http_call(hport, "GET", "/api/v1/account/devices", "",
                            "Authorization: Bearer " + old_tok + "\r\n").status, 401);
    }

    for (int i = 0; i < 3; ++i) {
        const std::string hdr = "X-Forwarded-For: 10.10.0." + std::to_string(i + 1) + "\r\n";
        const std::string body = "{\"email\":\"ip" + std::to_string(i) + "@example.com\",\"purpose\":\"register\"}";
        EXPECT_EQ(http_call(hport, "POST", "/api/v1/account/send-code", body, hdr).status, 200);
    }
    const HttpResp r_lim = http_call(hport, "POST", "/api/v1/account/send-code",
                                     "{\"email\":\"ip99@example.com\",\"purpose\":\"register\"}",
                                     "X-Forwarded-For: 10.10.0.99\r\n");
    EXPECT_EQ(r_lim.status, 429);
    EXPECT_EQ(json_get_str(r_lim.body, "error"), "rate_limited");

    ash_http_account_stop(http);
    ash_account_destroy(acc_svc);
}

TEST(AccountHttpSecurityAndConcurrency, SlowDripRequestIsClosedAtTheWholeRequestDeadline) {
    ASSERT_TRUE(ash_net_init());

    ash_account_cfg_t acfg{};
    ash_account_cfg_defaults(&acfg);
    acfg.pbkdf2_iters           = 1000u;
    acfg.allow_otp_without_smtp = true;
    ash_account_svc_t *acc_svc = ash_account_create(&acfg);
    ASSERT_NE(acc_svc, nullptr);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port                = 65535u;
    hcfg.acc_svc             = acc_svc;
    hcfg.request_deadline_ms = 1000u;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    /* One byte per 100 ms never trips the per-recv timeout, so only a whole-request deadline can end these */
    const auto expect_closed_at_deadline = [&](const char *what, const std::string &prefix) {
        const int64_t closed_ms = drip_until_closed_ms(port, prefix, 4000);
        ASSERT_NE(closed_ms, -1) << what << " drip still holds the connection after 4 s";
        EXPECT_GE(closed_ms, 900) << what << " drip closed before the deadline";
        EXPECT_LT(closed_ms, 2500) << what << " drip outlived the deadline";
    };
    expect_closed_at_deadline("header", "GET /api/v1/account/meta HTTP/1.1\r\nHost: x\r\nX-Slow: ");
    expect_closed_at_deadline("body", "POST /api/v1/account/login HTTP/1.1\r\nHost: x\r\nContent-Length: 4000\r\n\r\n");

    /* A request that is merely split in two, well inside the deadline, is still served */
    {
        ash_sock_t s = connect_loopback_tcp(port);
        ASSERT_NE(s, ASH_INVALID_SOCK);
        const std::string part1 = "GET /api/v1/account/meta HTTP/1.1\r\nHost: x\r\n";
        const std::string part2 = "Connection: close\r\n\r\n";
        ASSERT_TRUE(send_raw_all(s, part1.data(), part1.size()));
        ash_sleep_ms(300u);
        ASSERT_TRUE(send_raw_all(s, part2.data(), part2.size()));
        std::string raw;
        char buf[1024];
        for (;;) {
#ifdef _WIN32
            const int rd = recv(s, buf, static_cast<int>(sizeof(buf)), 0);
#else
            const ssize_t rd = recv(s, buf, sizeof(buf), 0);
#endif
            if (rd <= 0) break;
            raw.append(buf, static_cast<size_t>(rd));
        }
        ash_sock_close(s);
        EXPECT_EQ(raw.compare(0u, 12u, "HTTP/1.1 200"), 0) << raw;
    }

    ash_http_account_stop(http);
    ash_account_destroy(acc_svc);
}

TEST(AccountHttpAntiEnum, SendCodeResponseIsByteIdenticalForRegisteredAndUnregisteredEmailWhenSmtpIsDown) {
    ASSERT_TRUE(ash_net_init());

    struct Ctx {
        std::atomic<uint64_t> now_ms{ 1700000000000ULL };
        std::atomic<bool>     smtp_up{ true };
        std::string           code;
    } ctx;

    ash_account_cfg_t acfg{};
    ash_account_cfg_defaults(&acfg);
    acfg.pbkdf2_iters = 1000u;
    acfg.now_ms_fn    = [](void *c) { return static_cast<const Ctx *>(c)->now_ms.load(); };
    acfg.send_otp_fn  = [](const char *, ash_acc_otp_purpose_t, const char *, void *c) {
        return static_cast<Ctx *>(c)->smtp_up.load();
    };
    acfg.on_otp_issued = [](const char *, ash_acc_otp_purpose_t, const char *code6, void *c) {
        static_cast<Ctx *>(c)->code = code6 ? code6 : "";
    };
    acfg.user_ctx = &ctx;
    ash_account_svc_t *acc_svc = ash_account_create(&acfg);
    ASSERT_NE(acc_svc, nullptr);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port                 = 65535u;
    hcfg.trust_loopback_proxy = true;
    hcfg.acc_svc              = acc_svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    auto send_code = [&](const char *email, const char *purpose, int ip_octet) {
        return http_call(port, "POST", "/api/v1/account/send-code",
                         std::string("{\"email\":\"") + email + "\",\"purpose\":\"" + purpose + "\"}",
                         "X-Forwarded-For: 198.51.100." + std::to_string(ip_octet) + "\r\n");
    };

    ASSERT_EQ(send_code("real@example.com", "register", 1).status, 200);
    uint8_t salt[16], ver[32], env[20];
    std::memset(salt, 0x11u, sizeof(salt));
    std::memset(ver, 0x22u, sizeof(ver));
    std::memset(env, 0x44u, sizeof(env));
    const std::string reg_json =
        "{\"email\":\"real@example.com\",\"code\":\"" + ctx.code + "\","
        "\"kdf\":{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(salt, 16u) + "\",\"m\":32768,\"t\":6,\"p\":4},"
        "\"auth_verifier\":\"" + to_b64(ver, 32u) + "\",\"cfg_key_envelope\":\"" + to_b64(env, 20u) + "\","
        "\"cfg_key_epoch\":1,\"device\":{\"device_id\":\"d1\",\"device_name\":\"PC\",\"platform\":\"windows\"},\"keep_signed_in\":true}";
    ASSERT_EQ(http_call(port, "POST", "/api/v1/account/register", reg_json).status, 200);

    ctx.smtp_up = false;

    int ip_octet = 10;
    for (const char *purpose : { "register", "reset_password" }) {
        ctx.now_ms += 65000ULL;
        const HttpResp known   = send_code("real@example.com", purpose, ip_octet++);
        const HttpResp unknown = send_code("ghost@example.com", purpose, ip_octet++);
        EXPECT_EQ(known.status, 200) << purpose;
        EXPECT_EQ(unknown.status, 200) << purpose;
        EXPECT_EQ(known.headers, unknown.headers) << purpose;
        EXPECT_EQ(known.body, unknown.body) << purpose;
    }

    ash_http_account_stop(http);
    ash_account_destroy(acc_svc);
}

TEST(AccountHttpClientIp, ForgedXRealIpCannotBeatTheForwardedHopOfTheRealClient) {
    ASSERT_TRUE(ash_net_init());

    ash_account_cfg_t acfg{};
    ash_account_cfg_defaults(&acfg);
    acfg.pbkdf2_iters           = 1000u;
    acfg.allow_otp_without_smtp = true;
    ash_account_svc_t *svc = ash_account_create(&acfg);
    ASSERT_NE(svc, nullptr);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port                 = 65535u;
    hcfg.trust_loopback_proxy = true;
    hcfg.acc_svc              = svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    auto send_code = [&](int n, const std::string &headers) {
        return http_call(port, "POST", "/api/v1/account/send-code",
                         "{\"email\":\"cip" + std::to_string(n) + "@example.com\",\"purpose\":\"register\"}",
                         headers).status;
    };

    /* the proxy appended the real client (203.0.113.9) last; the client varies its own X-Real-IP */
    for (int i = 0; i < 5; ++i) {
        const std::string hdr = "X-Forwarded-For: 192.0.2.1, 203.0.113.9\r\n"
                                "X-Real-IP: 198.51.100." + std::to_string(i + 1) + "\r\n";
        EXPECT_EQ(send_code(i, hdr), 200) << "request " << i;
    }
    EXPECT_EQ(send_code(5, "X-Forwarded-For: 192.0.2.1, 203.0.113.9\r\nX-Real-IP: 198.51.100.99\r\n"), 429);
    EXPECT_EQ(send_code(6, "X-Forwarded-For: 192.0.2.1, 203.0.113.10\r\nX-Real-IP: 198.51.100.99\r\n"), 200);

    /* a proxy that only overwrites X-Real-IP (no XFF) still keys the limit on it */
    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(send_code(10 + i, "X-Real-IP: 198.51.100.200\r\n"), 200) << "request " << i;
    }
    EXPECT_EQ(send_code(15, "X-Real-IP: 198.51.100.200\r\n"), 429);
    EXPECT_EQ(send_code(16, "X-Real-IP: 198.51.100.201\r\n"), 200);

    ash_http_account_stop(http);
    ash_account_destroy(svc);
}
