#include <gtest/gtest.h>

#include "ash_account.h"
#include "ash_audit.h"
#include "ash_common.h"
#include "ash_crypto.h"
#include "ash_http_account.h"
#include "ash_ratelimit.h"
#include "ash_server.h"
#include "ash_wire.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

namespace fs = std::filesystem;

struct TempDirGuard {
    fs::path dir;
    explicit TempDirGuard(const std::string &tag) {
        const auto now_ns = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = fs::temp_directory_path() / ("ash_audit_test_" + tag + "_" + std::to_string(now_ns));
        std::error_code ec;
        fs::create_directories(dir, ec);
    }
    ~TempDirGuard() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

std::string read_all_text(const fs::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

std::vector<std::string> split_lines(const std::string &s) {
    std::vector<std::string> out;
    size_t start = 0u;
    while (start < s.size()) {
        const size_t nl = s.find('\n', start);
        if (nl == std::string::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, nl - start));
        start = nl + 1u;
    }
    return out;
}

std::vector<std::string> split_ws(const std::string &line) {
    std::vector<std::string> tokens;
    std::istringstream iss(line);
    std::string tok;
    while (iss >> tok) {
        tokens.push_back(tok);
    }
    return tokens;
}

bool is_utc_iso8601_ms(const std::string &s) {
    if (s.size() != 24u) return false;
    const auto is_dig = [](char c) { return (c >= '0') && (c <= '9'); };
    for (size_t i = 0u; i < 24u; ++i) {
        if ((i == 4u) || (i == 7u)) {
            if (s[i] != '-') return false;
        } else if (i == 10u) {
            if (s[i] != 'T') return false;
        } else if ((i == 13u) || (i == 16u)) {
            if (s[i] != ':') return false;
        } else if (i == 19u) {
            if (s[i] != '.') return false;
        } else if (i == 23u) {
            if (s[i] != 'Z') return false;
        } else {
            if (!is_dig(s[i])) return false;
        }
    }
    return true;
}

void expect_valid_auth_fail_line(const std::string &line,
                                 const std::string &expected_comp = {},
                                 const std::string &expected_reason = {},
                                 const std::string &expected_ip = {},
                                 const std::string &expected_account = {},
                                 const std::string &expected_device = {}) {
    EXPECT_EQ(line.find('\r'), std::string::npos) << line;
    const auto toks = split_ws(line);
    ASSERT_EQ(toks.size(), 7u) << "Line: " << line;

    EXPECT_TRUE(is_utc_iso8601_ms(toks[0])) << "Timestamp: " << toks[0];
    EXPECT_EQ(toks[1], "AUTH_FAIL");
    EXPECT_EQ(toks[2].rfind("component=", 0u), 0u);
    EXPECT_EQ(toks[3].rfind("reason=", 0u), 0u);
    EXPECT_EQ(toks[4].rfind("ip=", 0u), 0u);
    EXPECT_EQ(toks[5].rfind("account=", 0u), 0u);
    EXPECT_EQ(toks[6].rfind("device=", 0u), 0u);

    if (!expected_comp.empty()) { EXPECT_EQ(toks[2], "component=" + expected_comp); }
    if (!expected_reason.empty()) { EXPECT_EQ(toks[3], "reason=" + expected_reason); }
    if (!expected_ip.empty()) { EXPECT_EQ(toks[4], "ip=" + expected_ip); }
    if (!expected_account.empty()) { EXPECT_EQ(toks[5], "account=" + expected_account); }
    if (!expected_device.empty()) { EXPECT_EQ(toks[6], "device=" + expected_device); }
}

ash_sock_t open_udp_loopback() {
    ash_sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == ASH_INVALID_SOCK) return ASH_INVALID_SOCK;
#ifdef _WIN32
    DWORD tv = 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&tv), sizeof(tv));
#else
    struct timeval tv = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
    struct sockaddr_in sa{};
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    if (bind(s, reinterpret_cast<const sockaddr *>(&sa), sizeof(sa)) != 0) {
        ash_sock_close(s);
        return ASH_INVALID_SOCK;
    }
    return s;
}

bool send_udp(ash_sock_t s, uint16_t port, const uint8_t *buf, size_t len) {
    struct sockaddr_in sa{};
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = htons(port);
    return sendto(s, reinterpret_cast<const char *>(buf), static_cast<ash_io_len_t>(len), 0,
                  reinterpret_cast<const sockaddr *>(&sa), sizeof(sa)) == static_cast<int>(len);
}

struct HttpResp {
    int         status = 0;
    std::string body;
};

ash_sock_t connect_loopback_tcp(uint16_t port) {
    ash_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == ASH_INVALID_SOCK) return ASH_INVALID_SOCK;
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, reinterpret_cast<const sockaddr *>(&addr), static_cast<socklen_t>(sizeof(addr))) != 0) {
        ash_sock_close(s);
        return ASH_INVALID_SOCK;
    }
    return s;
}

HttpResp http_call(uint16_t port,
                   const std::string &method,
                   const std::string &path,
                   const std::string &body,
                   const std::string &extra_headers = {}) {
    HttpResp out{};
    ash_sock_t s = connect_loopback_tcp(port);
    if (s == ASH_INVALID_SOCK) return out;
    std::string req = method + " " + path + " HTTP/1.1\r\n"
                      "Host: 127.0.0.1:" + std::to_string(port) + "\r\n"
                      "Connection: close\r\n" +
                      extra_headers;
    if (!body.empty() || method == "POST" || method == "PUT" || method == "DELETE") {
        req += "Content-Type: application/json\r\n"
               "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n" + body;

    size_t off = 0u;
    while (off < req.size()) {
        size_t rem = req.size() - off;
#ifdef _WIN32
        int wr = send(s, req.data() + off, static_cast<int>(rem), 0);
#else
        ssize_t wr = send(s, req.data() + off, rem, 0);
#endif
        if (wr <= 0) {
            ash_sock_close(s);
            return out;
        }
        off += static_cast<size_t>(wr);
    }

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
    const std::string hdrs = raw.substr(0u, sep);
    out.body               = raw.substr(sep + 4u);
    const size_t sp = hdrs.find(' ');
    if (sp != std::string::npos) {
        out.status = std::atoi(hdrs.c_str() + sp + 1u);
    }
    return out;
}

std::string json_get_str(const std::string &json, const std::string &key) {
    const std::string needle = "\"" + key + "\":\"";
    const size_t pos         = json.find(needle);
    if (pos == std::string::npos) return {};
    const size_t start = pos + needle.size();
    const size_t end   = json.find('"', start);
    if (end == std::string::npos) return {};
    return json.substr(start, end - start);
}

std::string to_b64(const uint8_t *data, size_t len) {
    char buf[256]{};
    const size_t n = ash_base64_encode(data, len, true, buf, sizeof(buf));
    return std::string(buf, n);
}

int run_server_cli_expect_exit(const std::vector<std::string> &args) {
#ifndef ASH_SERVER_BIN
    (void)args;
    return -1;
#else
#ifdef _WIN32
    std::string cmd = "\"" + std::string(ASH_SERVER_BIN) + "\"";
    for (const auto &a : args) {
        cmd += " \"" + a + "\"";
    }
    STARTUPINFOA si{};
    si.cb          = sizeof(si);
    si.dwFlags     = STARTF_USESTDHANDLES;
    HANDLE nul     = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    si.hStdInput   = nullptr;
    si.hStdOutput  = nul;
    si.hStdError   = nul;
    PROCESS_INFORMATION pi{};
    std::vector<char> cmd_mut(cmd.begin(), cmd.end());
    cmd_mut.push_back('\0');
    BOOL ok = CreateProcessA(nullptr, cmd_mut.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) return -1;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 255;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
#else
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        std::vector<char *> argv_c;
        std::string bin = ASH_SERVER_BIN;
        argv_c.push_back(const_cast<char *>(bin.c_str()));
        for (const auto &a : args) {
            argv_c.push_back(const_cast<char *>(a.c_str()));
        }
        argv_c.push_back(nullptr);
        execv(bin.c_str(), argv_c.data());
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
#endif
#endif
}

class AuditNetEnv : public ::testing::Test {
protected:
    void SetUp() override { ASSERT_TRUE(ash_net_init()); }
    void TearDown() override { ash_net_cleanup(); }
};

}  // namespace

TEST(AuditUnit, MaskingRulesAndBoundaries) {
    char buf[128]{};

    ash_audit_mask_account(nullptr, buf, sizeof(buf));
    EXPECT_STREQ(buf, "-");
    ash_audit_mask_account("", buf, sizeof(buf));
    EXPECT_STREQ(buf, "-");
    ash_audit_mask_account("a@b.com", buf, sizeof(buf));
    EXPECT_STREQ(buf, "*@b.com");
    ash_audit_mask_account("ab@b.com", buf, sizeof(buf));
    EXPECT_STREQ(buf, "a*@b.com");
    ash_audit_mask_account("alice@example.com", buf, sizeof(buf));
    EXPECT_STREQ(buf, "a***e@example.com");
    ash_audit_mask_account("@bad", buf, sizeof(buf));
    EXPECT_STREQ(buf, "@***");
    ash_audit_mask_account("noatsign", buf, sizeof(buf));
    EXPECT_STREQ(buf, "no***gn");
    ash_audit_mask_account("a@", buf, sizeof(buf));
    EXPECT_STREQ(buf, "***");
    ash_audit_mask_account("user@", buf, sizeof(buf));
    EXPECT_STREQ(buf, "u***");
    ash_audit_mask_account("@domain.com", buf, sizeof(buf));
    EXPECT_STREQ(buf, "@d***om");
    ash_audit_mask_account("a@b@c.com", buf, sizeof(buf));
    EXPECT_STREQ(buf, "*@b@c.com");
    ash_audit_mask_account("alice@b@c.com", buf, sizeof(buf));
    EXPECT_STREQ(buf, "a***e@b@c.com");
    ash_audit_mask_account("al\x7f\xc3\xa9@example.com", buf, sizeof(buf));
    EXPECT_STREQ(buf, "a*@example.com");
    ash_audit_mask_account("\xe4\xb8\xad\xe6\x96\x87", buf, sizeof(buf));
    EXPECT_STREQ(buf, "-");

    char big_buf[512]{};
    const std::string long_acct_no_at(600u, 'x');
    ash_audit_mask_account(long_acct_no_at.c_str(), big_buf, sizeof(big_buf));
    EXPECT_STREQ(big_buf, "xx***xx");
    const std::string long_acct_at = "alice@" + std::string(600u, 'd');
    ash_audit_mask_account(long_acct_at.c_str(), big_buf, sizeof(big_buf));
    EXPECT_EQ(std::string(big_buf).rfind("a***e@", 0u), 0u);
    EXPECT_LT(std::strlen(big_buf), 256u);

    ash_audit_mask_device(nullptr, buf, sizeof(buf));
    EXPECT_STREQ(buf, "-");
    ash_audit_mask_device("", buf, sizeof(buf));
    EXPECT_STREQ(buf, "-");
    ash_audit_mask_device("1", buf, sizeof(buf));
    EXPECT_STREQ(buf, "***");
    ash_audit_mask_device("12", buf, sizeof(buf));
    EXPECT_STREQ(buf, "***");
    ash_audit_mask_device("12345", buf, sizeof(buf));
    EXPECT_STREQ(buf, "1***");
    ash_audit_mask_device("123456789", buf, sizeof(buf));
    EXPECT_STREQ(buf, "12***89");
    ash_audit_mask_device("dev-uuid-1234", buf, sizeof(buf));
    EXPECT_STREQ(buf, "de***34");
    ash_audit_mask_device("dev\x7f\x80=1\"\\", buf, sizeof(buf));
    EXPECT_STREQ(buf, "d***");
    const std::string long_dev(600u, 'z');
    ash_audit_mask_device(long_dev.c_str(), buf, sizeof(buf));
    EXPECT_STREQ(buf, "zz***zz");
}

TEST(AuditUnit, LogInjectionResistanceAndSingleLineFormat) {
    TempDirGuard td("inj");
    const fs::path log_path = td.dir / "audit.log";

    ash_audit_logger_t logger{};
    ASSERT_TRUE(ash_audit_init(&logger, log_path.string().c_str()));

    ash_audit_log_auth_fail(&logger,
                            "account_http",
                            "invalid_credentials",
                            "203.0.113.10",
                            "alice\r\nFAKE=1 @example.com\t",
                            "dev 1\nAUTH_FAIL\t=evil\"\\");
    ash_audit_log_auth_fail(&logger,
                            "signaling",
                            "reg_v2_auth_failed",
                            "2001:db8::1",
                            "   \r\n\t  ",
                            "   \n  ");
    const std::string long_acct = "bob\x7f\x80\xff@" + std::string(600u, 'd');
    const std::string long_dev  = std::string(600u, 'q') + "\r\nFAKE=2";
    ash_audit_log_auth_fail(&logger,
                            "account_http",
                            "invalid_credentials",
                            "198.51.100.9",
                            long_acct.c_str(),
                            long_dev.c_str());
    ash_audit_log_auth_fail(&logger, nullptr, nullptr, nullptr, nullptr, nullptr);
    ash_audit_destroy(&logger);

    const std::string content = read_all_text(log_path);
    const auto lines          = split_lines(content);
    ASSERT_EQ(lines.size(), 4u);
    expect_valid_auth_fail_line(lines[0], "account_http", "invalid_credentials", "203.0.113.10");
    expect_valid_auth_fail_line(lines[1], "signaling", "reg_v2_auth_failed", "2001:db8::1", "-", "-");
    expect_valid_auth_fail_line(lines[2], "account_http", "invalid_credentials", "198.51.100.9");
    expect_valid_auth_fail_line(lines[3], "unknown", "auth_failed", "0.0.0.0", "-", "-");
    EXPECT_EQ(lines[0].find("FAKE"), std::string::npos);
    EXPECT_EQ(lines[2].find("FAKE"), std::string::npos);
    EXPECT_LT(lines[2].size(), 768u);
}

TEST(AuditUnit, EndpointIpFormatting) {
    TempDirGuard td("ep");
    const fs::path log_path = td.dir / "audit.log";

    ash_audit_logger_t logger{};
    ASSERT_TRUE(ash_audit_init(&logger, log_path.string().c_str()));

    ash_ep_t ep4{};
    ASSERT_TRUE(ash_ep_parse("198.51.100.42:44200", 44200u, &ep4));
    ash_audit_log_auth_fail_ep(&logger, "relay", "relay_bad_token", &ep4, nullptr, "dev-123456");

    ash_ep_t ep6{};
    ASSERT_TRUE(ash_ep_parse("[2001:db8::42]:44200", 44200u, &ep6));
    ash_audit_log_auth_fail_ep(&logger, "signaling", "skey_missing", &ep6, nullptr, nullptr);

    ash_ep_t ep6_ll{};
    ASSERT_TRUE(ash_ep_parse("[fe80::1]:44200", 44200u, &ep6_ll));
    ash_audit_log_auth_fail_ep(&logger, "signaling", "skey_missing", &ep6_ll, nullptr, nullptr);

    ash_ep_t ep6_mapped{};
    ep6_mapped.fam = 6u;
    ASSERT_EQ(inet_pton(AF_INET6, "::ffff:192.0.2.1", ep6_mapped.ip), 1);
    ash_audit_log_auth_fail_ep(&logger, "relay", "relay_bad_token", &ep6_mapped, nullptr, nullptr);

    ash_ep_t ep6_full{};
    ASSERT_TRUE(ash_ep_parse("[2001:0db8:85a3:0001:0002:0003:0004:0005]:44200", 44200u, &ep6_full));
    ash_audit_log_auth_fail_ep(&logger, "signaling", "reg_v2_auth_failed", &ep6_full, nullptr, nullptr);

    ash_ep_t ep_zero{};
    ash_audit_log_auth_fail_ep(&logger, "ratelimit", "ip_penalty_blocked", &ep_zero, nullptr, nullptr);

    ash_audit_log_auth_fail_ep(&logger, "ratelimit", "ip_penalty_blocked", nullptr, nullptr, nullptr);
    ash_audit_destroy(&logger);

    const auto lines = split_lines(read_all_text(log_path));
    ASSERT_EQ(lines.size(), 7u);
    expect_valid_auth_fail_line(lines[0], "relay", "relay_bad_token", "198.51.100.42", "-", "de***56");
    expect_valid_auth_fail_line(lines[1], "signaling", "skey_missing", "2001:db8::42", "-", "-");
    expect_valid_auth_fail_line(lines[2], "signaling", "skey_missing", "fe80::1", "-", "-");
    expect_valid_auth_fail_line(lines[3], "relay", "relay_bad_token");
    EXPECT_TRUE(lines[3].find("ip=::ffff:192.0.2.1") != std::string::npos ||
                lines[3].find("ip=192.0.2.1") != std::string::npos) << lines[3];
    expect_valid_auth_fail_line(lines[4], "signaling", "reg_v2_auth_failed", "2001:db8:85a3:1:2:3:4:5", "-", "-");
    expect_valid_auth_fail_line(lines[5], "ratelimit", "ip_penalty_blocked", "0.0.0.0", "-", "-");
    expect_valid_auth_fail_line(lines[6], "ratelimit", "ip_penalty_blocked", "0.0.0.0", "-", "-");
}

TEST(AuditUnit, FileReopenLogRotationAndErrorPaths) {
    TempDirGuard td("paths");
    const fs::path log_path = td.dir / "audit.log";
    const fs::path rot_path = td.dir / "audit.log.1";

    ash_audit_logger_t logger{};
    ASSERT_TRUE(ash_audit_init(&logger, log_path.string().c_str()));
    EXPECT_FALSE(logger.fallback_stderr);
    EXPECT_FALSE(logger.open_failed);

    ash_audit_log_auth_fail(&logger, "signaling", "reg_v2_auth_failed", "1.2.3.4", nullptr, "host-1234");
    EXPECT_EQ(ash_atomic_load(&logger.lines_written), 1ULL);

    std::error_code ec;
    fs::rename(log_path, rot_path, ec);
    ASSERT_FALSE(ec);

    ASSERT_TRUE(ash_audit_reopen(&logger));
    ash_audit_log_auth_fail(&logger, "relay", "relay_bad_token", "5.6.7.8", nullptr, nullptr);
    EXPECT_EQ(ash_atomic_load(&logger.lines_written), 2ULL);
    ash_audit_destroy(&logger);

    const auto old_lines = split_lines(read_all_text(rot_path));
    const auto new_lines = split_lines(read_all_text(log_path));
    ASSERT_EQ(old_lines.size(), 1u);
    ASSERT_EQ(new_lines.size(), 1u);
    expect_valid_auth_fail_line(old_lines[0], "signaling", "reg_v2_auth_failed", "1.2.3.4", "-", "ho***34");
    expect_valid_auth_fail_line(new_lines[0], "relay", "relay_bad_token", "5.6.7.8", "-", "-");

    /* Stderr modes succeed cleanly and reopen safely */
    ash_audit_logger_t l_null{}, l_dash{}, l_stderr{};
    EXPECT_TRUE(ash_audit_init(&l_null, nullptr));
    EXPECT_TRUE(l_null.fallback_stderr);
    EXPECT_TRUE(ash_audit_reopen(&l_null));
    ash_audit_destroy(&l_null);

    EXPECT_TRUE(ash_audit_init(&l_dash, "-"));
    EXPECT_TRUE(l_dash.fallback_stderr);
    EXPECT_TRUE(ash_audit_reopen(&l_dash));
    ash_audit_destroy(&l_dash);

    EXPECT_TRUE(ash_audit_init(&l_stderr, "stderr"));
    EXPECT_TRUE(l_stderr.fallback_stderr);
    EXPECT_TRUE(ash_audit_reopen(&l_stderr));
    ash_audit_destroy(&l_stderr);

    /* Path > 511 bytes must fail closed (no truncation) and reopen must remain failed */
    ash_audit_logger_t l_long{};
    const std::string long_path = (td.dir / std::string(520u, 'a')).string();
    ASSERT_GE(long_path.size(), 512u);
    EXPECT_FALSE(ash_audit_init(&l_long, long_path.c_str()));
    EXPECT_TRUE(l_long.open_failed);
    EXPECT_TRUE(l_long.fallback_stderr);
    EXPECT_FALSE(ash_audit_reopen(&l_long));
    ash_audit_destroy(&l_long);

    /* Destroy on zeroed / NULL / already-destroyed logger is safe */
    ash_audit_logger_t l_zero{};
    ash_audit_destroy(nullptr);
    ash_audit_destroy(&l_zero);
    ash_audit_log_auth_fail(&l_zero, "ratelimit", "ip_penalty_blocked", "10.0.0.1", nullptr, nullptr);
    ash_audit_destroy(&l_zero);

    /* Unwritable / nonexistent parent dir -> returns false, sets open_failed, falls back safely */
    ash_audit_logger_t l_bad{};
    const fs::path bad_path = td.dir / "nonexistent_dir_xyz" / "audit.log";
    EXPECT_FALSE(ash_audit_init(&l_bad, bad_path.string().c_str()));
    EXPECT_TRUE(l_bad.open_failed);
    EXPECT_TRUE(l_bad.fallback_stderr);
    ash_audit_log_auth_fail(&l_bad, "ratelimit", "ip_penalty_blocked", "10.0.0.1", nullptr, nullptr);
    EXPECT_FALSE(ash_audit_reopen(&l_bad));
    ash_audit_destroy(&l_bad);

    /* Existing directory path also fails open safely */
    ash_audit_logger_t l_dir{};
    EXPECT_FALSE(ash_audit_init(&l_dir, td.dir.string().c_str()));
    EXPECT_TRUE(l_dir.open_failed);
    EXPECT_TRUE(l_dir.fallback_stderr);
    ash_audit_destroy(&l_dir);
}

TEST_F(AuditNetEnv, ServerCreateFailsClosedOnUnwritableAuditPathAndCliRejectsBadArgs) {
    TempDirGuard td("failclosed");
    const fs::path bad_path       = td.dir / "nonexistent_dir_xyz" / "audit.log";
    const std::string bad_path_s  = bad_path.string();

    ash_server_cfg_t cfg{};
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip          = "127.0.0.1";
    cfg.udp_port         = 0u;
    cfg.enable_nat_probe = false;
    cfg.audit_log_path   = bad_path_s.c_str();

    ash_server_t *srv = ash_server_create(&cfg);
    EXPECT_EQ(srv, nullptr);

    const std::string long_path = (td.dir / std::string(520u, 'a')).string();
    cfg.audit_log_path          = long_path.c_str();
    EXPECT_EQ(ash_server_create(&cfg), nullptr);

#ifdef ASH_SERVER_BIN
    EXPECT_EQ(run_server_cli_expect_exit({ "--audit-log", "" }), 2);
    EXPECT_EQ(run_server_cli_expect_exit({ "--audit-log" }), 2);
    const int rc = run_server_cli_expect_exit({
        "--bind", "127.0.0.1", "--port", "0", "--audit-log", bad_path.string()
    });
    EXPECT_NE(rc, 0);
#endif
}

TEST(AuditUnit, RatelimitLogsOncePerPenaltyBlockActivation) {
    TempDirGuard td("rl");
    const fs::path log_path = td.dir / "audit.log";

    ash_audit_logger_t logger{};
    ASSERT_TRUE(ash_audit_init(&logger, log_path.string().c_str()));

    ash_ip_guard_t guard{};
    ASSERT_TRUE(ash_ip_guard_init(&guard, 256u, 100u, 3u, 5000000ULL));
    ash_ip_guard_set_audit(&guard, &logger);

    ash_ep_t src{};
    ASSERT_TRUE(ash_ep_parse("203.0.113.55:12345", 12345u, &src));

    const uint64_t t0 = 1000000ULL;
    ash_ip_guard_add_strike(&guard, &src, t0);
    ash_ip_guard_add_strike(&guard, &src, t0 + 10ULL);
    EXPECT_FALSE(ash_ip_guard_is_blocked(&guard, &src, t0 + 20ULL));
    /* 3rd strike triggers block */
    ash_ip_guard_add_strike(&guard, &src, t0 + 30ULL);
    EXPECT_TRUE(ash_ip_guard_is_blocked(&guard, &src, t0 + 40ULL));
    /* Subsequent blocked traffic or extra strikes during block must NOT flood the log */
    for (uint64_t i = 0u; i < 20u; ++i) {
        const uint64_t now = t0 + uint64_t{ 50 } + i;
        EXPECT_FALSE(ash_ip_guard_allow_sig(&guard, &src, now));
        EXPECT_TRUE(ash_ip_guard_is_blocked(&guard, &src, now));
    }
    ash_ip_guard_add_strike(&guard, &src, t0 + 100ULL);
    ash_ip_guard_add_strike(&guard, &src, t0 + 110ULL);
    ash_ip_guard_add_strike(&guard, &src, t0 + 120ULL);

    EXPECT_EQ(ash_atomic_load(&logger.lines_written), 1ULL);

    ash_ip_guard_destroy(&guard);
    ash_audit_destroy(&logger);

    const auto lines = split_lines(read_all_text(log_path));
    ASSERT_EQ(lines.size(), 1u);
    expect_valid_auth_fail_line(lines[0], "ratelimit", "ip_penalty_blocked", "203.0.113.55", "-", "-");
}

TEST_F(AuditNetEnv, SignalingAndRelayAuthFailuresAreAudited) {
    TempDirGuard td("sigrelay");
    const fs::path log_path       = td.dir / "audit.log";
    const std::string log_path_s  = log_path.string();

    uint8_t server_seed[32];
    std::memset(server_seed, 0x42u, sizeof(server_seed));

    ash_server_cfg_t cfg{};
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip            = "127.0.0.1";
    cfg.udp_port           = 0u;
    cfg.enable_nat_probe   = false;
    cfg.has_server_key     = true;
    cfg.require_server_key = true;
    cfg.cookie_policy      = ASH_COOKIE_OFF;
    std::memcpy(cfg.server_seed, server_seed, sizeof(server_seed));
    std::memset(cfg.cluster_secret, 0x77u, sizeof(cfg.cluster_secret));
    std::memset(cfg.license_secret, 0x88u, sizeof(cfg.license_secret));
    cfg.audit_log_path     = log_path_s.c_str();

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const uint16_t uport = ash_server_udp_port(srv);

    uint8_t srv_pub[ASH_ED25519_PUB_LEN]{};
    ASSERT_TRUE(ash_server_get_pubkey(srv, srv_pub));

    ash_sock_t sock = open_udp_loopback();
    ASSERT_NE(sock, ASH_INVALID_SOCK);

    uint8_t pkt[512]{};
    uint8_t nonce[ASH_SKEY_NONCE_LEN]{ 1, 2, 3, 4, 5, 6, 7, 8 };

    /* 1. skey_missing (no 0xE3 extension under --require-key) */
    {
        ash_rdv1_msg_t m{};
        m.type = ASH_RDV1_PRESENCE;
        m.req  = 11u;
        std::snprintf(m.name, sizeof(m.name), "dev-skey-miss");
        const size_t n = ash_rdv1_build(pkt, sizeof(pkt), &m);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 2. skey_tag_invalid (wrong server pubkey in 0xE3 tag) */
    {
        ash_rdv1_msg_t m{};
        m.type = ASH_RDV1_PRESENCE;
        m.req  = 12u;
        std::snprintf(m.name, sizeof(m.name), "dev-skey-bad");
        uint8_t wrong_pub[ASH_ED25519_PUB_LEN]{};
        std::memset(wrong_pub, 0x11u, sizeof(wrong_pub));
        const size_t n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &m, wrong_pub, nonce);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 3. reg_number_bad_proof (use a clean socket to read REG_CHAL, then corrupt 0xE2 signature) */
    {
        ash_sock_t num_sock = open_udp_loopback();
        ASSERT_NE(num_sock, ASH_INVALID_SOCK);

        ash_rdv1_msg_t req_chal{};
        req_chal.type = ASH_RDV1_REG;
        std::snprintf(req_chal.name, sizeof(req_chal.name), "123456789");
        const size_t cn = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &req_chal, srv_pub, nonce);
        ASSERT_TRUE(send_udp(num_sock, uport, pkt, cn));

        uint8_t rx[512]{};
        const int r = static_cast<int>(recvfrom(num_sock, reinterpret_cast<char *>(rx),
                                                static_cast<ash_io_len_t>(sizeof(rx)), 0, nullptr, nullptr));
        ASSERT_GT(r, 0);
        ash_rdv1_msg_t chal{};
        ASSERT_TRUE(ash_rdv1_parse(rx, static_cast<size_t>(r), &chal));
        ASSERT_EQ(chal.type, ASH_RDV1_REG_CHAL);

        uint8_t dev_seed[32], dev_pub[32], dev_sec[64];
        std::memset(dev_seed, 0x21u, sizeof(dev_seed));
        ash_ed25519_keypair(dev_seed, dev_pub, dev_sec);

        ash_rdv1_msg_t m{};
        m.type = ASH_RDV1_REG;
        std::snprintf(m.name, sizeof(m.name), "123456789");
        ASSERT_TRUE(ash_rdv1_own_sign(&m, chal.own_nonce, dev_pub, dev_sec));
        m.own_sig[0] ^= 0xFFu;
        const size_t n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &m, srv_pub, nonce);
        ASSERT_TRUE(send_udp(num_sock, uport, pkt, n));
        ash_sock_close(num_sock);
    }

    /* 4. relays_req_bad_token */
    {
        ash_rdv1_msg_t m{};
        m.type    = ASH_RDV1_RELAYS_REQ;
        m.req     = 14u;
        m.sess    = 0x00100001u;
        m.tok     = 0xDEADBEEFu;
        m.pad_len = 8u;
        const size_t n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &m, srv_pub, nonce);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 5. reg_v2_auth_failed (corrupted Ed25519 signature) */
    {
        uint8_t dev_seed[32], dev_pub[32], dev_sec[64];
        std::memset(dev_seed, 0x31u, sizeof(dev_seed));
        ash_ed25519_keypair(dev_seed, dev_pub, dev_sec);

        ash_msg_reg_v2_t r2{};
        r2.ts_ms = ash_wall_ms();
        std::memcpy(r2.pubkey, dev_pub, sizeof(dev_pub));
        std::snprintf(r2.name, sizeof(r2.name), "v2-bad-sig-host");
        ash_reg_v2_sign(&r2, dev_sec);
        r2.sig[0] ^= 0xFFu;
        const size_t n = ash_build_reg_v2(pkt, sizeof(pkt), &r2);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 6. unreg_v2_auth_failed (corrupted Ed25519 signature) */
    {
        uint8_t dev_seed[32], dev_pub[32], dev_sec[64];
        std::memset(dev_seed, 0x32u, sizeof(dev_seed));
        ash_ed25519_keypair(dev_seed, dev_pub, dev_sec);

        ash_msg_unreg_v2_t u2{};
        u2.ts_ms = ash_wall_ms();
        std::memcpy(u2.pubkey, dev_pub, sizeof(dev_pub));
        std::snprintf(u2.name, sizeof(u2.name), "v2-unreg-bad");
        ash_unreg_v2_sign(&u2, dev_sec);
        u2.sig[0] ^= 0xFFu;
        const size_t n = ash_build_unreg_v2(pkt, sizeof(pkt), &u2);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 7. license_invalid (corrupted license bytes on LOOKUP_V2) */
    {
        ash_msg_lookup_v2_t lk{};
        lk.req         = 17u;
        lk.has_license = true;
        std::snprintf(lk.name, sizeof(lk.name), "lk-bad-lic");
        std::memset(lk.license, 0xAAu, sizeof(lk.license));
        const size_t n = ash_build_lookup_v2(pkt, sizeof(pkt), &lk);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 8. node_hb_bad_hmac */
    {
        ash_msg_node_hb_t hb{};
        hb.node_id = 99u;
        hb.ts_ms   = ash_wall_ms();
        uint8_t wrong_cluster[32]{};
        std::memset(wrong_cluster, 0x12u, sizeof(wrong_cluster));
        const size_t n = ash_build_node_hb(pkt, sizeof(pkt), wrong_cluster, &hb);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 9. relay_ticket_invalid */
    {
        ash_msg_relay_bind_t bm{};
        bm.role = 1u;
        std::memset(bm.ticket, 0x55u, sizeof(bm.ticket));
        const size_t n = ash_build_relay_bind(pkt, sizeof(pkt), &bm);
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    /* 10. relay_bad_token */
    {
        const uint8_t payload[4] = { 1, 2, 3, 4 };
        const size_t n = ash_relay_wrap(pkt, sizeof(pkt), 0x00123456u, 0xBAD0BEEFu, payload, sizeof(payload));
        ASSERT_TRUE(send_udp(sock, uport, pkt, n));
    }

    ash_sleep_ms(250u);
    ash_sock_close(sock);
    ash_server_destroy(srv);

    const std::string log_text = read_all_text(log_path);
    const auto lines           = split_lines(log_text);
    ASSERT_GE(lines.size(), 10u) << log_text;
    for (const auto &l : lines) {
        expect_valid_auth_fail_line(l);
    }

    EXPECT_NE(log_text.find("component=signaling reason=skey_missing ip=127.0.0.1 account=- device=de***ss"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=signaling reason=skey_tag_invalid ip=127.0.0.1 account=- device=de***ad"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=signaling reason=reg_number_bad_proof ip=127.0.0.1 account=- device=12***89"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=signaling reason=relays_req_bad_token ip=127.0.0.1 account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=signaling reason=reg_v2_auth_failed ip=127.0.0.1 account=- device=v2***st"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=signaling reason=unreg_v2_auth_failed ip=127.0.0.1 account=- device=v2***ad"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=signaling reason=license_invalid ip=127.0.0.1 account=- device=lk***ic"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=signaling reason=node_hb_bad_hmac ip=127.0.0.1 account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=relay reason=relay_ticket_invalid ip=127.0.0.1 account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=relay reason=relay_bad_token ip=127.0.0.1 account=- device=-"),
              std::string::npos) << log_text;
}

TEST_F(AuditNetEnv, AccountHttpAuthFailuresProxyIpAndNoSecretsLeaked) {
    TempDirGuard td("http");
    const fs::path log_path       = td.dir / "audit.log";
    const fs::path db_path        = td.dir / "accounts.db";
    const std::string log_path_s  = log_path.string();
    const std::string db_path_s   = db_path.string();

    std::mutex otp_mu;
    std::string last_otp;
    struct OtpCtx {
        std::mutex  *mu;
        std::string *otp;
    } otp_ctx{ &otp_mu, &last_otp };

    ash_server_cfg_t cfg{};
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip                        = "127.0.0.1";
    cfg.udp_port                       = 0u;
    cfg.enable_nat_probe               = false;
    cfg.account_port                   = 65535u;
    cfg.account_bind_ip                = "127.0.0.1";
    cfg.account_db_path                = db_path_s.c_str();
    cfg.account_pbkdf2_iters           = 1000u;
    cfg.account_allow_otp_without_smtp = true;
    cfg.account_trust_loopback_proxy   = true;
    cfg.account_on_otp_cb = [](const char *, ash_acc_otp_purpose_t, const char *code6, void *ctx) {
        auto *c = static_cast<OtpCtx *>(ctx);
        std::lock_guard<std::mutex> lk(*c->mu);
        *c->otp = code6 != nullptr ? code6 : "";
    };
    cfg.account_on_otp_ctx = &otp_ctx;
    cfg.audit_log_path     = log_path_s.c_str();

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const uint16_t hport = ash_server_account_port(srv);
    ASSERT_NE(hport, 0u);

    const std::string proxy_ip = "198.51.100.77";
    const std::string xff      = "X-Forwarded-For: " + proxy_ip + "\r\n";

    /* Register user */
    ASSERT_EQ(http_call(hport, "POST", "/api/v1/account/send-code",
                        R"({"email":"alice@example.com","purpose":"register"})", xff).status, 200);
    std::string reg_otp;
    {
        std::lock_guard<std::mutex> lk(otp_mu);
        reg_otp = last_otp;
    }
    ASSERT_EQ(reg_otp.size(), 6u);

    uint8_t salt[16], ver[32], bad_ver[32], env[20];
    std::memset(salt, 0x11u, sizeof(salt));
    std::memset(ver, 0x22u, sizeof(ver));
    std::memset(bad_ver, 0x99u, sizeof(bad_ver));
    std::memset(env, 0x33u, sizeof(env));

    const std::string ver_b64     = to_b64(ver, sizeof(ver));
    const std::string bad_ver_b64 = to_b64(bad_ver, sizeof(bad_ver));
    const std::string kdf_json    = "{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(salt, sizeof(salt)) +
                                    "\",\"m\":32768,\"t\":6,\"p\":4}";
    const std::string dev_json    = R"({"device_id":"dev-uuid-1234","device_name":"PC","platform":"windows"})";

    /* 1. Invalid OTP on register -> otp_invalid with masked email + device + proxy IP */
    const HttpResp r_bad_otp = http_call(
        hport, "POST", "/api/v1/account/register",
        "{\"email\":\"alice@example.com\",\"code\":\"000000\",\"kdf\":" + kdf_json +
        ",\"device\":" + dev_json + ",\"auth_verifier\":\"" + ver_b64 +
        "\",\"cfg_key_envelope\":\"" + to_b64(env, sizeof(env)) + "\"}",
        xff);
    EXPECT_EQ(r_bad_otp.status, 400);

    /* Valid register */
    const HttpResp r_reg = http_call(
        hport, "POST", "/api/v1/account/register",
        "{\"email\":\"alice@example.com\",\"code\":\"" + reg_otp + "\",\"kdf\":" + kdf_json +
        ",\"device\":" + dev_json + ",\"auth_verifier\":\"" + ver_b64 +
        "\",\"cfg_key_envelope\":\"" + to_b64(env, sizeof(env)) + "\"}",
        xff);
    ASSERT_EQ(r_reg.status, 200);
    const std::string tok1 = json_get_str(r_reg.body, "access_token");
    const std::string ref1 = json_get_str(r_reg.body, "refresh_token");
    ASSERT_FALSE(tok1.empty());
    ASSERT_FALSE(ref1.empty());

    /* 2. Wrong password on login -> invalid_credentials */
    EXPECT_EQ(http_call(
        hport, "POST", "/api/v1/account/login",
        "{\"email\":\"alice@example.com\",\"auth_verifier\":\"" + bad_ver_b64 +
        "\",\"device\":" + dev_json + ",\"keep_signed_in\":true}",
        xff).status, 401);

    /* 3. Early DELETE /api/v1/sync/secrets malformed body -> wrong_password */
    EXPECT_EQ(http_call(
        hport, "DELETE", "/api/v1/sync/secrets", "",
        xff + "Authorization: Bearer " + tok1 + "\r\n").status, 401);

    /* 4. Early DELETE /api/v1/sync/secrets invalid auth_verifier -> wrong_password */
    EXPECT_EQ(http_call(
        hport, "DELETE", "/api/v1/sync/secrets",
        R"({"auth_verifier":"not-valid-base64"})",
        xff + "Authorization: Bearer " + tok1 + "\r\n").status, 401);

    /* 5. Valid-auth wrong password on DELETE /api/v1/sync/secrets -> wrong_password */
    EXPECT_EQ(http_call(
        hport, "DELETE", "/api/v1/sync/secrets",
        "{\"auth_verifier\":\"" + bad_ver_b64 + "\"}",
        xff + "Authorization: Bearer " + tok1 + "\r\n").status, 401);

    /* 6. PUT /api/v1/sync/secrets/envelope bad_proof_fmt -> proof_invalid */
    EXPECT_EQ(http_call(
        hport, "PUT", "/api/v1/sync/secrets/envelope",
        "{\"sec_key_epoch\":1,\"kdf\":" + kdf_json +
        ",\"passphrase_envelope\":\"" + to_b64(env, sizeof(env)) +
        "\",\"recovery_envelope\":\"" + to_b64(env, sizeof(env)) +
        "\",\"new_sec_proof_verifier\":\"" + ver_b64 +
        "\",\"old_sec_proof_key\":\"short\"}",
        xff + "Authorization: Bearer " + tok1 + "\r\n").status, 401);

    /* 7. Wrong current password on change-password -> current_password_wrong */
    EXPECT_EQ(http_call(
        hport, "POST", "/api/v1/account/change-password",
        "{\"auth_verifier_old\":\"" + bad_ver_b64 + "\",\"auth_verifier_new\":\"" + ver_b64 +
        "\",\"kdf_new\":" + kdf_json + ",\"cfg_key_envelope_new\":\"" + to_b64(env, sizeof(env)) + "\"}",
        xff + "Authorization: Bearer " + tok1 + "\r\n").status, 401);

    /* 8. Invalid reset ticket -> reset_ticket_invalid */
    EXPECT_EQ(http_call(
        hport, "POST", "/api/v1/account/reset-password/commit",
        "{\"email\":\"alice@example.com\",\"reset_ticket\":\"bad-ticket\",\"kdf\":" + kdf_json +
        ",\"auth_verifier\":\"" + ver_b64 + "\",\"cfg_key_envelope\":\"" + to_b64(env, sizeof(env)) +
        "\",\"device\":" + dev_json + "}",
        xff).status, 400);

    /* 9. Bad Bearer -> unauthorized */
    EXPECT_EQ(http_call(
        hport, "GET", "/api/v1/account/devices", "",
        xff + "Authorization: Bearer 0000000000000000000000000000000000000000000000000000000000000000\r\n").status, 401);

    /* 10. Reuse refresh token -> token_expired */
    const HttpResp r_ref = http_call(
        hport, "POST", "/api/v1/account/token/refresh",
        "{\"refresh_token\":\"" + ref1 + "\"}", xff);
    ASSERT_EQ(r_ref.status, 200);
    const std::string tok2 = json_get_str(r_ref.body, "access_token");
    EXPECT_EQ(http_call(
        hport, "POST", "/api/v1/account/token/refresh",
        "{\"refresh_token\":\"" + ref1 + "\"}", xff).status, 401);

    /* 11. Login second & third devices: delete first device -> tok2 gets device_revoked;
     *     change password on tok3 -> other device tok4 gets session_revoked */
    const HttpResp r_login2 = http_call(
        hport, "POST", "/api/v1/account/login",
        "{\"email\":\"alice@example.com\",\"auth_verifier\":\"" + ver_b64 +
        "\",\"device\":{\"device_id\":\"dev-uuid-5678\",\"device_name\":\"PC2\",\"platform\":\"linux\"},\"keep_signed_in\":true}",
        xff);
    ASSERT_EQ(r_login2.status, 200);
    const std::string tok3 = json_get_str(r_login2.body, "access_token");
    ASSERT_FALSE(tok3.empty());

    const HttpResp r_login3 = http_call(
        hport, "POST", "/api/v1/account/login",
        "{\"email\":\"alice@example.com\",\"auth_verifier\":\"" + ver_b64 +
        "\",\"device\":{\"device_id\":\"dev-uuid-9999\",\"device_name\":\"PC3\",\"platform\":\"linux\"},\"keep_signed_in\":true}",
        xff);
    ASSERT_EQ(r_login3.status, 200);
    const std::string tok4 = json_get_str(r_login3.body, "access_token");
    ASSERT_FALSE(tok4.empty());

    ASSERT_EQ(http_call(
        hport, "DELETE", "/api/v1/account/devices/dev-uuid-1234", "",
        xff + "Authorization: Bearer " + tok3 + "\r\n").status, 200);
    EXPECT_EQ(http_call(
        hport, "GET", "/api/v1/account/devices", "",
        xff + "Authorization: Bearer " + tok2 + "\r\n").status, 401);

    /* Change password with valid old password on tok3 -> revokes other sessions (tok4 -> session_revoked) */
    ASSERT_EQ(http_call(
        hport, "POST", "/api/v1/account/change-password",
        "{\"auth_verifier_old\":\"" + ver_b64 + "\",\"auth_verifier_new\":\"" + ver_b64 +
        "\",\"kdf_new\":" + kdf_json + ",\"cfg_key_envelope_new\":\"" + to_b64(env, sizeof(env)) + "\"}",
        xff + "Authorization: Bearer " + tok3 + "\r\n").status, 200);
    EXPECT_EQ(http_call(
        hport, "GET", "/api/v1/account/devices", "",
        xff + "Authorization: Bearer " + tok4 + "\r\n").status, 401);

    /* 12. Rate limit via send-code cooldown -> rate_limited */
    EXPECT_EQ(http_call(
        hport, "POST", "/api/v1/account/send-code",
        R"({"email":"alice@example.com","purpose":"register"})", xff).status, 429);

    ash_server_destroy(srv);

    const std::string log_text = read_all_text(log_path);
    const auto lines           = split_lines(log_text);
    ASSERT_GE(lines.size(), 13u) << log_text;
    for (const auto &l : lines) {
        expect_valid_auth_fail_line(l);
    }

    EXPECT_NE(log_text.find("component=account_http reason=otp_invalid ip=" + proxy_ip + " account=a***e@example.com device=de***34"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=invalid_credentials ip=" + proxy_ip + " account=a***e@example.com device=de***34"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=wrong_password ip=" + proxy_ip + " account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=proof_invalid ip=" + proxy_ip + " account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=current_password_wrong ip=" + proxy_ip + " account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=reset_ticket_invalid ip=" + proxy_ip + " account=a***e@example.com device=de***34"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=unauthorized ip=" + proxy_ip + " account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=token_expired ip=" + proxy_ip + " account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=device_revoked ip=" + proxy_ip + " account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=session_revoked ip=" + proxy_ip + " account=- device=-"),
              std::string::npos) << log_text;
    EXPECT_NE(log_text.find("component=account_http reason=rate_limited ip=" + proxy_ip + " account=a***e@example.com device=-"),
              std::string::npos) << log_text;

    /* Zero secrets/tokens/verifiers leaked */
    EXPECT_EQ(log_text.find(ver_b64), std::string::npos);
    EXPECT_EQ(log_text.find(bad_ver_b64), std::string::npos);
    EXPECT_EQ(log_text.find(tok1), std::string::npos);
    EXPECT_EQ(log_text.find(tok2), std::string::npos);
    EXPECT_EQ(log_text.find(tok3), std::string::npos);
    EXPECT_EQ(log_text.find(tok4), std::string::npos);
    EXPECT_EQ(log_text.find(ref1), std::string::npos);
    EXPECT_EQ(log_text.find(reg_otp), std::string::npos);
}

TEST(AuditConcurrency, MultiThreadedIntactLines) {
    TempDirGuard td("conc");
    const fs::path log_path = td.dir / "audit.log";

    ash_audit_logger_t logger{};
    ASSERT_TRUE(ash_audit_init(&logger, log_path.string().c_str()));

    static constexpr int kThreads   = 8;
    static constexpr int kPerThread = 100;
    std::vector<std::thread> threads;
    threads.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&logger, t]() {
            const std::string ip   = "192.0.2." + std::to_string(10 + t);
            const std::string acct = "user" + std::to_string(t) + "@example.com";
            const std::string dev  = "device-node-" + std::to_string(100 + t);
            for (int i = 0; i < kPerThread; ++i) {
                ash_audit_log_auth_fail(&logger, "account_http", "invalid_credentials",
                                        ip.c_str(), acct.c_str(), dev.c_str());
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }

    EXPECT_EQ(ash_atomic_load(&logger.lines_written), static_cast<uint64_t>(kThreads * kPerThread));
    EXPECT_EQ(ash_atomic_load(&logger.write_errors), 0ULL);
    ash_audit_destroy(&logger);

    const auto lines = split_lines(read_all_text(log_path));
    ASSERT_EQ(lines.size(), static_cast<size_t>(kThreads * kPerThread));
    for (const auto &l : lines) {
        expect_valid_auth_fail_line(l, "account_http", "invalid_credentials");
    }
}
