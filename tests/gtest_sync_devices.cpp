#include <gtest/gtest.h>

#include "ash_account.h"
#include "ash_common.h"
#include "ash_crypto.h"
#include "ash_http_account.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

struct SyncTestCtx {
    uint64_t    now_ms = 1700000000000ULL;
    std::string last_code;
};

uint64_t sync_now_ms_cb(void *ctx) {
    return static_cast<const SyncTestCtx *>(ctx)->now_ms;
}

void sync_otp_cb(const char *email, ash_acc_otp_purpose_t purpose, const char *code6, void *ctx) {
    (void)email;
    (void)purpose;
    static_cast<SyncTestCtx *>(ctx)->last_code = code6 ? code6 : "";
}

ash_acc_kdf_t make_kdf(uint8_t s = 0x11u) {
    ash_acc_kdf_t kdf{};
    kdf.alg   = ASH_ACC_KDF_ALG_ARGON2ID;
    kdf.m_kib = ASH_ACC_KDF_MEM_DEF_KIB;
    kdf.t     = ASH_ACC_KDF_ITER_DEF;
    kdf.p     = ASH_ACC_KDF_PAR_DEF;
    std::memset(kdf.salt, s, sizeof(kdf.salt));
    return kdf;
}

ash_acc_device_input_t make_dev(const char *id, const char *name) {
    ash_acc_device_input_t d{};
    std::snprintf(d.device_id, sizeof(d.device_id), "%s", id);
    std::snprintf(d.device_name, sizeof(d.device_name), "%s", name);
    std::snprintf(d.device_code, sizeof(d.device_code), "123456789");
    std::snprintf(d.platform, sizeof(d.platform), "windows");
    return d;
}

std::string to_b64(const uint8_t *data, size_t len) {
    std::vector<char> buf(((len + 2u) / 3u) * 4u + 8u);
    const size_t n = ash_base64_encode(data, len, true, buf.data(), buf.size());
    return std::string(buf.data(), n);
}

struct HttpResp {
    int         status = 0;
    std::string headers;
    std::string body;
};

HttpResp http_call(uint16_t port,
                   const std::string &method,
                   const std::string &path,
                   const std::string &body,
                   const std::string &token,
                   const std::string &extra_headers = {}) {
    HttpResp out{};
    ash_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == ASH_INVALID_SOCK) return out;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    (void)inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, reinterpret_cast<const sockaddr *>(&addr), static_cast<socklen_t>(sizeof(addr))) != 0) {
        ash_sock_close(s);
        return out;
    }

    std::string req = method + " " + path + " HTTP/1.1\r\n"
                      "Host: 127.0.0.1\r\n"
                      "Authorization: Bearer " + token + "\r\n"
                      "Connection: close\r\n" +
                      extra_headers;
    if (!body.empty() || method == "PUT" || method == "POST") {
        req += "Content-Type: application/json\r\n"
               "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n" + body;

    size_t off = 0u;
    while (off < req.size()) {
#ifdef _WIN32
        int wr = send(s, req.data() + off, static_cast<int>(req.size() - off), 0);
#else
        ssize_t wr = send(s, req.data() + off, req.size() - off, 0);
#endif
        if (wr <= 0) break;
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
    out.headers = raw.substr(0u, sep);
    out.body    = raw.substr(sep + 4u);
    const size_t sp = out.headers.find(' ');
    if (sp != std::string::npos) out.status = std::atoi(out.headers.c_str() + sp + 1u);
    return out;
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

void register_and_login_two(ash_account_svc_t *svc,
                            SyncTestCtx &ctx,
                            const char *email,
                            const char *ip_base,
                            ash_acc_auth_result_t &authA,
                            ash_acc_auth_result_t &authB) {
    uint32_t cd = 0u, ttl = 0u;
    ash_acc_err_detail_t d{};
    ASSERT_EQ(ash_account_send_code(svc, ip_base, email, ASH_ACC_PURPOSE_REGISTER, &cd, &ttl, &d), ASH_ACC_OK);
    const ash_acc_kdf_t kdf = make_kdf();
    uint8_t ver[32];
    std::memset(ver, 0x22u, sizeof(ver));
    const uint8_t env[16] = { 1, 2, 3, 4 };
    const auto dA = make_dev("dev-A", "PC-A");
    const auto dB = make_dev("dev-B", "Mac-B");
    ASSERT_EQ(ash_account_register(svc, ip_base, email, ctx.last_code.c_str(), &kdf, ver, env, sizeof(env),
                                   1u, &dA, true, &authA, &d),
              ASH_ACC_OK);
    ASSERT_EQ(ash_account_login(svc, ip_base, email, ver, &dB, true, &authB, &d), ASH_ACC_OK);
}

} // namespace

TEST(SyncDevices, MonotonicVersionCas409AndEpochMismatch) {
    ASSERT_TRUE(ash_net_init());
    SyncTestCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.max_sync_dev_items     = ASH_SYNC_DEV_MAX_ITEMS;
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = sync_otp_cb;
    cfg.now_ms_fn              = sync_now_ms_cb;
    cfg.user_ctx               = &ctx;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    ash_acc_auth_result_t authA{}, authB{};
    register_and_login_two(svc, ctx, "cas@example.com", "198.51.100.1", authA, authB);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port    = 65535u;
    hcfg.acc_svc = svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    const std::string rec_hex = "00112233445566778899aabbccddeeff";
    const std::vector<uint8_t> ct1(570u, 0x41u);
    const std::vector<uint8_t> ctA(570u, 0x42u);
    const std::vector<uint8_t> ctB(570u, 0x43u);

    /* Initial PUT (base_version = 0 -> v1) */
    const HttpResp r1 = http_call(port, "PUT", "/api/v1/sync/devices/" + rec_hex,
                                  "{\"base_version\":0,\"client_mutation_id\":\"mut-0\","
                                  "\"key_epoch\":1,\"deleted\":false,\"ciphertext_b64\":\"" +
                                      to_b64(ct1.data(), ct1.size()) + "\"}",
                                  authA.access_token);
    ASSERT_EQ(r1.status, 200);
    EXPECT_EQ(json_get_u64(r1.body, "version"), 1ULL);
    EXPECT_NE(r1.headers.find("ETag: \"v1\""), std::string::npos);

    /* Device A updates v1 -> v2 with If-Match */
    const HttpResp rA = http_call(port, "PUT", "/api/v1/sync/devices/" + rec_hex,
                                  "{\"base_version\":1,\"client_mutation_id\":\"mut-A\","
                                  "\"key_epoch\":1,\"deleted\":false,\"ciphertext_b64\":\"" +
                                      to_b64(ctA.data(), ctA.size()) + "\"}",
                                  authA.access_token, "If-Match: \"v1\"\r\n");
    ASSERT_EQ(rA.status, 200);
    EXPECT_EQ(json_get_u64(rA.body, "version"), 2ULL);

    /* Device B updates stale base_version = 1 -> 409 version_mismatch carrying A's ciphertext */
    const HttpResp rB = http_call(port, "PUT", "/api/v1/sync/devices/" + rec_hex,
                                  "{\"base_version\":1,\"client_mutation_id\":\"mut-B\","
                                  "\"key_epoch\":1,\"deleted\":false,\"ciphertext_b64\":\"" +
                                      to_b64(ctB.data(), ctB.size()) + "\"}",
                                  authB.access_token);
    ASSERT_EQ(rB.status, 409);
    EXPECT_EQ(json_get_str(rB.body, "error"), "version_mismatch");
    EXPECT_EQ(json_get_u64(rB.body, "version"), 2ULL);
    EXPECT_EQ(json_get_str(rB.body, "ciphertext_b64"), to_b64(ctA.data(), ctA.size()));

    /* Stale key_epoch (e.g. 99 != 1) -> 409 epoch_mismatch */
    const HttpResp rEp = http_call(port, "PUT", "/api/v1/sync/devices/" + rec_hex,
                                   "{\"base_version\":2,\"client_mutation_id\":\"mut-ep\","
                                   "\"key_epoch\":99,\"deleted\":false,\"ciphertext_b64\":\"" +
                                       to_b64(ctB.data(), ctB.size()) + "\"}",
                                   authB.access_token);
    ASSERT_EQ(rEp.status, 409);
    EXPECT_EQ(json_get_str(rEp.body, "error"), "epoch_mismatch");
    EXPECT_EQ(json_get_u64(rEp.body, "current_cfg_epoch"), 1ULL);

    /* Pull GET */
    const HttpResp rPull = http_call(port, "GET", "/api/v1/sync/devices?since_seq=0&limit=10", "", authB.access_token);
    ASSERT_EQ(rPull.status, 200);
    EXPECT_EQ(json_get_u64(rPull.body, "server_seq"), 2ULL);
    EXPECT_NE(rPull.body.find(rec_hex), std::string::npos);

    ash_http_account_stop(http);
    ash_account_destroy(svc);
}

TEST(SyncDevices, IdempotentMutationIdSurvivesTimeoutRetry) {
    SyncTestCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.max_sync_dev_items     = ASH_SYNC_DEV_MAX_ITEMS;
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = sync_otp_cb;
    cfg.now_ms_fn              = sync_now_ms_cb;
    cfg.user_ctx               = &ctx;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    ash_acc_auth_result_t authA{}, authB{};
    register_and_login_two(svc, ctx, "idem@example.com", "198.51.100.2", authA, authB);

    const uint8_t rec_id[16] = { 1, 2, 3, 4 };
    const std::vector<uint8_t> ct(570u, 0x55u);
    ash_sync_dev_put_result_t res{};
    ash_acc_err_detail_t detail{};

    ASSERT_EQ(ash_account_put_device(svc, authA.access_token, rec_id, 0ULL, false, 0ULL,
                                     "m0", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_OK);
    ASSERT_EQ(ash_account_put_device(svc, authA.access_token, rec_id, 1ULL, false, 0ULL,
                                     "m0b", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_OK);
    ASSERT_EQ(res.version, 2ULL);

    /* base=2, mut="m1" -> v3 */
    ASSERT_EQ(ash_account_put_device(svc, authA.access_token, rec_id, 2ULL, false, 0ULL,
                                     "m1", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(res.version, 3ULL);
    const uint64_t v3_seq = res.sync_seq;

    /* Timeout retry with same (base=2, mut="m1") -> 200 idempotent OK at v3 */
    ASSERT_EQ(ash_account_put_device(svc, authA.access_token, rec_id, 2ULL, false, 0ULL,
                                     "m1", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(res.version, 3ULL);
    EXPECT_EQ(res.sync_seq, v3_seq);

    /* Different mutation id mut="m2" at stale base=2 -> 409 CONFLICT */
    EXPECT_EQ(ash_account_put_device(svc, authB.access_token, rec_id, 2ULL, false, 0ULL,
                                     "m2", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_ERR_CONFLICT);

    ash_account_destroy(svc);
}

TEST(SyncDevices, TombstonePreventsResurrectionAndEvictsOnFullQuotaAfter90Days) {
    SyncTestCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.max_sync_dev_items     = ASH_SYNC_DEV_MAX_ITEMS;
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = sync_otp_cb;
    cfg.now_ms_fn              = sync_now_ms_cb;
    cfg.user_ctx               = &ctx;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    ash_acc_auth_result_t authA{}, authB{};
    register_and_login_two(svc, ctx, "tomb@example.com", "198.51.100.3", authA, authB);

    const std::vector<uint8_t> ct(128u, 0x77u);
    ash_sync_dev_put_result_t res{};
    ash_acc_err_detail_t detail{};

    /* Fill all 512 slots as deleted tombstones */
    for (uint32_t i = 0u; i < ASH_SYNC_DEV_MAX_ITEMS; ++i) {
        uint8_t rec[16]{};
        ash_put_be32(rec, i + 1u);
        ASSERT_EQ(ash_account_put_device(svc, authA.access_token, rec, 0ULL, false, 0ULL,
                                         "init", 1u, true, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
                  ASH_ACC_OK);
    }

    /* Tombstone prevents resurrection with stale base_version=0; double delete converges cleanly */
    uint8_t rec1[16]{};
    ash_put_be32(rec1, 1u);
    EXPECT_EQ(ash_account_put_device(svc, authB.access_token, rec1, 0ULL, false, 0ULL,
                                     "resurrect", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_ERR_CONFLICT);
    const uint64_t tomb1_ver = res.server_record.version;
    EXPECT_EQ(ash_account_put_device(svc, authB.access_token, rec1, 0ULL, false, 0ULL,
                                     "double-del", 1u, true, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(res.version, tomb1_ver);

    /* 513th before 90 days -> 409 quota_exceeded */
    uint8_t rec513[16]{};
    ash_put_be32(rec513, 9999u);
    EXPECT_EQ(ash_account_put_device(svc, authA.access_token, rec513, 0ULL, false, 0ULL,
                                     "m513", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_ERR_QUOTA_EXCEEDED);

    /* Advance 91 days -> re-auth (1h access token expired) -> 513th evicts expired tombstones and advances min_retained_seq */
    ctx.now_ms += 91ULL * 86400ULL * 1000ULL;
    {
        uint8_t ver[32];
        std::memset(ver, 0x22u, sizeof(ver));
        const auto dA = make_dev("dev-A", "PC-A");
        ASSERT_EQ(ash_account_login(svc, "198.51.100.3", "tomb@example.com", ver, &dA, true, &authA, &detail),
                  ASH_ACC_OK);
    }
    EXPECT_EQ(ash_account_put_device(svc, authA.access_token, rec513, 0ULL, false, 0ULL,
                                     "m513", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &detail),
              ASH_ACC_OK);

    /* Old cursor since_seq=10 -> 410 cursor_expired */
    uint64_t srv_seq = 0ULL, min_ret = 0ULL;
    size_t cnt = 0u;
    EXPECT_EQ(ash_account_pull_devices(svc, authA.access_token, 10ULL, 100u, nullptr, nullptr, nullptr,
                                       &srv_seq, &min_ret, nullptr, nullptr, 0u, &cnt, &detail),
              ASH_ACC_ERR_GONE);
    EXPECT_GE(min_ret, 513ULL);

    /* Full pull since_seq=0 succeeds */
    ash_sync_dev_view_t item{};
    ASSERT_EQ(ash_account_pull_devices(svc, authA.access_token, 0ULL, 100u, nullptr, nullptr, nullptr,
                                       &srv_seq, &min_ret, nullptr, &item, 1u, &cnt, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(cnt, 1u);
    EXPECT_EQ(std::memcmp(item.record_id, rec513, 16u), 0);

    ash_account_destroy(svc);
}

TEST(SyncDevices, VariableStorageBenchmark100Accounts50DevicesAndIsolation) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_sync_bench.db";
    std::error_code ec;
    fs::remove(db_file, ec);
    fs::remove_all(fs::path(db_file.string() + ".shards"), ec);
    const std::string db_str = db_file.string();

    SyncTestCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.max_sync_dev_items     = ASH_SYNC_DEV_MAX_ITEMS;
    cfg.pbkdf2_iters           = 100u; /* Benchmark isolates slot/storage cost */
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = sync_otp_cb;
    cfg.now_ms_fn              = sync_now_ms_cb;
    cfg.user_ctx               = &ctx;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    const size_t base_mem = ash_account_memory_bytes(svc);
    std::vector<ash_acc_auth_result_t> users(100u);
    const ash_acc_kdf_t kdf = make_kdf();
    uint8_t ver[32];
    std::memset(ver, 0x33u, sizeof(ver));
    const uint8_t env[16] = { 5, 6, 7 };

    for (size_t u = 0u; u < 100u; ++u) {
        char email[64]{}, ip[32]{};
        std::snprintf(email, sizeof(email), "u%zu@example.com", u);
        std::snprintf(ip, sizeof(ip), "198.51.%zu.%zu", (u / 200u) + 1u, (u % 200u) + 1u);
        uint32_t cd = 0u, ttl = 0u;
        ash_acc_err_detail_t d{};
        ASSERT_EQ(ash_account_send_code(svc, ip, email, ASH_ACC_PURPOSE_REGISTER, &cd, &ttl, &d), ASH_ACC_OK);
        const auto dev = make_dev("dev-u", "Host");
        ASSERT_EQ(ash_account_register(svc, ip, email, ctx.last_code.c_str(), &kdf, ver, env, sizeof(env),
                                       1u, &dev, true, &users[u], &d),
                  ASH_ACC_OK);
    }

    const std::vector<uint8_t> ct(570u, 0xABu);
    const auto t_put_start = std::chrono::steady_clock::now();
    for (size_t u = 0u; u < 100u; ++u) {
        for (uint32_t k = 0u; k < 50u; ++k) {
            uint8_t rec[16]{};
            ash_put_be32(rec, k + 1u);
            ash_sync_dev_put_result_t res{};
            ash_acc_err_detail_t d{};
            ASSERT_EQ(ash_account_put_device(svc, users[u].access_token, rec, 0ULL, false, 0ULL,
                                             "bm", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res, &d),
                      ASH_ACC_OK);
        }
    }
    const auto put_us = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - t_put_start).count();
    const double avg_put_ms = static_cast<double>(put_us) / (5000.0 * 1000.0);

    const size_t delta_mem = ash_account_memory_bytes(svc) - base_mem;
    EXPECT_LT(delta_mem, 8u * 1024u * 1024u);

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define ASH_TEST_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(undefined_behavior_sanitizer)
#define ASH_TEST_SANITIZER 1
#endif
#endif
#ifndef ASH_TEST_SANITIZER
#define ASH_TEST_SANITIZER 0
#endif

    const auto t_flush_start = std::chrono::steady_clock::now();
    ASSERT_TRUE(ash_account_flush(svc));
    const auto flush_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t_flush_start).count();

    /* Steady-state single-shard flush (mutating 1 account/shard only touches 1 shard_XX.dat) */
    uint8_t steady_rec[16]{};
    ash_put_be32(steady_rec, 999u);
    {
        ash_sync_dev_put_result_t sres{};
        ash_acc_err_detail_t sd{};
        ASSERT_EQ(ash_account_put_device(svc, users[99].access_token, steady_rec, 0ULL, false, 0ULL,
                                         "steady", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &sres, &sd),
                  ASH_ACC_OK);
    }
    const auto t_single_flush_start = std::chrono::steady_clock::now();
    ASSERT_TRUE(ash_account_flush(svc));
    const auto single_flush_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t_single_flush_start).count();

#if defined(NDEBUG) && !ASH_TEST_SANITIZER
    EXPECT_LT(avg_put_ms, 1.0);
    /* Cold 100-account flush writes ~85 separate durable shard files (fsync/_commit + atomic rename per file);
     * measured 94-119 ms on Windows NTFS and ~516 ms on WSL2 ext4 vs 1 monolith file previously. */
    EXPECT_LT(flush_ms, 800);
    /* Steady-state single-shard flush touches only 1 dirty shard and stays well below the 50 ms budget. */
    EXPECT_LT(single_flush_ms, 50);
#else
    (void)avg_put_ms;
    (void)flush_ms;
    (void)single_flush_ms;
#endif

    /* Cross-account isolation: user 0 cannot see user 1's records; removed device returns 401 device_revoked */
    ash_acc_err_detail_t d{};
    uint8_t u1_secret_rec[16]{};
    std::memset(u1_secret_rec, 0xEEu, sizeof(u1_secret_rec));
    {
        ash_sync_dev_put_result_t res1{};
        ASSERT_EQ(ash_account_put_device(svc, users[1].access_token, u1_secret_rec, 0ULL, false, 0ULL,
                                         "iso", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &res1, &d),
                  ASH_ACC_OK);
        std::vector<ash_sync_dev_view_t> u0_items(64u);
        size_t u0_cnt = 0u;
        ASSERT_EQ(ash_account_pull_devices(svc, users[0].access_token, 0ULL, 64u, nullptr, nullptr, nullptr,
                                           nullptr, nullptr, nullptr, u0_items.data(), u0_items.size(), &u0_cnt, &d),
                  ASH_ACC_OK);
        EXPECT_EQ(u0_cnt, 50u);
        for (size_t i = 0u; i < u0_cnt; ++i) {
            EXPECT_NE(std::memcmp(u0_items[i].record_id, u1_secret_rec, 16u), 0);
        }
    }

    ash_acc_auth_result_t u0_dev2{};
    const auto dev2 = make_dev("dev-u-2", "Second");
    ASSERT_EQ(ash_account_login(svc, "198.51.99.1", "u0@example.com", ver, &dev2, true, &u0_dev2, &d), ASH_ACC_OK);
    ASSERT_EQ(ash_account_remove_device(svc, users[0].access_token, "dev-u-2", &d), ASH_ACC_OK);
    size_t rev_cnt = 0u;
    EXPECT_EQ(ash_account_pull_devices(svc, u0_dev2.access_token, 0ULL, 10u, nullptr, nullptr, nullptr,
                                       nullptr, nullptr, nullptr, nullptr, 0u, &rev_cnt, &d),
              ASH_ACC_ERR_DEVICE_REVOKED);

    /* Reopen persisted ASHA snapshot and verify tombstone deleted_at_ms, min_retained_seq, and last_mutation_id */
    uint8_t tomb_rec[16]{};
    ash_put_be32(tomb_rec, 77777u);
    {
        ash_sync_dev_put_result_t tr{};
        ASSERT_EQ(ash_account_put_device(svc, users[2].access_token, tomb_rec, 0ULL, false, 0ULL,
                                         "tomb-mut-persist", 1u, true, ct.data(), static_cast<uint16_t>(ct.size()),
                                         &tr, &d),
                  ASH_ACC_OK);
    }
    ash_account_destroy(svc);

    ash_account_svc_t *svc_reopen = ash_account_create(&cfg);
    ASSERT_NE(svc_reopen, nullptr);
    {
        /* Idempotent retry of tomb-mut-persist survives snapshot restart */
        ash_sync_dev_put_result_t tr2{};
        ASSERT_EQ(ash_account_put_device(svc_reopen, users[2].access_token, tomb_rec, 0ULL, false, 0ULL,
                                         "tomb-mut-persist", 1u, true, ct.data(), static_cast<uint16_t>(ct.size()),
                                         &tr2, &d),
                  ASH_ACC_OK);
        EXPECT_EQ(tr2.version, 1ULL);

        /* Fill users[2] up to 512, advance 91 days, verify deleted_at_ms persisted across restart triggers eviction + min_retained_seq */
        for (uint32_t k = 50u; k < ASH_SYNC_DEV_MAX_ITEMS - 1u; ++k) {
            uint8_t extra[16]{};
            ash_put_be32(extra, 1000u + k);
            ASSERT_EQ(ash_account_put_device(svc_reopen, users[2].access_token, extra, 0ULL, false, 0ULL,
                                             "fill", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &tr2, &d),
                      ASH_ACC_OK);
        }
        ctx.now_ms += 91ULL * 86400ULL * 1000ULL;
        const auto u2_dev = make_dev("dev-u", "Host");
        ASSERT_EQ(ash_account_login(svc_reopen, "198.51.1.3", "u2@example.com", ver, &u2_dev, true, &users[2], &d),
                  ASH_ACC_OK);
        uint8_t overflow_rec[16]{};
        ash_put_be32(overflow_rec, 88888u);
        EXPECT_EQ(ash_account_put_device(svc_reopen, users[2].access_token, overflow_rec, 0ULL, false, 0ULL,
                                         "ovf", 1u, false, ct.data(), static_cast<uint16_t>(ct.size()), &tr2, &d),
                  ASH_ACC_OK);
        ASSERT_TRUE(ash_account_flush(svc_reopen));
    }
    ash_account_destroy(svc_reopen);

    ash_account_svc_t *svc_reopen2 = ash_account_create(&cfg);
    ASSERT_NE(svc_reopen2, nullptr);
    uint64_t srv_seq = 0ULL, min_ret = 0ULL;
    size_t cnt_after = 0u;
    EXPECT_EQ(ash_account_pull_devices(svc_reopen2, users[2].access_token, 1ULL, 10u, nullptr, nullptr, nullptr,
                                       &srv_seq, &min_ret, nullptr, nullptr, 0u, &cnt_after, &d),
              ASH_ACC_ERR_GONE);
    EXPECT_GT(min_ret, 1ULL);
    ash_account_destroy(svc_reopen2);
    fs::remove(db_file, ec);
    fs::remove_all(fs::path(db_file.string() + ".shards"), ec);
}

TEST(SyncDevices, UnboundedDefaultAllowsOver512SyncDevicesAcrossRestart) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_sync_dev_over512.db";
    std::error_code ec;
    fs::remove(db_file, ec);
    fs::remove_all(fs::path(db_file.string() + ".shards"), ec);
    const std::string db_str = db_file.string();

    SyncTestCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    EXPECT_EQ(cfg.max_sync_dev_items, 0u);
    cfg.db_path                = db_str.c_str();
    cfg.pbkdf2_iters           = 100u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = sync_otp_cb;
    cfg.now_ms_fn              = sync_now_ms_cb;
    cfg.user_ctx               = &ctx;

    ash_acc_auth_result_t authA{}, authB{};
    const std::vector<uint8_t> ct(64u, 0x5Du);
    ash_acc_err_detail_t detail{};

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        register_and_login_two(svc, ctx, "over512dev@example.com", "198.51.100.4", authA, authB);

        for (uint32_t i = 0u; i < 600u; ++i) {
            uint8_t rec[16]{};
            ash_put_be32(rec, i + 1u);
            ash_sync_dev_put_result_t res{};
            ASSERT_EQ(ash_account_put_device(svc, authA.access_token, rec, 0ULL, false, 0ULL,
                                             "unbounded", 1u, false, ct.data(),
                                             static_cast<uint16_t>(ct.size()), &res, &detail),
                      ASH_ACC_OK) << "item " << i;
        }
        ASSERT_TRUE(ash_account_flush(svc));
        ash_account_destroy(svc);
    }

    {
        ash_account_svc_t *svc2 = ash_account_create(&cfg);
        ASSERT_NE(svc2, nullptr);
        std::vector<ash_sync_dev_view_t> page(256u);
        uint64_t cursor = 0ULL;
        uint64_t srv_seq = 0ULL;
        size_t total = 0u;
        bool has_more = false;
        do {
            size_t cnt = 0u;
            ASSERT_EQ(ash_account_pull_devices(svc2, authB.access_token, cursor, 256u, nullptr, nullptr, nullptr,
                                               &srv_seq, nullptr, &has_more, page.data(), page.size(), &cnt, &detail),
                      ASH_ACC_OK);
            total += cnt;
            if (cnt > 0u) cursor = page[cnt - 1u].sync_seq;
        } while (has_more);
        EXPECT_EQ(srv_seq, 600ULL);
        EXPECT_EQ(total, 600u);
        ash_account_destroy(svc2);
    }

    fs::remove_all(fs::path(db_file.string() + ".shards"), ec);
}
