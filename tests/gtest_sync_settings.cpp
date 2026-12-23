#include <gtest/gtest.h>

#include "ash_account.h"
#include "ash_common.h"
#include "ash_crypto.h"
#include "ash_http_account.h"

#include <cctype>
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

struct CfgTestCtx {
    uint64_t    now_ms = 1700000000000ULL;
    std::string last_code;
};

uint64_t cfg_now_cb(void *c) {
    return static_cast<const CfgTestCtx *>(c)->now_ms;
}

void cfg_otp_cb(const char *, ash_acc_otp_purpose_t, const char *code6, void *c) {
    static_cast<CfgTestCtx *>(c)->last_code = code6 ? code6 : "";
}

ash_acc_kdf_t make_kdf(uint8_t s = 0x21u) {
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
    std::snprintf(d.device_code, sizeof(d.device_code), "222333444");
    std::snprintf(d.platform, sizeof(d.platform), "windows");
    return d;
}

std::string to_b64(const uint8_t *data, size_t len) {
    std::vector<char> buf(((len + 2u) / 3u) * 4u + 8u);
    const size_t n = ash_base64_encode(data, len, true, buf.data(), buf.size());
    return std::string(buf.data(), n);
}

std::string to_hex(const uint8_t id[ASH_ACC_ID_BYTES]) {
    char hex[33]{};
    ash_hex_encode(id, ASH_ACC_ID_BYTES, hex);
    return std::string(hex);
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
                   const std::string &extra_hdrs = "") {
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
                      "Connection: close\r\n" + extra_hdrs;
    if (!body.empty() || method == "PUT" || method == "POST" || method == "DELETE") {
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

std::string header_find_ci(const std::string &headers, const std::string &name) {
    std::string low_hdr = headers;
    std::string low_key = name + ":";
    for (char &ch : low_hdr) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    for (char &ch : low_key) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    const size_t pos = low_hdr.find(low_key);
    if (pos == std::string::npos) return {};
    size_t vs = pos + low_key.size();
    while (vs < headers.size() && (headers[vs] == ' ' || headers[vs] == '\t')) ++vs;
    size_t ve = headers.find("\r\n", vs);
    if (ve == std::string::npos) ve = headers.size();
    return headers.substr(vs, ve - vs);
}

} // namespace

TEST(SyncSettings, BasicAndAdvancedVariableSlotsIndependentCasAndDeviceNameLookup) {
    ASSERT_TRUE(ash_net_init());
    namespace fs = std::filesystem;
    const fs::path db_path     = fs::temp_directory_path() / "ash_gtest_sync_settings_basic.asha";
    const fs::path shards_path = fs::path(db_path.string() + ".shards");
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove_all(shards_path, ec);

    CfgTestCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    std::string db_str         = db_path.string();
    cfg.db_path                = db_str.c_str();
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = cfg_otp_cb;
    cfg.now_ms_fn              = cfg_now_cb;
    cfg.user_ctx               = &ctx;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cd = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.1", "cfg1@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cd, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_kdf_t acc_kdf = make_kdf(0x31u);
    uint8_t acc_ver[32];
    std::memset(acc_ver, 0x44u, sizeof(acc_ver));
    const uint8_t cfg_env[24] = { 0x10u, 0x20u, 0x30u, 0x40u };
    const auto dA = make_dev("dev-A", "My-Laptop-A");
    ash_acc_auth_result_t authA{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.1", "cfg1@example.com", ctx.last_code.c_str(),
                                   &acc_kdf, acc_ver, cfg_env, sizeof(cfg_env), 1u, &dA, true, &authA, &detail),
              ASH_ACC_OK);

    const auto dB = make_dev("dev-B", "Office-PC-B");
    ash_acc_auth_result_t authB{};
    ASSERT_EQ(ash_account_login(svc, "198.51.100.2", "cfg1@example.com", acc_ver,
                                &dB, true, &authB, &detail),
              ASH_ACC_OK);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port    = 65535u;
    hcfg.acc_svc = svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    /* Initially both basic and advanced are 404, carrying cfg_key_epoch=1 + cfg_key_envelope */
    const HttpResp g404_b = http_call(port, "GET", "/api/v1/sync/settings/basic", "", authA.access_token);
    ASSERT_EQ(g404_b.status, 404);
    EXPECT_EQ(json_get_u64(g404_b.body, "cfg_key_epoch"), 1ULL);
    EXPECT_EQ(json_get_str(g404_b.body, "cfg_key_envelope"), to_b64(cfg_env, sizeof(cfg_env)));

    const HttpResp g404_a = http_call(port, "GET", "/api/v1/sync/settings/advanced", "", authA.access_token);
    ASSERT_EQ(g404_a.status, 404);
    EXPECT_EQ(json_get_u64(g404_a.body, "cfg_key_epoch"), 1ULL);

    /* PUT basic (171-byte variable ciphertext, schema_version=2) from dev-A */
    std::vector<uint8_t> basic_ct1(171u, 0xA5u);
    const std::string b64_b1 = to_b64(basic_ct1.data(), basic_ct1.size());
    const std::string put_b1_body = "{\"base_version\":0,\"client_mutation_id\":\"mut-b1\","
                                    "\"cfg_key_epoch\":1,\"schema_version\":2,"
                                    "\"ciphertext_b64\":\"" + b64_b1 + "\"}";
    const HttpResp pb1 = http_call(port, "PUT", "/api/v1/sync/settings/basic", put_b1_body, authA.access_token);
    ASSERT_EQ(pb1.status, 200);
    EXPECT_EQ(json_get_u64(pb1.body, "version"), 1ULL);
    EXPECT_EQ(json_get_u64(pb1.body, "cfg_key_epoch"), 1ULL);
    EXPECT_EQ(header_find_ci(pb1.headers, "ETag"), "\"v1\"");

    /* Idempotent retry with same base_version + client_mutation_id returns 200 v1 */
    const HttpResp pb1_retry = http_call(port, "PUT", "/api/v1/sync/settings/basic", put_b1_body, authA.access_token);
    ASSERT_EQ(pb1_retry.status, 200);
    EXPECT_EQ(json_get_u64(pb1_retry.body, "version"), 1ULL);

    /* GET basic returns updated_by_device_name="My-Laptop-A" and advanced stays 404 */
    const HttpResp gb1 = http_call(port, "GET", "/api/v1/sync/settings/basic", "", authB.access_token);
    ASSERT_EQ(gb1.status, 200);
    EXPECT_EQ(header_find_ci(gb1.headers, "ETag"), "\"v1\"");
    EXPECT_EQ(json_get_u64(gb1.body, "version"), 1ULL);
    EXPECT_EQ(json_get_u64(gb1.body, "schema_version"), 2ULL);
    EXPECT_EQ(json_get_str(gb1.body, "updated_by_device"), "dev-A");
    EXPECT_EQ(json_get_str(gb1.body, "updated_by_device_name"), "My-Laptop-A");
    EXPECT_EQ(json_get_str(gb1.body, "ciphertext_b64"), b64_b1);
    EXPECT_EQ(http_call(port, "GET", "/api/v1/sync/settings/advanced", "", authB.access_token).status, 404);

    /* PUT advanced (>4 KB variable ciphertext = 4100 bytes) independently at version 1 from dev-B */
    std::vector<uint8_t> adv_ct1(4100u, 0x5Au);
    const std::string b64_a1 = to_b64(adv_ct1.data(), adv_ct1.size());
    const std::string put_a1_body = "{\"base_version\":0,\"client_mutation_id\":\"mut-a1\","
                                    "\"cfg_key_epoch\":1,\"schema_version\":1,"
                                    "\"ciphertext_b64\":\"" + b64_a1 + "\"}";
    const HttpResp pa1 = http_call(port, "PUT", "/api/v1/sync/settings/advanced", put_a1_body, authB.access_token);
    ASSERT_EQ(pa1.status, 200);
    EXPECT_EQ(json_get_u64(pa1.body, "version"), 1ULL);

    const HttpResp ga1 = http_call(port, "GET", "/api/v1/sync/settings/advanced", "", authA.access_token);
    ASSERT_EQ(ga1.status, 200);
    EXPECT_EQ(json_get_str(ga1.body, "updated_by_device"), "dev-B");
    EXPECT_EQ(json_get_str(ga1.body, "updated_by_device_name"), "Office-PC-B");
    EXPECT_EQ(json_get_str(ga1.body, "ciphertext_b64"), b64_a1);

    /* Stale base_version with new client_mutation_id -> 409 version_mismatch with server_record */
    const std::string stale_ver_body = "{\"base_version\":0,\"client_mutation_id\":\"mut-b-stale\","
                                       "\"cfg_key_epoch\":1,\"schema_version\":2,"
                                       "\"ciphertext_b64\":\"" + b64_b1 + "\"}";
    const HttpResp cv = http_call(port, "PUT", "/api/v1/sync/settings/basic", stale_ver_body, authB.access_token);
    ASSERT_EQ(cv.status, 409);
    EXPECT_EQ(json_get_str(cv.body, "error"), "version_mismatch");
    EXPECT_EQ(json_get_str(cv.body, "updated_by_device_name"), "My-Laptop-A");

    /* If-Match mismatch -> 409 version_mismatch */
    const std::string next_b2_body = "{\"base_version\":1,\"client_mutation_id\":\"mut-b2-ifmatch\","
                                     "\"cfg_key_epoch\":1,\"schema_version\":99,"
                                     "\"ciphertext_b64\":\"" + b64_b1 + "\"}";
    const HttpResp cim = http_call(port, "PUT", "/api/v1/sync/settings/basic",
                                   next_b2_body, authB.access_token, "If-Match: \"v0\"\r\n");
    ASSERT_EQ(cim.status, 409);
    EXPECT_EQ(json_get_str(cim.body, "error"), "version_mismatch");

    /* Stale cfg_key_epoch -> 409 epoch_mismatch */
    const std::string stale_ep_body = "{\"base_version\":1,\"client_mutation_id\":\"mut-b2-ep\","
                                      "\"cfg_key_epoch\":0,\"schema_version\":2,"
                                      "\"ciphertext_b64\":\"" + b64_b1 + "\"}";
    const HttpResp ce = http_call(port, "PUT", "/api/v1/sync/settings/basic", stale_ep_body, authB.access_token);
    ASSERT_EQ(ce.status, 409);
    EXPECT_EQ(json_get_str(ce.body, "error"), "epoch_mismatch");
    EXPECT_EQ(json_get_u64(ce.body, "cfg_key_epoch"), 1ULL);

    /* Reject non-uint32 schema_version when present */
    EXPECT_EQ(http_call(port, "PUT", "/api/v1/sync/settings/basic",
                        "{\"base_version\":1,\"client_mutation_id\":\"mut-bad-schema\","
                        "\"cfg_key_epoch\":1,\"schema_version\":\"not_an_int\","
                        "\"ciphertext_b64\":\"" + b64_b1 + "\"}",
                        authB.access_token).status,
              400);

    /* Forward-compat higher schema_version=99 stores & survives ASHA reopen */
    const HttpResp pb2 = http_call(port, "PUT", "/api/v1/sync/settings/basic",
                                   next_b2_body, authB.access_token, "If-Match: \"v1\"\r\n");
    ASSERT_EQ(pb2.status, 200);
    EXPECT_EQ(json_get_u64(pb2.body, "version"), 2ULL);

    ash_http_account_stop(http);
    ash_account_destroy(svc);

    ash_account_svc_t *svc2 = ash_account_create(&cfg);
    ASSERT_NE(svc2, nullptr);
    ash_sync_cfg_view_t *view = new ash_sync_cfg_view_t{};
    ASSERT_EQ(ash_account_get_settings(svc2, authA.access_token, false, view, &detail), ASH_ACC_OK);
    EXPECT_EQ(view->version, 2ULL);
    EXPECT_EQ(view->schema_version, 99u);
    EXPECT_EQ(std::string(view->updated_by_device), "dev-B");
    EXPECT_EQ(std::string(view->updated_by_device_name), "Office-PC-B");
    EXPECT_EQ(view->ct_len, basic_ct1.size());
    delete view;

    ash_account_destroy(svc2);
    fs::remove(db_path, ec);
    fs::remove_all(shards_path, ec);
}

TEST(SyncSettings, AtomicKeyRotationEnforcesDevSyncSeqRebuildsDeviceSeqAndRejectsOldEpoch) {
    ASSERT_TRUE(ash_net_init());
    namespace fs = std::filesystem;
    const fs::path db_path     = fs::temp_directory_path() / "ash_gtest_sync_settings_rotate.asha";
    const fs::path shards_path = fs::path(db_path.string() + ".shards");
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove_all(shards_path, ec);

    CfgTestCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    std::string db_str         = db_path.string();
    cfg.db_path                = db_str.c_str();
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = cfg_otp_cb;
    cfg.now_ms_fn              = cfg_now_cb;
    cfg.user_ctx               = &ctx;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cd = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.10", "rot1@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cd, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_kdf_t acc_kdf = make_kdf(0x41u);
    uint8_t acc_ver[32];
    std::memset(acc_ver, 0x55u, sizeof(acc_ver));
    const uint8_t cfg_env1[20] = { 1, 1, 2, 3, 5 };
    const auto dA = make_dev("dev-A", "HostA");
    ash_acc_auth_result_t authA{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.10", "rot1@example.com", ctx.last_code.c_str(),
                                   &acc_kdf, acc_ver, cfg_env1, sizeof(cfg_env1), 1u, &dA, true, &authA, &detail),
              ASH_ACC_OK);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port    = 65535u;
    hcfg.acc_svc = svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    /* Seed 2 devices (dev1 live, dev2 tombstoned) + basic v1 + advanced v1 */
    uint8_t rec1[ASH_ACC_ID_BYTES], rec2[ASH_ACC_ID_BYTES];
    std::memset(rec1, 0xA1u, sizeof(rec1));
    std::memset(rec2, 0xB2u, sizeof(rec2));
    const std::string hex1 = to_hex(rec1);
    const std::string hex2 = to_hex(rec2);

    const std::vector<uint8_t> dev_ct_old1(48u, 0x11u);
    const std::vector<uint8_t> dev_ct_old2(48u, 0x22u);
    ASSERT_EQ(http_call(port, "PUT", "/api/v1/sync/devices/" + hex1,
                        "{\"base_version\":0,\"key_epoch\":1,\"client_mutation_id\":\"dm1\","
                        "\"deleted\":false,\"ciphertext_b64\":\"" + to_b64(dev_ct_old1.data(), dev_ct_old1.size()) + "\"}",
                        authA.access_token).status,
              200);
    ASSERT_EQ(http_call(port, "PUT", "/api/v1/sync/devices/" + hex2,
                        "{\"base_version\":0,\"key_epoch\":1,\"client_mutation_id\":\"dm2\","
                        "\"deleted\":true,\"ciphertext_b64\":\"" + to_b64(dev_ct_old2.data(), dev_ct_old2.size()) + "\"}",
                        authA.access_token).status,
              200);

    const std::vector<uint8_t> basic_old(120u, 0x33u);
    const std::vector<uint8_t> adv_old(256u, 0x44u);
    ASSERT_EQ(http_call(port, "PUT", "/api/v1/sync/settings/basic",
                        "{\"base_version\":0,\"cfg_key_epoch\":1,\"schema_version\":1,"
                        "\"client_mutation_id\":\"bm1\",\"ciphertext_b64\":\"" +
                        to_b64(basic_old.data(), basic_old.size()) + "\"}",
                        authA.access_token).status,
              200);
    ASSERT_EQ(http_call(port, "PUT", "/api/v1/sync/settings/advanced",
                        "{\"base_version\":0,\"cfg_key_epoch\":1,\"schema_version\":1,"
                        "\"client_mutation_id\":\"am1\",\"ciphertext_b64\":\"" +
                        to_b64(adv_old.data(), adv_old.size()) + "\"}",
                        authA.access_token).status,
              200);

    /* Prepare rotated payloads */
    const uint8_t cfg_env2[24] = { 9, 8, 7, 6, 5, 4 };
    const std::vector<uint8_t> basic_new(140u, 0x77u);
    const std::vector<uint8_t> adv_new(300u, 0x88u);
    const std::vector<uint8_t> dev_ct_new1(52u, 0x91u);
    const std::vector<uint8_t> dev_ct_new2(52u, 0x92u);
    const std::string devs_arr =
        "[{\"record_id\":\"" + hex1 + "\",\"deleted\":false,\"ciphertext_b64\":\"" +
        to_b64(dev_ct_new1.data(), dev_ct_new1.size()) + "\"},"
        "{\"record_id\":\"" + hex2 + "\",\"deleted\":true,\"ciphertext_b64\":\"" +
        to_b64(dev_ct_new2.data(), dev_ct_new2.size()) + "\"}]";

    auto make_rot_body = [&](uint32_t b_ep, uint64_t b_seq, uint64_t b_bv, uint64_t b_av) {
        return "{\"base_cfg_epoch\":" + std::to_string(b_ep) +
               ",\"base_dev_sync_seq\":" + std::to_string(b_seq) +
               ",\"base_basic_version\":" + std::to_string(b_bv) +
               ",\"base_advanced_version\":" + std::to_string(b_av) +
               ",\"cfg_key_envelope\":\"" + to_b64(cfg_env2, sizeof(cfg_env2)) + "\"" +
               ",\"basic_ciphertext_b64\":\"" + to_b64(basic_new.data(), basic_new.size()) + "\"" +
               ",\"advanced_ciphertext_b64\":\"" + to_b64(adv_new.data(), adv_new.size()) + "\"" +
               ",\"devices\":" + devs_arr + "}";
    };

    /* 1. Stale base_dev_sync_seq -> 409 stale_cursor */
    const HttpResp r_stale_seq = http_call(port, "POST", "/api/v1/sync/rotate-cfg-key",
                                           make_rot_body(1u, 1ULL, 1ULL, 1ULL), authA.access_token);
    ASSERT_EQ(r_stale_seq.status, 409);
    EXPECT_EQ(json_get_str(r_stale_seq.body, "error"), "stale_cursor");

    /* 2. Stale base_basic_version / base_advanced_version -> 409 stale_cursor */
    const HttpResp r_stale_b = http_call(port, "POST", "/api/v1/sync/rotate-cfg-key",
                                         make_rot_body(1u, 2ULL, 0ULL, 1ULL), authA.access_token);
    ASSERT_EQ(r_stale_b.status, 409);
    EXPECT_EQ(json_get_str(r_stale_b.body, "error"), "stale_cursor");

    const HttpResp r_stale_a = http_call(port, "POST", "/api/v1/sync/rotate-cfg-key",
                                         make_rot_body(1u, 2ULL, 1ULL, 0ULL), authA.access_token);
    ASSERT_EQ(r_stale_a.status, 409);
    EXPECT_EQ(json_get_str(r_stale_a.body, "error"), "stale_cursor");

    /* 2b. Unrotated present slot (empty basic_ciphertext_b64 when basic is present) -> 400 invalid_request */
    const std::string unrotated_body =
        "{\"base_cfg_epoch\":1,\"base_dev_sync_seq\":2,\"base_basic_version\":1,\"base_advanced_version\":1,"
        "\"cfg_key_envelope\":\"" + to_b64(cfg_env2, sizeof(cfg_env2)) + "\","
        "\"basic_ciphertext_b64\":\"\",\"advanced_ciphertext_b64\":\"" + to_b64(adv_new.data(), adv_new.size()) + "\","
        "\"devices\":" + devs_arr + "}";
    EXPECT_EQ(http_call(port, "POST", "/api/v1/sync/rotate-cfg-key", unrotated_body, authA.access_token).status, 400);

    /* Confirm nothing changed after rejected rotations */
    EXPECT_EQ(json_get_u64(http_call(port, "GET", "/api/v1/sync/settings/basic", "", authA.access_token).body,
                           "cfg_key_epoch"),
              1ULL);

    /* 3. Exact cursor succeeds atomically -> epoch 2 */
    const HttpResp r_ok = http_call(port, "POST", "/api/v1/sync/rotate-cfg-key",
                                    make_rot_body(1u, 2ULL, 1ULL, 1ULL), authA.access_token);
    ASSERT_EQ(r_ok.status, 200);
    EXPECT_EQ(json_get_u64(r_ok.body, "cfg_key_epoch"), 2ULL);

    /* 4. Old-epoch PUTs rejected across BOTH settings and devices */
    const HttpResp old_cfg_put = http_call(port, "PUT", "/api/v1/sync/settings/basic",
                                           "{\"base_version\":2,\"cfg_key_epoch\":1,\"schema_version\":1,"
                                           "\"client_mutation_id\":\"bm-old\",\"ciphertext_b64\":\"" +
                                           to_b64(basic_old.data(), basic_old.size()) + "\"}",
                                           authA.access_token);
    ASSERT_EQ(old_cfg_put.status, 409);
    EXPECT_EQ(json_get_str(old_cfg_put.body, "error"), "epoch_mismatch");
    EXPECT_EQ(json_get_u64(old_cfg_put.body, "cfg_key_epoch"), 2ULL);

    const HttpResp old_dev_put = http_call(port, "PUT", "/api/v1/sync/devices/" + hex1,
                                           "{\"base_version\":1,\"key_epoch\":1,\"client_mutation_id\":\"dm-old\","
                                           "\"deleted\":false,\"ciphertext_b64\":\"" +
                                           to_b64(dev_ct_old1.data(), dev_ct_old1.size()) + "\"}",
                                           authA.access_token);
    ASSERT_EQ(old_dev_put.status, 409);
    EXPECT_EQ(json_get_str(old_dev_put.body, "error"), "epoch_mismatch");
    EXPECT_EQ(json_get_u64(old_dev_put.body, "current_cfg_epoch"), 2ULL);

    /* 5. Devices incremental pull with old since_seq=1 returns 410 cursor_expired; since_seq=0 returns rebuilt epoch=2 records */
    const HttpResp pruned = http_call(port, "GET", "/api/v1/sync/devices?since_seq=1", "", authA.access_token);
    ASSERT_EQ(pruned.status, 410);
    EXPECT_EQ(json_get_str(pruned.body, "error"), "cursor_expired");

    const HttpResp full_devs = http_call(port, "GET", "/api/v1/sync/devices?since_seq=0", "", authA.access_token);
    ASSERT_EQ(full_devs.status, 200);
    EXPECT_EQ(json_get_u64(full_devs.body, "cfg_key_epoch"), 2ULL);
    EXPECT_EQ(json_get_u64(full_devs.body, "server_seq"), 4ULL);
    EXPECT_EQ(json_get_u64(full_devs.body, "min_retained_seq"), 3ULL);
    EXPECT_NE(full_devs.body.find(to_b64(dev_ct_new1.data(), dev_ct_new1.size())), std::string::npos);
    EXPECT_NE(full_devs.body.find(to_b64(dev_ct_new2.data(), dev_ct_new2.size())), std::string::npos);

    /* 6. Basic & advanced slots hold rotated epoch=2 ciphertexts reset to version=1 (matching AEAD AAD & devs[]) and survive ASHA reload */
    const HttpResp gb2 = http_call(port, "GET", "/api/v1/sync/settings/basic", "", authA.access_token);
    ASSERT_EQ(gb2.status, 200);
    EXPECT_EQ(json_get_u64(gb2.body, "cfg_key_epoch"), 2ULL);
    EXPECT_EQ(json_get_u64(gb2.body, "version"), 1ULL);
    EXPECT_EQ(json_get_str(gb2.body, "ciphertext_b64"), to_b64(basic_new.data(), basic_new.size()));

    const HttpResp ga2 = http_call(port, "GET", "/api/v1/sync/settings/advanced", "", authA.access_token);
    ASSERT_EQ(ga2.status, 200);
    EXPECT_EQ(json_get_u64(ga2.body, "cfg_key_epoch"), 2ULL);
    EXPECT_EQ(json_get_u64(ga2.body, "version"), 1ULL);
    EXPECT_EQ(json_get_str(ga2.body, "ciphertext_b64"), to_b64(adv_new.data(), adv_new.size()));

    ash_http_account_stop(http);
    ash_account_destroy(svc);

    ash_account_svc_t *svc2 = ash_account_create(&cfg);
    ASSERT_NE(svc2, nullptr);
    ash_sync_cfg_view_t *view = new ash_sync_cfg_view_t{};
    ASSERT_EQ(ash_account_get_settings(svc2, authA.access_token, true, view, &detail), ASH_ACC_OK);
    EXPECT_EQ(view->cfg_key_epoch, 2u);
    EXPECT_EQ(view->version, 1ULL);
    EXPECT_EQ(view->ct_len, adv_new.size());
    delete view;

    ash_account_destroy(svc2);
    fs::remove(db_path, ec);
    fs::remove_all(shards_path, ec);
}
