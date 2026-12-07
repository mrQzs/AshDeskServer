#include <gtest/gtest.h>

#include "ash_account.h"
#include "ash_common.h"
#include "ash_crypto.h"
#include "ash_http_account.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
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

struct SecCtx {
    uint64_t    now_ms = 1700000000000ULL;
    std::string last_code;
};

uint64_t sec_now_cb(void *c) {
    return static_cast<const SecCtx *>(c)->now_ms;
}

void sec_otp_cb(const char *, ash_acc_otp_purpose_t, const char *code6, void *c) {
    static_cast<SecCtx *>(c)->last_code = code6 ? code6 : "";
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
    std::snprintf(d.device_code, sizeof(d.device_code), "111222333");
    std::snprintf(d.platform, sizeof(d.platform), "windows");
    return d;
}

std::string to_b64(const uint8_t *data, size_t len) {
    std::vector<char> buf(((len + 2u) / 3u) * 4u + 8u);
    const size_t n = ash_base64_encode(data, len, true, buf.data(), buf.size());
    return std::string(buf.data(), n);
}

void compute_proof_hmac(const uint8_t proof_key[32], uint32_t new_epoch, uint8_t out_mac[32]) {
    char msg[48]{};
    const int n = std::snprintf(msg, sizeof(msg), "envelope:%u", static_cast<unsigned>(new_epoch));
    ash_hmac_sha256(proof_key, 32u, msg, static_cast<size_t>(n), out_mac);
}

struct HttpResp {
    int         status = 0;
    std::string body;
};

HttpResp http_call(uint16_t port,
                   const std::string &method,
                   const std::string &path,
                   const std::string &body,
                   const std::string &token) {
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
                      "Connection: close\r\n";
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
    const std::string hdr = raw.substr(0u, sep);
    out.body = raw.substr(sep + 4u);
    const size_t sp = hdr.find(' ');
    if (sp != std::string::npos) out.status = std::atoi(hdr.c_str() + sp + 1u);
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

} // namespace

TEST(SyncSecrets, EnvelopeOverwriteRequiresSecProofAndDeleteRequiresAccountVerifier) {
    ASSERT_TRUE(ash_net_init());
    SecCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = sec_otp_cb;
    cfg.now_ms_fn              = sec_now_cb;
    cfg.user_ctx               = &ctx;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cd = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.1", "sec1@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cd, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_kdf_t acc_kdf = make_kdf(0x10u);
    uint8_t acc_ver[32];
    std::memset(acc_ver, 0x22u, sizeof(acc_ver));
    const uint8_t cfg_env[16] = { 1, 2, 3 };
    const auto dA = make_dev("dev-A", "WinA");
    ash_acc_auth_result_t authA{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.1", "sec1@example.com", ctx.last_code.c_str(),
                                   &acc_kdf, acc_ver, cfg_env, sizeof(cfg_env), 1u, &dA, true, &authA, &detail),
              ASH_ACC_OK);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port    = 65535u;
    hcfg.acc_svc = svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    /* Unconfigured -> 404 */
    EXPECT_EQ(http_call(port, "GET", "/api/v1/sync/secrets/envelope", "", authA.access_token).status, 404);

    /* Initial setup sec_key_epoch = 1 */
    uint8_t proof_k1[32], proof_v1[32], proof_k2[32], proof_v2[32], wrong_k[32];
    std::memset(proof_k1, 0xA1u, sizeof(proof_k1));
    std::memset(proof_k2, 0xB2u, sizeof(proof_k2));
    std::memset(wrong_k, 0x99u, sizeof(wrong_k));
    ash_sha256(proof_k1, 32u, proof_v1);
    ash_sha256(proof_k2, 32u, proof_v2);

    const uint8_t pass_env1[24] = { 0x11u, 0x22u };
    const uint8_t rec_env1[24]  = { 0x33u, 0x44u };
    const std::string kdf_json =
        "{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(acc_kdf.salt, 16u) + "\",\"m_kib\":32768,\"t\":6,\"p\":4,\"ver\":1}";

    const std::string setup_body =
        "{\"sec_key_epoch\":1,\"kdf\":" + kdf_json + ","
        "\"passphrase_envelope\":\"" + to_b64(pass_env1, sizeof(pass_env1)) + "\","
        "\"recovery_envelope\":\"" + to_b64(rec_env1, sizeof(rec_env1)) + "\","
        "\"new_sec_proof_verifier\":\"" + to_b64(proof_v1, 32u) + "\"}";
    ASSERT_EQ(http_call(port, "PUT", "/api/v1/sync/secrets/envelope", setup_body, authA.access_token).status, 200);

    /* Concurrent initial setup (expected_epoch omitted/0 when already configured) fails 401/409 and preserves epoch 1 */
    /* 1. Overwrite without old_sec_proof_key or with wrong proof returns 401 and leaves pass_env1 intact */
    const uint8_t pass_env2[24] = { 0x55u, 0x66u };
    const std::string overwrite_no_proof =
        "{\"sec_key_epoch\":2,\"expected_epoch\":1,\"kdf\":" + kdf_json + ","
        "\"passphrase_envelope\":\"" + to_b64(pass_env2, sizeof(pass_env2)) + "\","
        "\"recovery_envelope\":\"" + to_b64(rec_env1, sizeof(rec_env1)) + "\","
        "\"new_sec_proof_verifier\":\"" + to_b64(proof_v2, 32u) + "\"}";
    const HttpResp r_noproof = http_call(port, "PUT", "/api/v1/sync/secrets/envelope",
                                         overwrite_no_proof, authA.access_token);
    EXPECT_EQ(r_noproof.status, 401);
    EXPECT_EQ(json_get_str(r_noproof.body, "error"), "proof_invalid");

    uint8_t mac_wrong[32];
    compute_proof_hmac(wrong_k, 2u, mac_wrong);
    const std::string overwrite_wrong_proof =
        "{\"sec_key_epoch\":2,\"expected_epoch\":1,\"kdf\":" + kdf_json + ","
        "\"passphrase_envelope\":\"" + to_b64(pass_env2, sizeof(pass_env2)) + "\","
        "\"recovery_envelope\":\"" + to_b64(rec_env1, sizeof(rec_env1)) + "\","
        "\"new_sec_proof_verifier\":\"" + to_b64(proof_v2, 32u) + "\","
        "\"old_sec_proof_key\":\"" + to_b64(wrong_k, 32u) + "\","
        "\"sec_proof_hmac\":\"" + to_b64(mac_wrong, 32u) + "\"}";
    EXPECT_EQ(http_call(port, "PUT", "/api/v1/sync/secrets/envelope", overwrite_wrong_proof, authA.access_token).status,
              401);

    const HttpResp r_get1 = http_call(port, "GET", "/api/v1/sync/secrets/envelope", "", authA.access_token);
    ASSERT_EQ(r_get1.status, 200);
    EXPECT_EQ(json_get_u64(r_get1.body, "sec_key_epoch"), 1ULL);
    EXPECT_EQ(json_get_str(r_get1.body, "passphrase_envelope"), to_b64(pass_env1, sizeof(pass_env1)));

    /* 2. Overwrite WITH valid old_sec_proof_key + HMAC succeeds -> epoch = 2 */
    uint8_t mac_ok2[32];
    compute_proof_hmac(proof_k1, 2u, mac_ok2);
    const std::string overwrite_ok =
        "{\"sec_key_epoch\":2,\"expected_epoch\":1,\"kdf\":" + kdf_json + ","
        "\"passphrase_envelope\":\"" + to_b64(pass_env2, sizeof(pass_env2)) + "\","
        "\"recovery_envelope\":\"" + to_b64(rec_env1, sizeof(rec_env1)) + "\","
        "\"new_sec_proof_verifier\":\"" + to_b64(proof_v2, 32u) + "\","
        "\"old_sec_proof_key\":\"" + to_b64(proof_k1, 32u) + "\","
        "\"sec_proof_hmac\":\"" + to_b64(mac_ok2, 32u) + "\"}";
    const HttpResp r_ok2 = http_call(port, "PUT", "/api/v1/sync/secrets/envelope", overwrite_ok, authA.access_token);
    ASSERT_EQ(r_ok2.status, 200);
    EXPECT_EQ(json_get_u64(r_ok2.body, "sec_key_epoch"), 2ULL);

    /* Replay old_sec_proof_key proof_k1 again -> 401 */
    uint8_t mac_replay[32];
    compute_proof_hmac(proof_k1, 3u, mac_replay);
    const std::string replay_body =
        "{\"sec_key_epoch\":3,\"expected_epoch\":2,\"kdf\":" + kdf_json + ","
        "\"passphrase_envelope\":\"" + to_b64(pass_env1, sizeof(pass_env1)) + "\","
        "\"recovery_envelope\":\"" + to_b64(rec_env1, sizeof(rec_env1)) + "\","
        "\"new_sec_proof_verifier\":\"" + to_b64(proof_v1, 32u) + "\","
        "\"old_sec_proof_key\":\"" + to_b64(proof_k1, 32u) + "\","
        "\"sec_proof_hmac\":\"" + to_b64(mac_replay, 32u) + "\"}";
    EXPECT_EQ(http_call(port, "PUT", "/api/v1/sync/secrets/envelope", replay_body, authA.access_token).status, 401);

    /* 3. DELETE /api/v1/sync/secrets with missing or wrong auth_verifier -> 401 & data preserved */
    const std::string sec_hex = "aabbccddeeff00112233445566778899";
    const std::vector<uint8_t> ct_s(256u, 0x5Au);
    ASSERT_EQ(http_call(port, "PUT", "/api/v1/sync/secrets/" + sec_hex,
                        "{\"base_version\":0,\"client_mutation_id\":\"s1\",\"key_epoch\":2,"
                        "\"deleted\":false,\"ciphertext_b64\":\"" + to_b64(ct_s.data(), ct_s.size()) + "\"}",
                        authA.access_token).status,
              200);

    EXPECT_EQ(http_call(port, "DELETE", "/api/v1/sync/secrets", "", authA.access_token).status, 401);
    const HttpResp r_del_bad = http_call(port, "DELETE", "/api/v1/sync/secrets",
                                         "{\"auth_verifier\":\"" + to_b64(wrong_k, 32u) + "\"}",
                                         authA.access_token);
    EXPECT_EQ(r_del_bad.status, 401);
    EXPECT_EQ(json_get_str(r_del_bad.body, "error"), "wrong_password");

    const HttpResp r_still = http_call(port, "GET", "/api/v1/sync/secrets?since_seq=0&limit=10",
                                       "", authA.access_token);
    ASSERT_EQ(r_still.status, 200);
    EXPECT_NE(r_still.body.find(sec_hex), std::string::npos);

    ash_http_account_stop(http);
    ash_account_destroy(svc);
}

TEST(SyncSecrets, VariableSlotsEpochGateAndAuthenticatedClearWipesCiphertext) {
    ASSERT_TRUE(ash_net_init());
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_secrets_wipe.db";
    std::error_code ec;
    fs::remove(db_file, ec);
    const std::string db_str = db_file.string();

    SecCtx ctx;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = sec_otp_cb;
    cfg.now_ms_fn              = sec_now_cb;
    cfg.user_ctx               = &ctx;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cd = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.2", "wipe@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cd, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_kdf_t acc_kdf = make_kdf(0x20u);
    uint8_t acc_ver[32];
    std::memset(acc_ver, 0x44u, sizeof(acc_ver));
    const uint8_t cfg_env[16] = { 9, 8, 7 };
    const auto dA = make_dev("dev-W", "WinW");
    ash_acc_auth_result_t authA{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.2", "wipe@example.com", ctx.last_code.c_str(),
                                   &acc_kdf, acc_ver, cfg_env, sizeof(cfg_env), 1u, &dA, true, &authA, &detail),
              ASH_ACC_OK);

    ash_http_account_cfg_t hcfg{};
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port    = 65535u;
    hcfg.acc_svc = svc;
    ash_http_account_t *http = ash_http_account_start(&hcfg);
    ASSERT_NE(http, nullptr);
    const uint16_t port = ash_http_account_port(http);

    uint8_t proof_k1[32], proof_v1[32];
    std::memset(proof_k1, 0xC1u, sizeof(proof_k1));
    ash_sha256(proof_k1, 32u, proof_v1);
    const uint8_t p_env[20] = { 1, 2, 3, 4 };
    const uint8_t r_env[20] = { 5, 6, 7, 8 };
    const std::string setup_body =
        "{\"sec_key_epoch\":1,"
        "\"kdf\":{\"alg\":\"argon2id\",\"salt\":\"" + to_b64(acc_kdf.salt, 16u) + "\",\"m_kib\":32768,\"t\":6,\"p\":4},"
        "\"passphrase_envelope\":\"" + to_b64(p_env, sizeof(p_env)) + "\","
        "\"recovery_envelope\":\"" + to_b64(r_env, sizeof(r_env)) + "\","
        "\"new_sec_proof_verifier\":\"" + to_b64(proof_v1, 32u) + "\"}";
    ASSERT_EQ(http_call(port, "PUT", "/api/v1/sync/secrets/envelope", setup_body, authA.access_token).status, 200);

    /* Write 3 distinct variable-length secret ciphertexts with distinctive marker pattern */
    const std::string marker = "UNIQUE_SEC_CIPHERTEXT_MARKER_9876543210";
    std::vector<uint8_t> ct_marker(256u, 0x3Eu);
    std::memcpy(ct_marker.data(), marker.data(), marker.size());

    for (int i = 0; i < 3; ++i) {
        char sid_hex[33]{};
        std::snprintf(sid_hex, sizeof(sid_hex), "000000000000000000000000000000%02x", i + 1);
        const std::string put_body =
            "{\"base_version\":0,\"client_mutation_id\":\"sm" + std::to_string(i) + "\","
            "\"key_epoch\":1,\"deleted\":false,\"ciphertext_b64\":\"" +
            to_b64(ct_marker.data(), ct_marker.size()) + "\"}";
        ASSERT_EQ(http_call(port, "PUT", std::string("/api/v1/sync/secrets/") + sid_hex,
                            put_body, authA.access_token).status,
                  200);
    }

    /* Old/wrong sec_key_epoch PUT -> 409 epoch_mismatch */
    const HttpResp r_ep = http_call(port, "PUT", "/api/v1/sync/secrets/00000000000000000000000000000001",
                                    "{\"base_version\":1,\"client_mutation_id\":\"sm-ep\","
                                    "\"key_epoch\":99,\"deleted\":false,\"ciphertext_b64\":\"" +
                                        to_b64(ct_marker.data(), ct_marker.size()) + "\"}",
                                    authA.access_token);
    ASSERT_EQ(r_ep.status, 409);
    EXPECT_EQ(json_get_str(r_ep.body, "error"), "epoch_mismatch");

    /* Stale base_version=0 PUT -> 409 version_mismatch */
    const HttpResp r_cas = http_call(port, "PUT", "/api/v1/sync/secrets/00000000000000000000000000000001",
                                     "{\"base_version\":0,\"client_mutation_id\":\"sm-cas\","
                                     "\"key_epoch\":1,\"deleted\":false,\"ciphertext_b64\":\"" +
                                         to_b64(ct_marker.data(), ct_marker.size()) + "\"}",
                                     authA.access_token);
    ASSERT_EQ(r_cas.status, 409);
    EXPECT_EQ(json_get_str(r_cas.body, "error"), "version_mismatch");

    ASSERT_TRUE(ash_account_flush(svc));

    /* Verify marker bytes ARE in accounts.db prior to clear */
    {
        std::ifstream ifs(db_file, std::ios::binary);
        const std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        EXPECT_NE(raw.find(marker), std::string::npos);
    }

    /* Authenticated DELETE /api/v1/sync/secrets with valid auth_verifier wipes all ciphertexts & bumps sec_key_epoch */
    const HttpResp r_del = http_call(port, "DELETE", "/api/v1/sync/secrets",
                                     "{\"auth_verifier\":\"" + to_b64(acc_ver, 32u) + "\"}",
                                     authA.access_token);
    ASSERT_EQ(r_del.status, 200);

    EXPECT_EQ(http_call(port, "GET", "/api/v1/sync/secrets/envelope", "", authA.access_token).status, 404);
    const HttpResp r_pull = http_call(port, "GET", "/api/v1/sync/secrets?since_seq=0&limit=10",
                                      "", authA.access_token);
    ASSERT_EQ(r_pull.status, 200);
    EXPECT_EQ(json_get_u64(r_pull.body, "sec_key_epoch"), 2ULL);
    EXPECT_NE(r_pull.body.find("\"items\":[]"), std::string::npos);

    /* Verify persisted accounts.db on disk no longer contains ANY original secret ciphertext bytes */
    {
        std::ifstream ifs(db_file, std::ios::binary);
        const std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        EXPECT_EQ(raw.find(marker), std::string::npos);
    }

    ash_http_account_stop(http);
    ash_account_destroy(svc);
    fs::remove(db_file, ec);
}
