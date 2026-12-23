#include <gtest/gtest.h>

#include "ash_account.h"
#include "ash_common.h"
#include "ash_crypto.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <thread>
#include <vector>

namespace {

struct TestClockAndOtp {
    uint64_t    now_ms = 1700000000000ULL;
    int         otp_callback_count = 0;
    std::string last_email;
    std::string last_code;
    ash_acc_otp_purpose_t last_purpose = ASH_ACC_PURPOSE_REGISTER;
};

uint64_t test_now_ms_cb(void *ctx) {
    return static_cast<const TestClockAndOtp *>(ctx)->now_ms;
}

void test_otp_issued_cb(const char *email, ash_acc_otp_purpose_t purpose, const char *code6, void *ctx) {
    auto *st = static_cast<TestClockAndOtp *>(ctx);
    st->otp_callback_count++;
    st->last_email   = email ? email : "";
    st->last_purpose = purpose;
    st->last_code    = code6 ? code6 : "";
}

/* Controllable SMTP stand-in: delivery can fail, or block until the test releases it. */
struct SmtpProbe {
    std::atomic<uint64_t> now_ms{ 1700000000000ULL };
    std::atomic<bool>     smtp_up{ true };
    std::atomic<bool>     hold{ false };
    std::atomic<bool>     release{ false };
    std::atomic<int>      entered{ 0 };
    std::atomic<int>      finished{ 0 };
    std::string           last_code;
};

uint64_t probe_now_ms(void *ctx) {
    return static_cast<const SmtpProbe *>(ctx)->now_ms.load();
}

void probe_otp_issued(const char *, ash_acc_otp_purpose_t, const char *code6, void *ctx) {
    static_cast<SmtpProbe *>(ctx)->last_code = code6 ? code6 : "";
}

bool probe_send_otp(const char *, ash_acc_otp_purpose_t, const char *, void *ctx) {
    auto *p = static_cast<SmtpProbe *>(ctx);
    p->entered++;
    bool ok = p->smtp_up.load();
    if (p->hold.load()) {
        for (int i = 0; (i < 300) && !p->release.load(); ++i) {
            ash_sleep_ms(10u);
        }
        ok = ok && p->release.load();
    }
    p->finished++;
    return ok;
}

template <typename Pred>
bool wait_until(Pred pred, int timeout_ms = 3000) {
    for (int waited = 0; waited < timeout_ms; waited += 5) {
        if (pred()) return true;
        ash_sleep_ms(5u);
    }
    return pred();
}

ash_acc_kdf_t make_valid_kdf(uint8_t salt_seed = 0x11u) {
    ash_acc_kdf_t kdf{};
    kdf.alg   = ASH_ACC_KDF_ALG_ARGON2ID;
    kdf.m_kib = ASH_ACC_KDF_MEM_DEF_KIB;
    kdf.t     = ASH_ACC_KDF_ITER_DEF;
    kdf.p     = ASH_ACC_KDF_PAR_DEF;
    std::memset(kdf.salt, salt_seed, sizeof(kdf.salt));
    return kdf;
}

ash_acc_device_input_t make_dev(const char *id, const char *name, const char *code, const char *plat) {
    ash_acc_device_input_t d{};
    std::snprintf(d.device_id, sizeof(d.device_id), "%s", id);
    std::snprintf(d.device_name, sizeof(d.device_name), "%s", name);
    std::snprintf(d.device_code, sizeof(d.device_code), "%s", code);
    std::snprintf(d.platform, sizeof(d.platform), "%s", plat);
    return d;
}

std::vector<uint8_t> make_bytes(size_t n, uint8_t start_val) {
    std::vector<uint8_t> v(n);
    for (size_t i = 0u; i < n; ++i) {
        v[i] = static_cast<uint8_t>((start_val + i) & 0xFFu);
    }
    return v;
}

std::vector<char> read_file_bytes(const std::filesystem::path &p) {
    std::ifstream in(p, std::ios::binary);
    return std::vector<char>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::filesystem::path shards_dir_for(const std::filesystem::path &db_file) {
    return std::filesystem::path(db_file.string() + ".shards");
}

uint64_t total_db_disk_bytes(const std::filesystem::path &db_file) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path dir = shards_dir_for(db_file);
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return 0u;
    uint64_t total = 0u;
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        if (entry.is_regular_file(ec)) {
            total += entry.file_size(ec);
        }
    }
    return total;
}

std::map<std::string, std::vector<char>> snapshot_shards_dir(const std::filesystem::path &db_file) {
    namespace fs = std::filesystem;
    std::map<std::string, std::vector<char>> out;
    std::error_code ec;
    const fs::path dir = shards_dir_for(db_file);
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return out;
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        if (entry.is_regular_file(ec)) {
            out[entry.path().filename().string()] = read_file_bytes(entry.path());
        }
    }
    return out;
}

std::filesystem::path find_first_shard_file(const std::filesystem::path &db_file) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path dir = shards_dir_for(db_file);
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return {};
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        const std::string name = entry.path().filename().string();
        if (entry.is_regular_file(ec) && name.rfind("shard_", 0u) == 0u) {
            return entry.path();
        }
    }
    return {};
}

bool has_any_tmp_file(const std::filesystem::path &db_file) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::exists(fs::path(db_file.string() + ".tmp"), ec)) return true;
    const fs::path dir = shards_dir_for(db_file);
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return false;
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        const std::string name = entry.path().filename().string();
        if (name.size() >= 4u && name.compare(name.size() - 4u, 4u, ".tmp") == 0) {
            return true;
        }
    }
    return false;
}

void remove_db_store(const std::filesystem::path &db_file) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::remove(db_file, ec);
    fs::remove(fs::path(db_file.string() + ".tmp"), ec);
    fs::remove_all(shards_dir_for(db_file), ec);
}

ash_acc_err_t register_account(ash_account_svc_t *svc, TestClockAndOtp &clock, const char *ip, const char *email,
                               const uint8_t ver[ASH_ACC_VERIFIER_LEN], const ash_acc_device_input_t &dev,
                               ash_acc_auth_result_t *out_auth) {
    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    const ash_acc_err_t sent = ash_account_send_code(svc, ip, email, ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail);
    if (sent != ASH_ACC_OK) return sent;
    const ash_acc_kdf_t kdf = make_valid_kdf(0x44u);
    const uint8_t env[32] = { 0x12u, 0x34u };
    return ash_account_register(svc, ip, email, clock.last_code.c_str(), &kdf, ver, env, sizeof(env), 1u, &dev, true,
                                out_auth, &detail);
}

} // namespace

TEST(AccountCrypto, Pbkdf2MatchesRfc6070Vectors) {
    /* RFC 6070 / PBKDF2-HMAC-SHA256 verified reference vectors */
    struct Vec {
        const char *pw;
        const char *salt;
        uint32_t    iters;
        size_t      out_len;
        const char *hex;
    };
    const Vec vectors[] = {
        {
            "password",
            "salt",
            1u,
            32u,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        },
        {
            "password",
            "salt",
            2u,
            32u,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        },
        {
            "password",
            "salt",
            4096u,
            32u,
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        },
        {
            "passwordPASSWORDpassword",
            "saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096u,
            40u,
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"
        }
    };

    for (const auto &v : vectors) {
        std::vector<uint8_t> out(v.out_len, 0u);
        ash_pbkdf2_hmac_sha256(v.pw, std::strlen(v.pw),
                               v.salt, std::strlen(v.salt),
                               v.iters, out.data(), out.size());
        char got_hex[128]{};
        ash_hex_encode(out.data(), out.size(), got_hex);
        EXPECT_STREQ(got_hex, v.hex);
    }

    /* Defensive boundary calls (0 iterations / 0 length) must not crash or touch output */
    uint8_t sentinel[4] = { 0xAAu, 0xBBu, 0xCCu, 0xDDu };
    ash_pbkdf2_hmac_sha256("pw", 2u, "salt", 4u, 0u, sentinel, sizeof(sentinel));
    EXPECT_EQ(sentinel[0], 0xAAu);
}

TEST(AccountOtp, SixtySecondCooldownTenMinuteExpiryAndFiveTriesLimit) {
    TestClockAndOtp clock;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.1", "Alice@Example.COM",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(cooldown, 60u);
    EXPECT_EQ(ttl, 600u);
    ASSERT_EQ(clock.otp_callback_count, 1);
    const std::string code1 = clock.last_code;

    /* 60s cooldown blocks immediate resend */
    clock.now_ms += 30000ULL;
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.2", "alice@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_ERR_RATE_LIMITED);
    EXPECT_GT(detail.retry_after_sec, 0u);
    EXPECT_EQ(clock.otp_callback_count, 1);

    /* 5 wrong guesses return remaining_attempts 4, 3, 2, 1 and then invalidate even the real code */
    const ash_acc_kdf_t kdf = make_valid_kdf();
    uint8_t verifier[ASH_ACC_VERIFIER_LEN];
    std::memset(verifier, 0x22u, sizeof(verifier));
    const uint8_t env[16] = { 1u, 2u, 3u, 4u };
    const ash_acc_device_input_t dev = make_dev("dev-a", "Workstation", "123456789", "windows");
    ash_acc_auth_result_t auth{};

    const char *wrong_code = (code1 == "000000") ? "000001" : "000000";
    for (int32_t expect_rem = 4; expect_rem >= 1; --expect_rem) {
        EXPECT_EQ(ash_account_register(svc, "198.51.100.1", "alice@example.com", wrong_code,
                                       &kdf, verifier, env, sizeof(env), 1u, &dev, true, &auth, &detail),
                  ASH_ACC_ERR_OTP_INVALID);
        EXPECT_EQ(detail.remaining_attempts, expect_rem);
    }
    EXPECT_EQ(ash_account_register(svc, "198.51.100.1", "alice@example.com", wrong_code,
                                   &kdf, verifier, env, sizeof(env), 1u, &dev, true, &auth, &detail),
              ASH_ACC_ERR_OTP_EXPIRED);
    /* Even submitting the previously valid code after 5 strikes fails */
    EXPECT_EQ(ash_account_register(svc, "198.51.100.1", "alice@example.com", code1.c_str(),
                                   &kdf, verifier, env, sizeof(env), 1u, &dev, true, &auth, &detail),
              ASH_ACC_ERR_OTP_EXPIRED);

    /* Advance past 60s cooldown, resend, then verify 10-minute (600s) expiry */
    clock.now_ms += 31000ULL;
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.1", "alice@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    ASSERT_EQ(clock.otp_callback_count, 2);
    const std::string code2 = clock.last_code;

    clock.now_ms += ASH_ACC_OTP_TTL_MS + 1000ULL;
    EXPECT_EQ(ash_account_register(svc, "198.51.100.1", "alice@example.com", code2.c_str(),
                                   &kdf, verifier, env, sizeof(env), 1u, &dev, true, &auth, &detail),
              ASH_ACC_ERR_OTP_EXPIRED);

    ash_account_destroy(svc);
}

TEST(AccountAntiEnum, PreloginFakeSaltAndSendCodeDoNotLeakExistence) {
    TestClockAndOtp clock;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    /* Unregistered email prelogin returns deterministic 16B salt and safe KDF params */
    ash_acc_kdf_t p1{}, p2{};
    ash_acc_err_detail_t detail{};
    EXPECT_EQ(ash_account_prelogin(svc, "ghost@example.com", &p1, &detail), ASH_ACC_OK);
    EXPECT_EQ(ash_account_prelogin(svc, "GHOST@example.com", &p2, &detail), ASH_ACC_OK);
    EXPECT_TRUE(ash_account_validate_kdf(&p1));
    EXPECT_EQ(std::memcmp(p1.salt, p2.salt, ASH_ACC_KDF_SALT_LEN), 0);
    EXPECT_EQ(p1.m_kib, p2.m_kib);
    EXPECT_EQ(p1.t, p2.t);
    EXPECT_EQ(p1.p, p2.p);

    /* Unregistered email reset_password send-code silently returns OK without calling SMTP/OTP hook */
    uint32_t cooldown = 0u, ttl = 0u;
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.10", "ghost@example.com",
                                    ASH_ACC_PURPOSE_RESET_PASSWORD, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(cooldown, 60u);
    EXPECT_EQ(clock.otp_callback_count, 0);

    /* Register a real user */
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.11", "real@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    ASSERT_EQ(clock.otp_callback_count, 1);

    ash_acc_kdf_t bad_kdf = make_valid_kdf();
    bad_kdf.m_kib = 4096u; /* Below ASH_ACC_KDF_MEM_MIN_KIB (16384) */
    uint8_t verifier[ASH_ACC_VERIFIER_LEN];
    std::memset(verifier, 0x33u, sizeof(verifier));
    const uint8_t env[16] = { 9u, 8u, 7u };
    const ash_acc_device_input_t dev = make_dev("dev-real", "MacBook", "987654321", "macos");
    ash_acc_auth_result_t auth{};
    EXPECT_EQ(ash_account_register(svc, "198.51.100.11", "real@example.com", clock.last_code.c_str(),
                                   &bad_kdf, verifier, env, sizeof(env), 1u, &dev, true, &auth, &detail),
              ASH_ACC_ERR_INVALID_KDF);

    /* Valid registration */
    const ash_acc_kdf_t good_kdf = make_valid_kdf(0x44u);
    EXPECT_EQ(ash_account_register(svc, "198.51.100.11", "real@example.com", clock.last_code.c_str(),
                                   &good_kdf, verifier, env, sizeof(env), 1u, &dev, true, &auth, &detail),
              ASH_ACC_OK);

    /* Anti-enum: already-registered email send-code(register) returns 200 without sending email */
    clock.now_ms += 65000ULL;
    const int before_cb = clock.otp_callback_count;
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.12", "real@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(clock.otp_callback_count, before_cb);

    /* CR/LF in email must be rejected */
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.12", "bad@example.com\r\nBcc: x@y.z",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_ERR_INVALID_EMAIL);

    ash_account_destroy(svc);
}

TEST(AccountAntiEnum, SendCodeResultIsIdenticalForRegisteredAndUnregisteredEmailWhenSmtpIsDown) {
    SmtpProbe probe;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.send_otp_fn   = probe_send_otp;
    cfg.on_otp_issued = probe_otp_issued;
    cfg.now_ms_fn     = probe_now_ms;
    cfg.user_ctx      = &probe;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.1", "real@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_kdf_t kdf = make_valid_kdf();
    uint8_t verifier[ASH_ACC_VERIFIER_LEN];
    std::memset(verifier, 0x22u, sizeof(verifier));
    const uint8_t env[16] = { 1u, 2u, 3u, 4u };
    const ash_acc_device_input_t dev = make_dev("dev-a", "Workstation", "123456789", "windows");
    ash_acc_auth_result_t auth{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.1", "real@example.com", probe.last_code.c_str(),
                                   &kdf, verifier, env, sizeof(env), 1u, &dev, true, &auth, &detail),
              ASH_ACC_OK);

    probe.smtp_up = false;

    const ash_acc_otp_purpose_t purposes[] = { ASH_ACC_PURPOSE_REGISTER, ASH_ACC_PURPOSE_RESET_PASSWORD };
    for (const ash_acc_otp_purpose_t purpose : purposes) {
        probe.now_ms += 65000ULL;
        uint32_t cd_known = 0u, ttl_known = 0u, cd_unknown = 0u, ttl_unknown = 0u;
        ash_acc_err_detail_t d_known{}, d_unknown{};
        const ash_acc_err_t e_known = ash_account_send_code(svc, "198.51.100.2", "real@example.com",
                                                            purpose, &cd_known, &ttl_known, &d_known);
        const ash_acc_err_t e_unknown = ash_account_send_code(svc, "198.51.100.3", "ghost@example.com",
                                                              purpose, &cd_unknown, &ttl_unknown, &d_unknown);
        EXPECT_EQ(e_known, ASH_ACC_OK) << "purpose=" << static_cast<int>(purpose);
        EXPECT_EQ(e_unknown, ASH_ACC_OK) << "purpose=" << static_cast<int>(purpose);
        EXPECT_EQ(cd_known, cd_unknown);
        EXPECT_EQ(ttl_known, ttl_unknown);
        EXPECT_EQ(d_known.code, d_unknown.code);
        EXPECT_EQ(d_known.remaining_attempts, d_unknown.remaining_attempts);
        EXPECT_EQ(d_known.retry_after_sec, d_unknown.retry_after_sec);
    }

    /* Delivery is attempted only for real targets: the initial registration plus one per purpose afterwards. */
    EXPECT_TRUE(wait_until([&] { return probe.entered.load() == 3; }));
    uint64_t mail_failed = 0ULL;
    EXPECT_TRUE(wait_until([&] {
        ash_account_get_metrics(svc, nullptr, nullptr, nullptr, &mail_failed, nullptr, nullptr);
        return mail_failed == 2ULL;
    }));
    ash_account_destroy(svc);
}

TEST(AccountAntiEnum, SendCodeReturnsWithoutWaitingForSmtpDelivery) {
    SmtpProbe probe;
    probe.hold = true;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.send_otp_fn   = probe_send_otp;
    cfg.on_otp_issued = probe_otp_issued;
    cfg.now_ms_fn     = probe_now_ms;
    cfg.user_ctx      = &probe;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    EXPECT_EQ(ash_account_send_code(svc, "198.51.100.1", "slow@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    /* The caller got its answer while delivery is still blocked: latency is independent of the SMTP round trip. */
    EXPECT_EQ(probe.finished.load(), 0);

    probe.release = true;
    EXPECT_TRUE(wait_until([&] { return probe.finished.load() == 1; }));
    ash_account_destroy(svc);
}

TEST(AccountAntiEnum, FullDeliveryQueueDropsAndCountsInsteadOfFailingTheRequest) {
    SmtpProbe probe;
    probe.hold = true;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.send_otp_fn   = probe_send_otp;
    cfg.on_otp_issued = probe_otp_issued;
    cfg.now_ms_fn     = probe_now_ms;
    cfg.user_ctx      = &probe;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    auto send_to = [&](int i) {
        const std::string ip    = "198.51.100." + std::to_string(i);
        const std::string email = "u" + std::to_string(i) + "@example.com";
        return ash_account_send_code(svc, ip.c_str(), email.c_str(),
                                     ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail);
    };

    /* One job is in flight (blocked), then the 64-slot queue fills; the next request is dropped, not rejected. */
    ASSERT_EQ(send_to(1), ASH_ACC_OK);
    ASSERT_TRUE(wait_until([&] { return probe.entered.load() == 1; }));
    for (int i = 2; i <= 65; ++i) {
        ASSERT_EQ(send_to(i), ASH_ACC_OK) << i;
    }
    EXPECT_EQ(send_to(66), ASH_ACC_OK);

    uint64_t mail_failed = 0ULL;
    ash_account_get_metrics(svc, nullptr, nullptr, nullptr, &mail_failed, nullptr, nullptr);
    EXPECT_EQ(mail_failed, 1ULL);

    probe.release = true;
    EXPECT_TRUE(wait_until([&] { return probe.finished.load() == 65; }));
    ash_account_get_metrics(svc, nullptr, nullptr, nullptr, &mail_failed, nullptr, nullptr);
    EXPECT_EQ(mail_failed, 1ULL);
    ash_account_destroy(svc);
}

TEST(AccountAuth, ChangePasswordRequiresOldVerifierAndBlankResetBumpsEpochAndWipesCfgSlots) {
    TestClockAndOtp clock;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.20", "user@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);

    const ash_acc_kdf_t kdf1 = make_valid_kdf(0x10u);
    uint8_t ver1[ASH_ACC_VERIFIER_LEN];
    std::memset(ver1, 0x51u, sizeof(ver1));
    const uint8_t env1[24] = { 0xAAu, 0xBBu, 0xCCu };
    const ash_acc_device_input_t devA = make_dev("dev-A", "Desktop-A", "111222333", "windows");
    const ash_acc_device_input_t devB = make_dev("dev-B", "Laptop-B", "444555666", "macos");
    const ash_acc_device_input_t devC = make_dev("dev-C", "Blank-C", "777888999", "linux");

    ash_acc_auth_result_t authA{}, authB{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.20", "user@example.com", clock.last_code.c_str(),
                                   &kdf1, ver1, env1, sizeof(env1), 1u, &devA, true, &authA, &detail),
              ASH_ACC_OK);
    ASSERT_EQ(ash_account_login(svc, "198.51.100.21", "user@example.com", ver1, &devB, true, &authB, &detail),
              ASH_ACC_OK);

    /* Seed variable-length sync slots across devices, basic/advanced settings, and secrets */
    const uint8_t rec_id[16] = { 1, 2, 3, 4 };
    const uint8_t sec_id[16] = { 9, 8, 7, 6 };
    const auto ct_dev = make_bytes(64u, 0x30u);
    const auto ct_basic = make_bytes(128u, 0x40u);
    const auto ct_adv = make_bytes(256u, 0x50u);
    const auto ct_sec = make_bytes(96u, 0x60u);
    ASSERT_EQ(ash_account_sync_seed_dev(svc, authA.access_token, rec_id, ct_dev.data(),
                                        static_cast<uint16_t>(ct_dev.size()), nullptr, nullptr),
              ASH_ACC_OK);
    ASSERT_EQ(ash_account_sync_seed_cfg(svc, authA.access_token, false, ct_basic.data(),
                                        static_cast<uint32_t>(ct_basic.size()), nullptr),
              ASH_ACC_OK);
    ASSERT_EQ(ash_account_sync_seed_cfg(svc, authA.access_token, true, ct_adv.data(),
                                        static_cast<uint32_t>(ct_adv.size()), nullptr),
              ASH_ACC_OK);
    ASSERT_EQ(ash_account_sync_seed_sec(svc, authA.access_token, sec_id, ct_sec.data(),
                                        static_cast<uint16_t>(ct_sec.size()), nullptr, nullptr),
              ASH_ACC_OK);

    /* 1) Wrong auth_verifier_old returns 401 current_password_wrong and leaves devB valid */
    uint8_t wrong_ver[ASH_ACC_VERIFIER_LEN];
    std::memset(wrong_ver, 0x99u, sizeof(wrong_ver));
    uint8_t ver2[ASH_ACC_VERIFIER_LEN];
    std::memset(ver2, 0x52u, sizeof(ver2));
    const ash_acc_kdf_t kdf2 = make_valid_kdf(0x20u);
    const uint8_t env2[24] = { 0xDDu, 0xEEu, 0xFFu };
    uint32_t out_epoch = 0u;

    EXPECT_EQ(ash_account_change_password(svc, "198.51.100.20", authA.access_token,
                                          wrong_ver, &kdf2, ver2, env2, sizeof(env2), &out_epoch, &detail),
              ASH_ACC_ERR_CURRENT_PASSWORD_WRONG);
    EXPECT_EQ(ash_account_authenticate(svc, authB.access_token, nullptr, nullptr, &detail), ASH_ACC_OK);

    /* 2) Correct auth_verifier_old keeps cfg_key_epoch=1, keeps devA valid, revokes devB */
    EXPECT_EQ(ash_account_change_password(svc, "198.51.100.20", authA.access_token,
                                          ver1, &kdf2, ver2, env2, sizeof(env2), &out_epoch, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(out_epoch, 1u);
    EXPECT_EQ(ash_account_authenticate(svc, authA.access_token, nullptr, nullptr, &detail), ASH_ACC_OK);
    EXPECT_EQ(ash_account_authenticate(svc, authB.access_token, nullptr, nullptr, &detail), ASH_ACC_ERR_SESSION_REVOKED);

    /* 3) Blank-device reset-password/commit bumps cfg_key_epoch 1 -> 2, wipes K_cfg slots, keeps secrets */
    clock.now_ms += 65000ULL;
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.22", "user@example.com",
                                    ASH_ACC_PURPOSE_RESET_PASSWORD, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    char ticket[ASH_ACC_TOKEN_STR_MAX]{};
    ASSERT_EQ(ash_account_reset_verify(svc, "198.51.100.22", "user@example.com",
                                       clock.last_code.c_str(), ticket, &detail),
              ASH_ACC_OK);

    uint8_t ver3[ASH_ACC_VERIFIER_LEN];
    std::memset(ver3, 0x53u, sizeof(ver3));
    const ash_acc_kdf_t kdf3 = make_valid_kdf(0x30u);
    const uint8_t env3[24] = { 0x11u, 0x22u, 0x33u };
    ash_acc_auth_result_t authC{};
    ASSERT_EQ(ash_account_reset_commit(svc, "198.51.100.22", "user@example.com", ticket,
                                       &kdf3, ver3, env3, sizeof(env3), true, &devC, true, &authC, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(authC.cfg_key_epoch, 2u);
    EXPECT_EQ(ash_account_authenticate(svc, authA.access_token, nullptr, nullptr, &detail), ASH_ACC_ERR_SESSION_REVOKED);
    EXPECT_EQ(ash_account_authenticate(svc, authC.access_token, nullptr, nullptr, &detail), ASH_ACC_OK);

    uint16_t got16 = 0u;
    uint32_t got32 = 0u;
    EXPECT_EQ(ash_account_sync_get_dev(svc, authC.access_token, rec_id, nullptr, 0u, &got16, nullptr),
              ASH_ACC_ERR_NOT_FOUND);
    EXPECT_EQ(ash_account_sync_get_cfg(svc, authC.access_token, false, nullptr, 0u, &got32, nullptr),
              ASH_ACC_ERR_NOT_FOUND);
    EXPECT_EQ(ash_account_sync_get_cfg(svc, authC.access_token, true, nullptr, 0u, &got32, nullptr),
              ASH_ACC_ERR_NOT_FOUND);

    std::vector<uint8_t> sec_out(ct_sec.size());
    uint32_t sec_epoch = 0u;
    ASSERT_EQ(ash_account_sync_get_sec(svc, authC.access_token, sec_id, sec_out.data(),
                                       static_cast<uint16_t>(sec_out.size()), &got16, &sec_epoch),
              ASH_ACC_OK);
    EXPECT_EQ(got16, ct_sec.size());
    EXPECT_EQ(sec_out, ct_sec);

    ash_account_destroy(svc);
}

TEST(AccountAuth, RefreshTokenRotatesOnUseAndReplayedOrCrossUsedTokensAreRejected) {
    TestClockAndOtp clock;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.70", "rot@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_kdf_t kdf = make_valid_kdf();
    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    const uint8_t env[12] = { 1, 2, 3 };
    const ash_acc_device_input_t dev = make_dev("dev-rot", "Rot", "100200300", "windows");
    ash_acc_auth_result_t a0{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.70", "rot@example.com", clock.last_code.c_str(),
                                   &kdf, ver, env, sizeof(env), 1u, &dev, false, &a0, &detail),
              ASH_ACC_OK);

    char acc1[ASH_ACC_TOKEN_STR_MAX]{}, ref1[ASH_ACC_TOKEN_STR_MAX]{};
    ASSERT_EQ(ash_account_refresh_token(svc, a0.refresh_token, acc1, ref1, &detail), ASH_ACC_OK);
    EXPECT_STRNE(acc1, a0.access_token);
    EXPECT_STRNE(ref1, a0.refresh_token);

    /* The used refresh token and the replaced access token are dead; reuse does not revoke the live session */
    char tmp_acc[ASH_ACC_TOKEN_STR_MAX]{}, tmp_ref[ASH_ACC_TOKEN_STR_MAX]{};
    EXPECT_EQ(ash_account_refresh_token(svc, a0.refresh_token, tmp_acc, tmp_ref, &detail), ASH_ACC_ERR_TOKEN_EXPIRED);
    EXPECT_EQ(ash_account_authenticate(svc, a0.access_token, nullptr, nullptr, &detail), ASH_ACC_ERR_UNAUTHORIZED);

    /* An access token is not a refresh credential and a refresh token is not a bearer token */
    EXPECT_EQ(ash_account_refresh_token(svc, acc1, tmp_acc, tmp_ref, &detail), ASH_ACC_ERR_TOKEN_EXPIRED);
    EXPECT_EQ(ash_account_authenticate(svc, ref1, nullptr, nullptr, &detail), ASH_ACC_ERR_UNAUTHORIZED);
    EXPECT_EQ(ash_account_authenticate(svc, acc1, nullptr, nullptr, &detail), ASH_ACC_OK);

    char acc2[ASH_ACC_TOKEN_STR_MAX]{}, ref2[ASH_ACC_TOKEN_STR_MAX]{};
    ASSERT_EQ(ash_account_refresh_token(svc, ref1, acc2, ref2, &detail), ASH_ACC_OK);

    /* keep_signed_in=false: the refresh token lives 24 h from the last refresh */
    clock.now_ms += ASH_ACC_REFRESH_SHORT_TTL_MS;
    EXPECT_EQ(ash_account_refresh_token(svc, ref2, tmp_acc, tmp_ref, &detail), ASH_ACC_ERR_TOKEN_EXPIRED);

    /* Logout kills the session's refresh token too */
    ash_acc_auth_result_t a3{};
    ASSERT_EQ(ash_account_login(svc, "198.51.100.71", "rot@example.com", ver, &dev, false, &a3, &detail), ASH_ACC_OK);
    ASSERT_EQ(ash_account_logout(svc, a3.access_token, nullptr, &detail), ASH_ACC_OK);
    EXPECT_EQ(ash_account_refresh_token(svc, a3.refresh_token, tmp_acc, tmp_ref, &detail), ASH_ACC_ERR_TOKEN_EXPIRED);

    ash_account_destroy(svc);
}

TEST(AccountDevices, ListsDevicesForbidsSelfRemoveAndRevokesTargetDevice) {
    TestClockAndOtp clock;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint32_t cooldown = 0u, ttl = 0u;
    ash_acc_err_detail_t detail{};
    ASSERT_EQ(ash_account_send_code(svc, "198.51.100.30", "devs@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_kdf_t kdf = make_valid_kdf();
    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    const uint8_t env[12] = { 1, 2, 3 };
    const ash_acc_device_input_t devA = make_dev("dev-1", "PC-1", "100200300", "windows");
    const ash_acc_device_input_t devB = make_dev("dev-2", "Mac-2", "200300400", "macos");

    ash_acc_auth_result_t authA{}, authB{};
    ASSERT_EQ(ash_account_register(svc, "198.51.100.30", "devs@example.com", clock.last_code.c_str(),
                                   &kdf, ver, env, sizeof(env), 1u, &devA, true, &authA, &detail),
              ASH_ACC_OK);
    ASSERT_EQ(ash_account_login(svc, "198.51.100.31", "devs@example.com", ver, &devB, true, &authB, &detail),
              ASH_ACC_OK);

    ash_acc_device_info_t list[8]{};
    size_t cnt = 0u;
    ASSERT_EQ(ash_account_list_devices(svc, authA.access_token, list, 8u, &cnt, &detail), ASH_ACC_OK);
    ASSERT_EQ(cnt, 2u);
    EXPECT_TRUE(list[0].is_current || list[1].is_current);

    EXPECT_EQ(ash_account_remove_device(svc, authA.access_token, "dev-1", &detail),
              ASH_ACC_ERR_CANNOT_REMOVE_CURRENT_DEVICE);
    EXPECT_EQ(ash_account_remove_device(svc, authA.access_token, "dev-2", &detail), ASH_ACC_OK);
    EXPECT_EQ(ash_account_authenticate(svc, authB.access_token, nullptr, nullptr, &detail),
              ASH_ACC_ERR_DEVICE_REVOKED);

    /* Masking check */
    char masked[64]{};
    ash_account_mask_email("alex@example.com", masked, sizeof(masked));
    EXPECT_STREQ(masked, "al***@example.com");

    ash_account_destroy(svc);

    /* Explicit 32-device cap: reject 33rd active device, evict >90d idle device */
    TestClockAndOtp clock32;
    ash_account_cfg_t cfg32{};
    ash_account_cfg_defaults(&cfg32);
    cfg32.max_devices_per_account = ASH_ACC_MAX_DEVICES;
    cfg32.pbkdf2_iters            = 1000u; /* fast KDF for 33-login cap check */
    cfg32.allow_otp_without_smtp  = true;
    cfg32.on_otp_issued           = test_otp_issued_cb;
    cfg32.now_ms_fn               = test_now_ms_cb;
    cfg32.user_ctx                = &clock32;
    ash_account_svc_t *svc32 = ash_account_create(&cfg32);
    ASSERT_NE(svc32, nullptr);

    ASSERT_EQ(ash_account_send_code(svc32, "198.51.100.50", "cap32@example.com",
                                    ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
              ASH_ACC_OK);
    const ash_acc_device_input_t d0 = make_dev("cap-0", "D0", "100000000", "windows");
    ash_acc_auth_result_t a0{};
    ASSERT_EQ(ash_account_register(svc32, "198.51.100.50", "cap32@example.com", clock32.last_code.c_str(),
                                   &kdf, ver, env, sizeof(env), 1u, &d0, true, &a0, &detail),
              ASH_ACC_OK);
    clock32.now_ms += ASH_ACC_DEV_IDLE_EVICT_MS + 10000ULL;
    for (int i = 1; i < 32; ++i) {
        char id_buf[32]{};
        char ip_buf[32]{};
        std::snprintf(id_buf, sizeof(id_buf), "cap-%d", i);
        std::snprintf(ip_buf, sizeof(ip_buf), "198.51.101.%d", i + 1);
        const ash_acc_device_input_t di = make_dev(id_buf, id_buf, "100000001", "linux");
        ash_acc_auth_result_t ai{};
        ASSERT_EQ(ash_account_login(svc32, ip_buf, "cap32@example.com", ver, &di, true, &ai, &detail),
                  ASH_ACC_OK);
    }
    /* cap-0 is >90d idle so cap-32 evicts cap-0 */
    const ash_acc_device_input_t d32 = make_dev("cap-32", "D32", "100000032", "macos");
    ash_acc_auth_result_t a32{};
    EXPECT_EQ(ash_account_login(svc32, "198.51.102.1", "cap32@example.com", ver, &d32, true, &a32, &detail),
              ASH_ACC_OK);
    /* Now all 32 slots (cap-1..cap-32) are active at current now_ms -> cap-33 rejected */
    const ash_acc_device_input_t d33 = make_dev("cap-33", "D33", "100000033", "macos");
    EXPECT_EQ(ash_account_login(svc32, "198.51.102.2", "cap32@example.com", ver, &d33, true, &a32, &detail),
              ASH_ACC_ERR_TOO_MANY_DEVICES);
    ash_account_destroy(svc32);
}

TEST(AccountPersistence, VariableSlotsAndAtomicSnapshotSurviveRestartAndRejectCorruptTail) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_v1.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();

    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    const ash_acc_kdf_t kdf = make_valid_kdf(0x77u);
    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x88u, sizeof(ver));
    const uint8_t env[32] = { 0x12u, 0x34u, 0x56u, 0x78u };
    const ash_acc_device_input_t dev = make_dev("dev-persist", "Studio", "999888777", "linux");
    const uint8_t rec_id[16] = { 0xAAu, 0xBBu };
    const uint8_t sec_id[16] = { 0xCCu, 0xDDu };
    const auto ct_dev = make_bytes(310u, 0x11u);
    const auto ct_adv = make_bytes(1200u, 0x22u);
    const auto ct_sec = make_bytes(512u, 0x33u);

    ash_acc_auth_result_t saved_auth{};
    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);

        uint32_t cooldown = 0u, ttl = 0u;
        ash_acc_err_detail_t detail{};
        ASSERT_EQ(ash_account_send_code(svc, "198.51.100.40", "persist@example.com",
                                        ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail),
                  ASH_ACC_OK);
        ASSERT_EQ(ash_account_register(svc, "198.51.100.40", "persist@example.com",
                                       clock.last_code.c_str(), &kdf, ver, env, sizeof(env), 1u,
                                       &dev, true, &saved_auth, &detail),
                  ASH_ACC_OK);

        ASSERT_EQ(ash_account_sync_seed_dev(svc, saved_auth.access_token, rec_id, ct_dev.data(),
                                            static_cast<uint16_t>(ct_dev.size()), nullptr, nullptr),
                  ASH_ACC_OK);
        ASSERT_EQ(ash_account_sync_seed_cfg(svc, saved_auth.access_token, true, ct_adv.data(),
                                            static_cast<uint32_t>(ct_adv.size()), nullptr),
                  ASH_ACC_OK);
        ASSERT_EQ(ash_account_sync_seed_sec(svc, saved_auth.access_token, sec_id, ct_sec.data(),
                                            static_cast<uint16_t>(ct_sec.size()), nullptr, nullptr),
                  ASH_ACC_OK);

        /* Advance >= 1s and tick to exercise coalesced sync flush */
        clock.now_ms += 1500ULL;
        ash_account_tick(svc);
        ash_account_destroy(svc);
    }

    EXPECT_TRUE(fs::exists(shards_dir_for(db_file) / "manifest.bin"));
    EXPECT_TRUE(fs::exists(shards_dir_for(db_file) / "global.dat"));
    const fs::path shard_file = find_first_shard_file(db_file);
    ASSERT_FALSE(shard_file.empty());
    EXPECT_FALSE(has_any_tmp_file(db_file));

    /* Reopen and verify complete recovery */
    {
        ash_account_svc_t *svc2 = ash_account_create(&cfg);
        ASSERT_NE(svc2, nullptr);

        ash_acc_kdf_t got_kdf{};
        ash_acc_err_detail_t detail{};
        ASSERT_EQ(ash_account_prelogin(svc2, "persist@example.com", &got_kdf, &detail), ASH_ACC_OK);
        EXPECT_EQ(std::memcmp(got_kdf.salt, kdf.salt, ASH_ACC_KDF_SALT_LEN), 0);
        EXPECT_EQ(ash_account_authenticate(svc2, saved_auth.access_token, nullptr, nullptr, &detail), ASH_ACC_OK);

        std::vector<uint8_t> out_dev(ct_dev.size());
        uint16_t len16 = 0u;
        uint32_t epoch = 0u;
        ASSERT_EQ(ash_account_sync_get_dev(svc2, saved_auth.access_token, rec_id, out_dev.data(),
                                           static_cast<uint16_t>(out_dev.size()), &len16, &epoch),
                  ASH_ACC_OK);
        EXPECT_EQ(out_dev, ct_dev);
        EXPECT_EQ(epoch, 1u);

        std::vector<uint8_t> out_adv(ct_adv.size());
        uint32_t len32 = 0u;
        ASSERT_EQ(ash_account_sync_get_cfg(svc2, saved_auth.access_token, true, out_adv.data(),
                                           static_cast<uint32_t>(out_adv.size()), &len32, &epoch),
                  ASH_ACC_OK);
        EXPECT_EQ(out_adv, ct_adv);

        std::vector<uint8_t> out_sec(ct_sec.size());
        ASSERT_EQ(ash_account_sync_get_sec(svc2, saved_auth.access_token, sec_id, out_sec.data(),
                                           static_cast<uint16_t>(out_sec.size()), &len16, &epoch),
                  ASH_ACC_OK);
        EXPECT_EQ(out_sec, ct_sec);

        ash_account_destroy(svc2);
    }

    /* Tamper 1 byte near tail -> must fail closed returning nullptr */
    {
        std::fstream fs_corrupt(shard_file, std::ios::binary | std::ios::in | std::ios::out);
        ASSERT_TRUE(fs_corrupt.is_open());
        fs_corrupt.seekg(-10, std::ios::end);
        char b = 0;
        fs_corrupt.read(&b, 1);
        b = static_cast<char>(static_cast<uint8_t>(b) ^ 0x55u);
        fs_corrupt.seekp(-10, std::ios::end);
        fs_corrupt.write(&b, 1);
        fs_corrupt.close();

        ash_account_svc_t *svc_bad = ash_account_create(&cfg);
        EXPECT_EQ(svc_bad, nullptr);
    }

    remove_db_store(db_file);
}

TEST(AccountPersistence, SynchronousWriteBeyondDbCapFailsWithStorageErrorAndKeepsPreviousFileLoadable) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_cap_sync.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    const ash_acc_device_input_t dev = make_dev("dev-cap", "Studio", "111222333", "linux");
    ash_acc_auth_result_t auth{};
    ash_acc_err_detail_t detail{};

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        ASSERT_EQ(register_account(svc, clock, "198.51.100.50", "first@example.com", ver, dev, &auth), ASH_ACC_OK);
        ash_account_destroy(svc);
    }
    cfg.max_db_bytes = total_db_disk_bytes(db_file);

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    /* A snapshot of exactly max_db_bytes is still accepted, matching the load side. */
    ASSERT_EQ(ash_account_login(svc, "198.51.100.51", "first@example.com", ver, &dev, true, &auth, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(total_db_disk_bytes(db_file), cfg.max_db_bytes);
    const auto at_cap = snapshot_shards_dir(db_file);

    ash_acc_auth_result_t auth2{};
    EXPECT_EQ(register_account(svc, clock, "198.51.100.52", "second@example.com", ver, dev, &auth2),
              ASH_ACC_ERR_STORAGE);
    EXPECT_EQ(snapshot_shards_dir(db_file), at_cap);
    EXPECT_FALSE(has_any_tmp_file(db_file));
    EXPECT_FALSE(ash_account_flush(svc));
    EXPECT_EQ(snapshot_shards_dir(db_file), at_cap);
    ash_account_destroy(svc);

    /* The store that stayed on disk must still load under the same cap. */
    svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    EXPECT_EQ(ash_account_login(svc, "198.51.100.53", "first@example.com", ver, &dev, true, &auth, &detail),
              ASH_ACC_OK);
    EXPECT_EQ(ash_account_login(svc, "198.51.100.53", "second@example.com", ver, &dev, true, &auth2, &detail),
              ASH_ACC_ERR_INVALID_CREDENTIALS);
    ash_account_destroy(svc);

    remove_db_store(db_file);
}

TEST(AccountPersistence, DeferredFlushBeyondDbCapLeavesPreviousFileUntouchedAndLoadable) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_cap_deferred.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    const ash_acc_device_input_t dev = make_dev("dev-cap", "Studio", "111222333", "linux");
    ash_acc_auth_result_t auth{};
    ash_acc_err_detail_t detail{};

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        ASSERT_EQ(register_account(svc, clock, "198.51.100.60", "first@example.com", ver, dev, &auth), ASH_ACC_OK);
        ash_account_destroy(svc);
    }
    cfg.max_db_bytes = total_db_disk_bytes(db_file);

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    ASSERT_EQ(ash_account_login(svc, "198.51.100.61", "first@example.com", ver, &dev, true, &auth, &detail),
              ASH_ACC_OK);
    const auto at_cap = snapshot_shards_dir(db_file);

    /* The sync put is accepted into memory; the debounced flush that follows must not write an unloadable store. */
    const auto ct = make_bytes(64u, 0x5Au);
    ASSERT_EQ(ash_account_sync_seed_cfg(svc, auth.access_token, true, ct.data(), static_cast<uint32_t>(ct.size()),
                                        nullptr),
              ASH_ACC_OK);
    clock.now_ms += 1500ULL;
    ash_account_tick(svc);
    EXPECT_EQ(snapshot_shards_dir(db_file), at_cap);
    EXPECT_FALSE(has_any_tmp_file(db_file));
    EXPECT_FALSE(ash_account_flush(svc));
    ash_account_destroy(svc);

    svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    EXPECT_EQ(ash_account_login(svc, "198.51.100.62", "first@example.com", ver, &dev, true, &auth, &detail),
              ASH_ACC_OK);
    ash_account_destroy(svc);

    remove_db_store(db_file);
}

struct DbMetrics {
    uint64_t bytes    = 0u;
    uint64_t failures = 0u;
};

static DbMetrics db_metrics(ash_account_svc_t *svc) {
    DbMetrics m;
    ash_account_get_metrics(svc, nullptr, nullptr, nullptr, nullptr, &m.bytes, &m.failures);
    return m;
}

TEST(AccountMetrics, DbBytesIsTheSnapshotFileSizeAfterEachWriteAndAfterReload) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_metrics_size.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    ash_acc_auth_result_t auth{};

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    EXPECT_FALSE(fs::exists(shards_dir_for(db_file)));
    EXPECT_EQ(db_metrics(svc).bytes, 0u);

    ASSERT_EQ(register_account(svc, clock, "198.51.100.70", "first@example.com", ver,
                               make_dev("dev-m1", "Studio", "111222333", "linux"), &auth),
              ASH_ACC_OK);
    const uint64_t one = total_db_disk_bytes(db_file);
    EXPECT_EQ(db_metrics(svc).bytes, one);
    ASSERT_EQ(register_account(svc, clock, "198.51.100.71", "second@example.com", ver,
                               make_dev("dev-m2", "Laptop", "444555666", "linux"), &auth),
              ASH_ACC_OK);
    const uint64_t two = total_db_disk_bytes(db_file);
    EXPECT_GT(two, one);
    EXPECT_EQ(db_metrics(svc).bytes, two);
    EXPECT_EQ(db_metrics(svc).failures, 0u);
    ash_account_destroy(svc);

    /* A restarted service reports the total disk bytes it loaded before it writes anything. */
    const uint64_t on_disk = total_db_disk_bytes(db_file);
    svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    EXPECT_EQ(db_metrics(svc).bytes, on_disk);
    EXPECT_EQ(db_metrics(svc).failures, 0u);
    ash_account_destroy(svc);

    remove_db_store(db_file);
}

TEST(AccountMetrics, SynchronousWriteRefusedOverTheCapIsCountedAndDbBytesStaysAtTheFileOnDisk) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_metrics_cap_sync.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    ash_acc_auth_result_t auth{};

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        ASSERT_EQ(register_account(svc, clock, "198.51.100.72", "first@example.com", ver,
                                   make_dev("dev-m1", "Studio", "111222333", "linux"), &auth),
                  ASH_ACC_OK);
        ash_account_destroy(svc);
    }
    cfg.max_db_bytes = total_db_disk_bytes(db_file);

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    EXPECT_EQ(db_metrics(svc).bytes, cfg.max_db_bytes);
    EXPECT_EQ(db_metrics(svc).failures, 0u);

    EXPECT_EQ(register_account(svc, clock, "198.51.100.73", "second@example.com", ver,
                               make_dev("dev-m2", "Laptop", "444555666", "linux"), &auth),
              ASH_ACC_ERR_STORAGE);
    EXPECT_EQ(db_metrics(svc).failures, 1u);
    EXPECT_EQ(db_metrics(svc).bytes, cfg.max_db_bytes);
    EXPECT_FALSE(ash_account_flush(svc));
    EXPECT_EQ(db_metrics(svc).failures, 2u);
    EXPECT_EQ(db_metrics(svc).bytes, cfg.max_db_bytes);
    ash_account_destroy(svc);

    remove_db_store(db_file);
}

TEST(AccountMetrics, DeferredFlushRefusedOverTheCapIsCountedOnceAlthoughTheRequestSucceeded) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_metrics_cap_deferred.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    const ash_acc_device_input_t dev = make_dev("dev-m1", "Studio", "111222333", "linux");
    ash_acc_auth_result_t auth{};
    ash_acc_err_detail_t detail{};

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        ASSERT_EQ(register_account(svc, clock, "198.51.100.74", "first@example.com", ver, dev, &auth), ASH_ACC_OK);
        ash_account_destroy(svc);
    }
    cfg.max_db_bytes = total_db_disk_bytes(db_file);

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    ASSERT_EQ(ash_account_login(svc, "198.51.100.75", "first@example.com", ver, &dev, true, &auth, &detail),
              ASH_ACC_OK);

    /* The client is answered before the debounced flush runs, so the counter is the only sign the write failed. */
    const auto ct = make_bytes(64u, 0x5Au);
    ASSERT_EQ(ash_account_sync_seed_cfg(svc, auth.access_token, true, ct.data(), static_cast<uint32_t>(ct.size()),
                                        nullptr),
              ASH_ACC_OK);
    EXPECT_EQ(db_metrics(svc).failures, 0u);
    clock.now_ms += 1500ULL;
    ash_account_tick(svc);
    EXPECT_EQ(db_metrics(svc).failures, 1u);
    EXPECT_EQ(db_metrics(svc).bytes, cfg.max_db_bytes);

    /* A refused snapshot is not retried on every tick: only a new mutation tries again. */
    for (int i = 0; i < 8; ++i) {
        clock.now_ms += 1500ULL;
        ash_account_tick(svc);
    }
    EXPECT_EQ(db_metrics(svc).failures, 1u);
    ash_account_destroy(svc);

    remove_db_store(db_file);
}

TEST(AccountMetrics, DeferredFlushThatCannotWriteIsCountedOnEachRetryAndDbBytesCatchesUpOnceItLands) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_metrics_io.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x66u, sizeof(ver));
    ash_acc_auth_result_t auth{};

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    ASSERT_EQ(register_account(svc, clock, "198.51.100.76", "first@example.com", ver,
                               make_dev("dev-m1", "Studio", "111222333", "linux"), &auth),
              ASH_ACC_OK);
    const uint64_t before = total_db_disk_bytes(db_file);
    const fs::path shard_file = find_first_shard_file(db_file);
    ASSERT_FALSE(shard_file.empty());
    const fs::path tmp_file(shard_file.string() + ".tmp");

    /* A directory where the temporary shard goes makes every write fail, as a full or read-only disk would. */
    ASSERT_TRUE(fs::create_directory(tmp_file));
    const auto ct = make_bytes(64u, 0x5Au);
    ASSERT_EQ(ash_account_sync_seed_cfg(svc, auth.access_token, true, ct.data(), static_cast<uint32_t>(ct.size()),
                                        nullptr),
              ASH_ACC_OK);
    clock.now_ms += 1500ULL;
    ash_account_tick(svc);
    EXPECT_EQ(db_metrics(svc).failures, 1u);
    EXPECT_EQ(db_metrics(svc).bytes, before);
    clock.now_ms += 250ULL;
    ash_account_tick(svc);
    EXPECT_EQ(db_metrics(svc).failures, 2u);
    EXPECT_EQ(total_db_disk_bytes(db_file), before);

    std::error_code ec;
    fs::remove(tmp_file, ec);
    ASSERT_FALSE(ec);
    clock.now_ms += 250ULL;
    ash_account_tick(svc);
    EXPECT_EQ(db_metrics(svc).failures, 2u);
    EXPECT_GT(total_db_disk_bytes(db_file), before);
    EXPECT_EQ(db_metrics(svc).bytes, total_db_disk_bytes(db_file));
    ash_account_destroy(svc);

    remove_db_store(db_file);
}

TEST(AccountRateLimit, ActiveLoginBackoffIsNotEvictedByAFloodOfOtherEmails) {
    TestClockAndOtp clock;
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;
    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x22u, sizeof(ver));
    const ash_acc_device_input_t dev = make_dev("dev-a", "Workstation", "123456789", "windows");
    ash_acc_auth_result_t auth{};
    ash_acc_err_detail_t detail{};

    /* The fifth consecutive failure locks the email for 5 s */
    for (int i = 0; i < 5; ++i) {
        ASSERT_EQ(ash_account_login(svc, "198.51.100.1", "victim@example.com", ver, &dev, true, &auth, &detail),
                  ASH_ACC_ERR_INVALID_CREDENTIALS);
    }
    ASSERT_EQ(ash_account_login(svc, "198.51.100.1", "victim@example.com", ver, &dev, true, &auth, &detail),
              ASH_ACC_ERR_RATE_LIMITED);

    /* More distinct emails than the 4096-entry rate table holds, from many source IPs (15 logins/min/IP), all inside
     * the 5 s lock; the victim's entry is the oldest throughout */
    int unexpected = 0;
    for (int i = 0; i < 4200; ++i) {
        clock.now_ms += 1ULL;
        char ip[32];
        char email[48];
        std::snprintf(ip, sizeof(ip), "10.%d.%d.%d", (i / 10) / 65536, ((i / 10) / 256) % 256, (i / 10) % 256);
        std::snprintf(email, sizeof(email), "flood%d@example.com", i);
        if (ash_account_login(svc, ip, email, ver, &dev, true, &auth, &detail) != ASH_ACC_ERR_INVALID_CREDENTIALS) {
            ++unexpected;
        }
    }
    ASSERT_EQ(unexpected, 0);

    clock.now_ms += 100ULL;
    EXPECT_EQ(ash_account_login(svc, "198.51.100.2", "victim@example.com", ver, &dev, true, &auth, &detail),
              ASH_ACC_ERR_RATE_LIMITED)
        << "victim's lockout was washed out of the table by unrelated emails";

    ash_account_destroy(svc);
}

TEST(AccountScalability, DefaultsAreUnboundedAndAllowOver255DevicesPerAccount) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_270devs.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    EXPECT_EQ(cfg.max_db_bytes, 0ULL);
    EXPECT_EQ(cfg.max_devices_per_account, 0u);
    EXPECT_EQ(cfg.max_sync_dev_items, 0u);
    EXPECT_EQ(cfg.max_sync_sec_items, 0u);

    cfg.db_path                = db_str.c_str();
    cfg.pbkdf2_iters           = 100u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x3Au, sizeof(ver));
    ash_acc_auth_result_t auth0{};
    ash_acc_err_detail_t detail{};

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        ASSERT_EQ(register_account(svc, clock, "198.51.100.1", "manydevs@example.com", ver,
                                   make_dev("dev-000", "Dev000", "100000000", "linux"), &auth0),
                  ASH_ACC_OK);

        std::string last_tok;
        for (uint32_t i = 1u; i < 270u; ++i) {
            char id[32]{}, ip[32]{};
            std::snprintf(id, sizeof(id), "dev-%03u", static_cast<unsigned>(i));
            std::snprintf(ip, sizeof(ip), "10.0.%u.%u", static_cast<unsigned>((i / 200u) + 1u),
                          static_cast<unsigned>((i % 200u) + 1u));
            const ash_acc_device_input_t di = make_dev(id, id, "100000001", "windows");
            ash_acc_auth_result_t ai{};
            ASSERT_EQ(ash_account_login(svc, ip, "manydevs@example.com", ver,
                                        &di, true, &ai, &detail),
                      ASH_ACC_OK) << "device " << i;
            if (i == 269u) last_tok = ai.access_token;
        }

        std::vector<ash_acc_device_info_t> list(300u);
        size_t cnt = 0u;
        ASSERT_EQ(ash_account_list_devices(svc, auth0.access_token, list.data(), list.size(), &cnt, &detail),
                  ASH_ACC_OK);
        EXPECT_EQ(cnt, 270u);
        ASSERT_EQ(ash_account_authenticate(svc, last_tok.c_str(), nullptr, nullptr, &detail), ASH_ACC_OK);
        ash_account_destroy(svc);
    }

    /* Reload from ASHS shard and confirm >255 devices survived uint32_t active_slots serialization */
    {
        ash_account_svc_t *svc2 = ash_account_create(&cfg);
        ASSERT_NE(svc2, nullptr);
        std::vector<ash_acc_device_info_t> list(300u);
        size_t cnt = 0u;
        ASSERT_EQ(ash_account_list_devices(svc2, auth0.access_token, list.data(), list.size(), &cnt, &detail),
                  ASH_ACC_OK);
        EXPECT_EQ(cnt, 270u);
        ash_account_destroy(svc2);
    }

    remove_db_store(db_file);
}

TEST(AccountScalability, IncrementalDirtyShardWritesLeaveOtherShardsUntouched) {
    namespace fs = std::filesystem;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_accounts_inc_shards.db";
    remove_db_store(db_file);

    TestClockAndOtp clock;
    const std::string db_str = db_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.pbkdf2_iters           = 100u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    auto fnv_shard = [](const std::string &e) -> uint8_t {
        uint32_t h = 2166136261u;
        for (char ch : e) {
            h ^= static_cast<uint8_t>(ch);
            h *= 16777619u;
        }
        return static_cast<uint8_t>(h & 0xFFu);
    };

    const std::string emailA = "alpha@example.com";
    const uint8_t shardA = fnv_shard(emailA);
    std::string emailB;
    uint8_t shardB = shardA;
    for (int i = 0; i < 500; ++i) {
        std::string cand = "beta" + std::to_string(i) + "@example.com";
        if (fnv_shard(cand) != shardA) {
            emailB = cand;
            shardB = fnv_shard(cand);
            break;
        }
    }
    ASSERT_NE(shardA, shardB);

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x41u, sizeof(ver));
    ash_acc_auth_result_t authA{}, authB{};

    ash_account_svc_t *svc = ash_account_create(&cfg);
    ASSERT_NE(svc, nullptr);
    ASSERT_EQ(register_account(svc, clock, "198.51.100.10", emailA.c_str(), ver,
                               make_dev("dA", "A", "111", "linux"), &authA),
              ASH_ACC_OK);
    ASSERT_EQ(register_account(svc, clock, "198.51.100.11", emailB.c_str(), ver,
                               make_dev("dB", "B", "222", "linux"), &authB),
              ASH_ACC_OK);

    char nameA[32]{}, nameB[32]{};
    std::snprintf(nameA, sizeof(nameA), "shard_%02x.dat", shardA);
    std::snprintf(nameB, sizeof(nameB), "shard_%02x.dat", shardB);
    const fs::path pathA = shards_dir_for(db_file) / nameA;
    const fs::path pathB = shards_dir_for(db_file) / nameB;
    const fs::path man_path = shards_dir_for(db_file) / "manifest.bin";
    const fs::path glob_path = shards_dir_for(db_file) / "global.dat";
    ASSERT_TRUE(fs::exists(pathA));
    ASSERT_TRUE(fs::exists(pathB));

    const auto mtimeB_before = fs::last_write_time(pathB);
    const auto mtimeM_before = fs::last_write_time(man_path);
    const auto mtimeG_before = fs::last_write_time(glob_path);
    const auto bytesA_before = read_file_bytes(pathA);
    const auto bytesB_before = read_file_bytes(pathB);

    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    /* Mutate ONLY account A -> ONLY shardA is rewritten; shardB, manifest, global stay untouched */
    const auto ct = make_bytes(128u, 0x7Eu);
    ASSERT_EQ(ash_account_sync_seed_cfg(svc, authA.access_token, false, ct.data(),
                                        static_cast<uint32_t>(ct.size()), nullptr),
              ASH_ACC_OK);
    ASSERT_TRUE(ash_account_flush(svc));

    EXPECT_NE(read_file_bytes(pathA), bytesA_before);
    EXPECT_EQ(read_file_bytes(pathB), bytesB_before);
    EXPECT_EQ(fs::last_write_time(pathB), mtimeB_before);
    EXPECT_EQ(fs::last_write_time(man_path), mtimeM_before);
    EXPECT_EQ(fs::last_write_time(glob_path), mtimeG_before);

    ash_account_destroy(svc);
    remove_db_store(db_file);
}

TEST(AccountScalability, LegacyAshaFileAutoMigratesToShardedStoreAndExceeds256MiB) {
    namespace fs = std::filesystem;

    /* 1. Build a minimal valid ASHA v3 snapshot on disk and verify auto-migration */
    const fs::path leg_file = fs::temp_directory_path() / "ash_gtest_accounts_legacy_asha.db";
    remove_db_store(leg_file);

    std::vector<uint8_t> bin;
    auto put_u8 = [&](uint8_t v) { bin.push_back(v); };
    auto put_u16 = [&](uint16_t v) {
        uint8_t t[2]; ash_put_be16(t, v);
        bin.insert(bin.end(), t, t + 2);
    };
    auto put_u32 = [&](uint32_t v) {
        uint8_t t[4]; ash_put_be32(t, v);
        bin.insert(bin.end(), t, t + 4);
    };
    auto put_u64 = [&](uint64_t v) {
        uint8_t t[8]; ash_put_be64(t, v);
        bin.insert(bin.end(), t, t + 8);
    };
    auto put_bytes = [&](const void *p, size_t n) {
        const auto *b = static_cast<const uint8_t *>(p);
        bin.insert(bin.end(), b, b + n);
    };
    auto put_str8 = [&](const std::string &s) {
        put_u8(static_cast<uint8_t>(s.size()));
        put_bytes(s.data(), s.size());
    };
    auto put_str16 = [&](const std::string &s) {
        put_u16(static_cast<uint16_t>(s.size()));
        put_bytes(s.data(), s.size());
    };

    const uint8_t pre_sec[16] = { 1, 2, 3, 4 };
    const uint8_t otp_sec[16] = { 5, 6, 7, 8 };
    const uint8_t acc_id[16] = { 0x10u, 0x20u };
    const ash_acc_kdf_t kdf = make_valid_kdf(0x55u);
    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x77u, sizeof(ver));
    const uint8_t srv_salt[ASH_ACC_SRV_SALT_LEN] = { 0xAAu, 0xBBu };
    uint8_t srv_hash[ASH_SHA256_BYTES]{};
    ash_pbkdf2_hmac_sha256(ver, sizeof(ver), srv_salt, sizeof(srv_salt), 100u, srv_hash, sizeof(srv_hash));
    const uint8_t env[16] = { 0x33u, 0x44u };

    bin.push_back('A'); bin.push_back('S'); bin.push_back('H'); bin.push_back('A');
    put_u32(3u); /* ASHA_VERSION = 3 */
    put_bytes(pre_sec, 16u);
    put_bytes(otp_sec, 16u);
    put_u32(1u); /* account_count */

    put_bytes(acc_id, 16u);
    put_str16("legacy@example.com");
    put_u64(1700000000000ULL);
    put_u8(kdf.alg);
    put_bytes(kdf.salt, 16u);
    put_u32(kdf.m_kib);
    put_u32(kdf.t);
    put_u32(kdf.p);
    put_bytes(srv_salt, 16u);
    put_bytes(srv_hash, 32u);
    put_u32(1u);
    put_u16(sizeof(env));
    put_bytes(env, sizeof(env));
    put_u8(0u); put_u32(0u); put_u8(0u);
    const uint8_t zeros32[32]{};
    put_bytes(zeros32, 16u); put_u32(0u); put_u32(0u); put_u32(0u);
    put_bytes(zeros32, 32u); put_u16(0u); put_u16(0u);
    put_u8(0u); /* active_slots = 0 */
    put_u64(0ULL); put_u64(0ULL); put_u32(0u); /* devs */
    put_u8(1u); /* cfg_basic.present = 1 */
    put_u32(1u); put_u64(7ULL); put_u16(1u); put_u64(1700000000000ULL);
    put_str8("legacy-dev"); put_str8("mut-leg");
    const uint8_t cfg_ct[8] = { 0xDEu, 0xADu, 0xBEu, 0xEFu };
    put_u32(sizeof(cfg_ct)); put_bytes(cfg_ct, sizeof(cfg_ct));
    put_u8(0u); /* cfg_advanced.present = 0 */
    put_u64(0ULL); put_u64(0ULL); put_u32(0u); /* sec_items */

    uint8_t tail[ASH_SHA256_BYTES]{};
    ash_sha256(bin.data(), bin.size(), tail);
    put_bytes(tail, sizeof(tail));

    {
        std::ofstream ofs(leg_file, std::ios::binary);
        ASSERT_TRUE(ofs.is_open());
        ofs.write(reinterpret_cast<const char *>(bin.data()), static_cast<std::streamsize>(bin.size()));
    }

    TestClockAndOtp clock;
    const std::string leg_str = leg_file.string();
    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = leg_str.c_str();
    cfg.pbkdf2_iters           = 100u;
    cfg.allow_otp_without_smtp = true;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.user_ctx               = &clock;

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        EXPECT_TRUE(fs::exists(shards_dir_for(leg_file) / "manifest.bin"));
        EXPECT_TRUE(fs::exists(shards_dir_for(leg_file) / "global.dat"));
        EXPECT_FALSE(find_first_shard_file(leg_file).empty());

        ash_acc_auth_result_t auth{};
        ash_acc_err_detail_t detail{};
        const ash_acc_device_input_t d_mig = make_dev("d-mig", "Migrated", "123", "linux");
        ASSERT_EQ(ash_account_login(svc, "198.51.100.1", "legacy@example.com", ver,
                                    &d_mig, true, &auth, &detail),
                  ASH_ACC_OK);
        ash_sync_cfg_view_t *view = new ash_sync_cfg_view_t{};
        ASSERT_EQ(ash_account_get_settings(svc, auth.access_token, false, view, &detail), ASH_ACC_OK);
        EXPECT_EQ(view->version, 7ULL);
        EXPECT_EQ(view->ct_len, sizeof(cfg_ct));
        EXPECT_EQ(std::memcmp(view->ct, cfg_ct, sizeof(cfg_ct)), 0);
        delete view;
        ash_account_destroy(svc);
    }

    /* Delete legacy file and verify migrated .shards/ loads cleanly on its own */
    std::error_code ec;
    {
        /* Interrupted prior migration (partial .shards/ missing manifest.bin while legacy ASHA file remains intact)
         * MUST re-migrate 100% of accounts instead of treating missing shards as empty */
        const fs::path partial_dir = shards_dir_for(leg_file);
        fs::remove(partial_dir / "manifest.bin", ec);
        const fs::path first_sh = find_first_shard_file(leg_file);
        ASSERT_FALSE(first_sh.empty());
        fs::remove(first_sh, ec);

        ash_account_svc_t *svc_remig = ash_account_create(&cfg);
        ASSERT_NE(svc_remig, nullptr);
        EXPECT_TRUE(fs::exists(partial_dir / "manifest.bin"));
        ash_acc_kdf_t got_kdf{};
        ash_acc_err_detail_t detail{};
        ASSERT_EQ(ash_account_prelogin(svc_remig, "legacy@example.com", &got_kdf, &detail), ASH_ACC_OK);
        EXPECT_EQ(std::memcmp(got_kdf.salt, kdf.salt, ASH_ACC_KDF_SALT_LEN), 0);
        ash_account_destroy(svc_remig);
    }
    fs::remove(leg_file, ec);
    {
        ash_account_svc_t *svc2 = ash_account_create(&cfg);
        ASSERT_NE(svc2, nullptr);
        ash_acc_kdf_t got_kdf{};
        ash_acc_err_detail_t detail{};
        ASSERT_EQ(ash_account_prelogin(svc2, "legacy@example.com", &got_kdf, &detail), ASH_ACC_OK);
        EXPECT_EQ(std::memcmp(got_kdf.salt, kdf.salt, ASH_ACC_KDF_SALT_LEN), 0);
        ash_account_destroy(svc2);

        /* Missing manifest.bin when legacy ASHA file is gone (orphaned global.dat/shards) MUST fail closed */
        fs::remove(shards_dir_for(leg_file) / "manifest.bin", ec);
        EXPECT_EQ(ash_account_create(&cfg), nullptr);
    }
    remove_db_store(leg_file);

    /* 2. Exceed the old 256 MiB ASHA_MAX_DB_BYTES cap across sharded storage with max_db_bytes == 0 */
    const fs::path big_file = fs::temp_directory_path() / "ash_gtest_accounts_over_256mib.db";
    remove_db_store(big_file);
    const std::string big_str = big_file.string();
    cfg.db_path      = big_str.c_str();
    cfg.pbkdf2_iters = 10u;

    const std::vector<uint8_t> big_cfg_ct(ASH_SYNC_CFG_CT_MAX, 0xA5u);
    const std::vector<uint8_t> big_dev_ct(ASH_SYNC_DEV_CT_MAX, 0x5Au);

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);

        /* 260 accounts * (~64 KiB settings + 250 * 4 KiB dev items = ~1.06 MiB) > 268 MiB */
        for (uint32_t u = 0u; u < 260u; ++u) {
            char email[64]{}, ip[32]{};
            std::snprintf(email, sizeof(email), "big%u@example.com", static_cast<unsigned>(u));
            std::snprintf(ip, sizeof(ip), "10.99.%u.%u", static_cast<unsigned>((u / 200u) + 1u),
                          static_cast<unsigned>((u % 200u) + 1u));
            ash_acc_auth_result_t auth{};
            ASSERT_EQ(register_account(svc, clock, ip, email, ver,
                                       make_dev("d-big", "Big", "123", "linux"), &auth),
                      ASH_ACC_OK);
            ASSERT_EQ(ash_account_sync_seed_cfg(svc, auth.access_token, false, big_cfg_ct.data(),
                                                static_cast<uint32_t>(big_cfg_ct.size()), nullptr),
                      ASH_ACC_OK);
            ASSERT_EQ(ash_account_sync_seed_cfg(svc, auth.access_token, true, big_cfg_ct.data(),
                                                static_cast<uint32_t>(big_cfg_ct.size()), nullptr),
                      ASH_ACC_OK);
            for (uint32_t k = 0u; k < 250u; ++k) {
                uint8_t rec[16]{};
                ash_put_be32(rec, k + 1u);
                ASSERT_EQ(ash_account_sync_seed_dev(svc, auth.access_token, rec, big_dev_ct.data(),
                                                    static_cast<uint16_t>(big_dev_ct.size()), nullptr, nullptr),
                          ASH_ACC_OK);
            }
        }
        ASSERT_TRUE(ash_account_flush(svc));
        const uint64_t disk_total = total_db_disk_bytes(big_file);
        EXPECT_GT(disk_total, 256ULL * 1024ULL * 1024ULL);
        EXPECT_EQ(db_metrics(svc).bytes, disk_total);
        EXPECT_EQ(db_metrics(svc).failures, 0u);
        ash_account_destroy(svc);
    }

    {
        ash_account_svc_t *svc2 = ash_account_create(&cfg);
        ASSERT_NE(svc2, nullptr);
        EXPECT_GT(db_metrics(svc2).bytes, 256ULL * 1024ULL * 1024ULL);
        ash_acc_auth_result_t auth{};
        ash_acc_err_detail_t detail{};
        const ash_acc_device_input_t d_big2 = make_dev("d-big2", "Big2", "123", "linux");
        EXPECT_EQ(ash_account_login(svc2, "198.51.100.88", "big259@example.com", ver,
                                    &d_big2, true, &auth, &detail),
                  ASH_ACC_OK);
        ash_account_destroy(svc2);
    }

    remove_db_store(big_file);
}

TEST(AccountScalability, ConcurrentSameShardMutationsDuringFlushNeverLoseLatestWrite) {
    namespace fs = std::filesystem;
    TestClockAndOtp clk;
    const fs::path db_file = fs::temp_directory_path() / "ash_gtest_acc_concurrent_shard.db";
    remove_db_store(db_file);
    const std::string db_str = db_file.string();

    ash_account_cfg_t cfg{};
    ash_account_cfg_defaults(&cfg);
    cfg.db_path                = db_str.c_str();
    cfg.pbkdf2_iters           = 1000u;
    cfg.allow_otp_without_smtp = true;
    cfg.now_ms_fn              = test_now_ms_cb;
    cfg.on_otp_issued          = test_otp_issued_cb;
    cfg.user_ctx               = &clk;

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    std::memset(ver, 0x55u, sizeof(ver));
    ash_acc_auth_result_t auth{};
    constexpr uint32_t kTotalUpdates = 240u;

    {
        ash_account_svc_t *svc = ash_account_create(&cfg);
        ASSERT_NE(svc, nullptr);
        ASSERT_EQ(register_account(svc, clk, "10.66.1.1", "race-shard@example.com", ver,
                                   make_dev("d-race", "RaceBox", "123", "win"), &auth),
                  ASH_ACC_OK);

        std::atomic<bool> stop_flusher{ false };
        std::thread flusher([&]() {
            while (!stop_flusher.load(std::memory_order_relaxed)) {
                (void)ash_account_flush(svc);
            }
        });

        const std::vector<uint8_t> payload(256u, 0x7Eu);
        uint64_t expected_ver = 0ULL;
        for (uint32_t i = 0u; i < kTotalUpdates; ++i) {
            uint8_t rec_id[16]{};
            ash_put_be32(rec_id, 1u);
            char mut_id[32]{};
            std::snprintf(mut_id, sizeof(mut_id), "mut-%u", static_cast<unsigned>(i + 1u));
            ash_sync_dev_put_result_t put_res{};
            ash_acc_err_detail_t detail{};
            ASSERT_EQ(ash_account_put_device(svc, auth.access_token, rec_id, expected_ver, false,
                                             1000ULL + i, mut_id, 1u, false,
                                             payload.data(), static_cast<uint16_t>(payload.size()),
                                             &put_res, &detail),
                      ASH_ACC_OK);
            ASSERT_EQ(put_res.conflict_kind, ASH_SYNC_CONFLICT_NONE);
            expected_ver = put_res.version;
        }
        EXPECT_EQ(expected_ver, static_cast<uint64_t>(kTotalUpdates));

        stop_flusher.store(true, std::memory_order_relaxed);
        flusher.join();
        /* Destroy flushes remaining sync_dirty/soft_dirty shards; must NOT have lost shard dirty bit during concurrent flush */
        ash_account_destroy(svc);
    }

    {
        ash_account_svc_t *svc2 = ash_account_create(&cfg);
        ASSERT_NE(svc2, nullptr);
        ash_sync_dev_view_t items[8]{};
        size_t out_cnt = 0u;
        uint64_t server_seq = 0ULL;
        bool has_more = false;
        ash_acc_err_detail_t detail{};
        ASSERT_EQ(ash_account_pull_devices(svc2, auth.access_token, 0ULL, 8u, nullptr, nullptr, nullptr,
                                           &server_seq, nullptr, &has_more, items, 8u, &out_cnt, &detail),
                  ASH_ACC_OK);
        ASSERT_EQ(out_cnt, 1u);
        EXPECT_EQ(items[0].version, static_cast<uint64_t>(kTotalUpdates));
        EXPECT_EQ(server_seq, static_cast<uint64_t>(kTotalUpdates));
        ash_account_destroy(svc2);
    }

    remove_db_store(db_file);
}
