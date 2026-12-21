#include <gtest/gtest.h>

#include "ash_common.h"
#include "ash_crypto.h"
#include "ash_wire.h"

#include <cstring>
#include <string>
#include <vector>

TEST(CryptoPrimitives, SipHash24OfficialVector) {
    /* Official SipHash-2-4 paper vector (Aumasson & Bernstein) for 15-byte input 00..0e
     * with key 00..0f => 0xa129ca6149be45e5 */
    uint8_t key[16];
    uint8_t msg[15];
    for (uint8_t i = 0u; i < 16u; ++i) key[i] = i;
    for (uint8_t i = 0u; i < 15u; ++i) msg[i] = i;

    uint64_t h = ash_siphash24(key, msg, sizeof(msg));
    EXPECT_EQ(h, 0xa129ca6149be45e5ULL);
}

TEST(CryptoPrimitives, HmacSha256Rfc4231TestCase2) {
    /* RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?" */
    const char *key  = "Jefe";
    const char *data = "what do ya want for nothing?";
    uint8_t mac[ASH_SHA256_BYTES];
    ash_hmac_sha256(key, std::strlen(key), data, std::strlen(data), mac);

    char hex[65];
    ash_hex_encode(mac, sizeof(mac), hex);
    EXPECT_STREQ(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

TEST(CryptoPrimitives, Ed25519Rfc8032OfficialVectorsAndNonMalleability) {
    /* RFC 8032 §7.1 TEST 1 (empty message) */
    uint8_t seed1[32], exp_pub1[32], exp_sig1[64];
    ASSERT_TRUE(ash_hex_decode(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed1, 32u));
    ASSERT_TRUE(ash_hex_decode(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", exp_pub1, 32u));
    ASSERT_TRUE(ash_hex_decode(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", exp_sig1, 64u));

    uint8_t pub1[32], sec1[64], sig1[64];
    ash_ed25519_keypair(seed1, pub1, sec1);
    EXPECT_EQ(std::memcmp(pub1, exp_pub1, 32u), 0);

    ash_ed25519_sign(sec1, nullptr, 0u, sig1);
    EXPECT_EQ(std::memcmp(sig1, exp_sig1, 64u), 0);
    EXPECT_TRUE(ash_ed25519_verify(pub1, nullptr, 0u, sig1));

    /* RFC 8032 §7.1 TEST 2 (1-byte message 0x72) */
    uint8_t seed2[32], exp_pub2[32], exp_sig2[64];
    ASSERT_TRUE(ash_hex_decode(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", seed2, 32u));
    ASSERT_TRUE(ash_hex_decode(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", exp_pub2, 32u));
    ASSERT_TRUE(ash_hex_decode(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", exp_sig2, 64u));

    uint8_t pub2[32], sec2[64], sig2[64];
    const uint8_t msg2[1] = { 0x72u };
    ash_ed25519_keypair(seed2, pub2, sec2);
    EXPECT_EQ(std::memcmp(pub2, exp_pub2, 32u), 0);
    ash_ed25519_sign(sec2, msg2, 1u, sig2);
    EXPECT_EQ(std::memcmp(sig2, exp_sig2, 64u), 0);
    EXPECT_TRUE(ash_ed25519_verify(pub2, msg2, 1u, sig2));

    /* Bit flip must fail verification */
    uint8_t bad_sig[64];
    std::memcpy(bad_sig, sig2, 64u);
    bad_sig[10] ^= 0x01u;
    EXPECT_FALSE(ash_ed25519_verify(pub2, msg2, 1u, bad_sig));

    /* Non-canonical scalar S >= L must fail verification */
    std::memcpy(bad_sig, sig2, 64u);
    std::memset(bad_sig + 32u, 0xFF, 32u);
    EXPECT_FALSE(ash_ed25519_verify(pub2, msg2, 1u, bad_sig));

    /* Non-canonical public key y >= 2^255 - 19 (0x7FFF...FFFE) must fail */
    uint8_t bad_pub[32];
    std::memset(bad_pub, 0xFF, 32u);
    bad_pub[31] = 0x7Fu;
    bad_pub[0]  = 0xEEu; /* 2^255 - 18 > p */
    EXPECT_FALSE(ash_ed25519_verify(bad_pub, msg2, 1u, sig2));
}

TEST(WireCodec, V1BackwardCompatibilityAndRelayFraming) {
    ash_rdv1_msg_t reg;
    std::memset(&reg, 0, sizeof(reg));
    reg.type = ASH_RDV1_REG;
    std::strcpy(reg.name, "studio-pc-01");
    reg.ncand = 2u;
    ASSERT_TRUE(ash_ep_parse("192.168.1.50:44100", 0u, &reg.cand[0]));
    ASSERT_TRUE(ash_ep_parse("[fe80::1234]:44100", 0u, &reg.cand[1]));
    reg.host_flags     = ASH_HF_DTLS_READY | ASH_HF_CAP_OK;
    reg.relay_max_kbps = 8000u;

    uint8_t wire[512];
    size_t n = ash_rdv1_build(wire, sizeof(wire), &reg);
    ASSERT_GT(n, 0u);
    EXPECT_EQ(wire[0], ASH_SIG_MAGIC);
    EXPECT_EQ(wire[1], ASH_RDV1_REG);

    ash_rdv1_msg_t parsed;
    ASSERT_TRUE(ash_rdv1_parse(wire, n, &parsed));
    EXPECT_EQ(parsed.type, ASH_RDV1_REG);
    EXPECT_STREQ(parsed.name, "studio-pc-01");
    EXPECT_EQ(parsed.ncand, 2u);
    EXPECT_TRUE(ash_ep_eq(&parsed.cand[0], &reg.cand[0]));
    EXPECT_TRUE(ash_ep_eq(&parsed.cand[1], &reg.cand[1]));
    EXPECT_EQ(parsed.host_flags, reg.host_flags);
    EXPECT_EQ(parsed.relay_max_kbps, 8000u);

    /* Relay wrap/unwrap */
    const uint8_t dtls_rec[12] = { 0x17, 0xFE, 0xFD, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    uint8_t rbuf[64];
    size_t rn = ash_relay_wrap(rbuf, sizeof(rbuf), 0x11223344u, 0x55667788u, dtls_rec, sizeof(dtls_rec));
    ASSERT_EQ(rn, ASH_RELAY_HDR_BYTES + sizeof(dtls_rec));

    uint32_t sess = 0u, tok = 0u;
    size_t pl = ash_relay_unwrap(rbuf, rn, &sess, &tok);
    EXPECT_EQ(pl, sizeof(dtls_rec));
    EXPECT_EQ(sess, 0x11223344u);
    EXPECT_EQ(tok, 0x55667788u);
    EXPECT_EQ(std::memcmp(rbuf + ASH_RELAY_HDR_BYTES, dtls_rec, sizeof(dtls_rec)), 0);
}

/* Presence (AshDesk M1): the shortest request is 8 B; both replies must be shorter so the server cannot amplify. */
TEST(WireCodec, V1PresenceRepliesAreShorterThanAnyRequest) {
    ash_rdv1_msg_t q;
    std::memset(&q, 0, sizeof(q));
    q.type = ASH_RDV1_PRESENCE;
    q.req  = 0x0A0B0C0Du;
    std::strcpy(q.name, "x");
    uint8_t wire[64];
    size_t n = ash_rdv1_build(wire, sizeof(wire), &q);
    ASSERT_EQ(n, 8u);
    ash_rdv1_msg_t parsed;
    ASSERT_TRUE(ash_rdv1_parse(wire, n, &parsed));
    EXPECT_EQ(parsed.type, ASH_RDV1_PRESENCE);
    EXPECT_EQ(parsed.req, q.req);
    EXPECT_STREQ(parsed.name, "x");
    EXPECT_FALSE(ash_rdv1_parse(wire, n - 1u, &parsed));
    q.name[0] = '\0';
    EXPECT_EQ(ash_rdv1_build(wire, sizeof(wire), &q), 0u);

    ash_rdv1_msg_t ok;
    std::memset(&ok, 0, sizeof(ok));
    ok.type       = ASH_RDV1_PRESENCE_OK;
    ok.req        = 9u;
    ok.host_flags = ASH_HF_BUSY | ASH_HF_ATTENDED;
    n = ash_rdv1_build(wire, sizeof(wire), &ok);
    ASSERT_EQ(n, 7u);
    EXPECT_EQ(wire[6], ASH_HF_BUSY | ASH_HF_ATTENDED);
    ASSERT_TRUE(ash_rdv1_parse(wire, n, &parsed));
    EXPECT_EQ(parsed.type, ASH_RDV1_PRESENCE_OK);
    EXPECT_EQ(parsed.host_flags, ok.host_flags);
    EXPECT_EQ(parsed.relay_max_kbps, 0u);
    EXPECT_FALSE(ash_rdv1_parse(wire, n - 1u, &parsed));   /* flags byte missing */
    EXPECT_FALSE(ash_rdv1_parse(wire, n + 1u, &parsed));   /* trailing byte */
    ok.host_flags = 0u;
    EXPECT_EQ(ash_rdv1_build(wire, sizeof(wire), &ok), 7u);  /* flags is a body byte even when zero */
    wire[7] = ASH_EXT_MAGIC;                                 /* the 6 B extension is not accepted here */
    std::memset(wire + 8, 0, 5);
    EXPECT_FALSE(ash_rdv1_parse(wire, 13u, &parsed));

    ash_rdv1_msg_t nf;
    std::memset(&nf, 0, sizeof(nf));
    nf.type = ASH_RDV1_NOTFOUND;
    nf.req  = 9u;
    EXPECT_EQ(ash_rdv1_build(wire, sizeof(wire), &nf), 6u);
}

/* Golden bytes printed by AshDesk's own rdv_build (proto/common/adp_rdv.c) for the same three messages */
TEST(WireCodec, V1NatMessagesMatchAshDeskByteForByte) {
    const uint8_t ashdesk_test[] = { 0x53, 0x07, 0x00, 0x00, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    const uint8_t ashdesk_ok[]   = { 0x53, 0x08, 0x00, 0x00, 0x00, 0x01, 0x01, 0x04, 0xCB, 0x00, 0x71, 0x07, 0x9C, 0x41 };
    const uint8_t ashdesk_peer[] = { 0x53, 0x09, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x02, 0x04, 0xC6,
                                     0x33, 0x64, 0x09, 0xC3, 0x50, 0x04, 0xC6, 0x33, 0x64, 0x09, 0xC3, 0x54 };
    uint8_t wire[64];
    ash_rdv1_msg_t m;

    ASSERT_TRUE(ash_rdv1_parse(ashdesk_test, sizeof(ashdesk_test), &m));
    EXPECT_EQ(m.type, ASH_RDV1_NAT_TEST);
    EXPECT_EQ(m.req, 2u);
    EXPECT_EQ(m.sess, 0x11223344u);
    EXPECT_EQ(m.tok, 0x55667788u);
    EXPECT_FALSE(ash_rdv1_parse(ashdesk_test, sizeof(ashdesk_test) - 1u, &m));  /* token cut short */

    std::memset(&m, 0, sizeof(m));
    m.type  = ASH_RDV1_NAT_OK;
    m.req   = 1u;
    m.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("203.0.113.7:40001", 0u, &m.cand[0]));
    size_t n = ash_rdv1_build(wire, sizeof(wire), &m);
    ASSERT_EQ(n, sizeof(ashdesk_ok));
    EXPECT_EQ(std::memcmp(wire, ashdesk_ok, n), 0);

    std::memset(&m, 0, sizeof(m));
    m.type  = ASH_RDV1_NAT_PEER;
    m.sess  = 0x11223344u;
    m.ncand = 2u;
    ASSERT_TRUE(ash_ep_parse("198.51.100.9:50000", 0u, &m.cand[0]));
    ASSERT_TRUE(ash_ep_parse("198.51.100.9:50004", 0u, &m.cand[1]));
    n = ash_rdv1_build(wire, sizeof(wire), &m);
    ASSERT_EQ(n, sizeof(ashdesk_peer));
    EXPECT_EQ(std::memcmp(wire, ashdesk_peer, n), 0);

    ash_rdv1_msg_t back;
    ASSERT_TRUE(ash_rdv1_parse(ashdesk_peer, sizeof(ashdesk_peer), &back));
    EXPECT_EQ(back.ncand, 2u);
    EXPECT_EQ(back.cand[1].port, 50004u);
    uint8_t three[sizeof(ashdesk_peer)];
    std::memcpy(three, ashdesk_peer, sizeof(three));
    three[10] = 3u;                                                       /* says 3 candidates, carries 2 */
    EXPECT_FALSE(ash_rdv1_parse(three, sizeof(three), &back));
    uint8_t junk[sizeof(ashdesk_ok) + 1u];
    std::memcpy(junk, ashdesk_ok, sizeof(ashdesk_ok));
    junk[sizeof(ashdesk_ok)] = 0x00u;                                     /* trailing byte */
    EXPECT_FALSE(ash_rdv1_parse(junk, sizeof(junk), &back));
}

/* AshDesk number ownership (docs/号码连接设计.md §4.2): REG proof extension, REG_CHAL, REG_TAKEN. The signature vector is
 * the one in AshDesk's tests/test_proto.c (OpenSSL) and tools/rdv_probe.py (RFC 8032 reference code): three independent
 * implementations must agree on the signed message byte for byte. */
TEST(WireCodec, V1NumberOwnershipProofChallengeAndTaken) {
    EXPECT_EQ(ash_rdv1_number_value("123456789"), 123456789u);
    EXPECT_EQ(ash_rdv1_number_value("999999999"), 999999999u);
    for (const char *not_a_number : { "023456789", "12345678", "1234567890", "12345678a", "office-pc", "" }) {
        EXPECT_EQ(ash_rdv1_number_value(not_a_number), 0u) << not_a_number;
    }

    ash_rdv1_msg_t reg, got;
    std::memset(&reg, 0, sizeof(reg));
    reg.type  = ASH_RDV1_REG;
    reg.ncand = 1u;
    std::strcpy(reg.name, "123456789");
    ASSERT_TRUE(ash_ep_parse("10.0.0.2:44100", 0u, &reg.cand[0]));
    uint8_t buf[512];
    const size_t plain = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_EQ(plain, 2u + 1u + 9u + 1u + 7u);  /* Without a proof the REG is the legacy one, byte for byte */
    ASSERT_TRUE(ash_rdv1_parse(buf, plain, &got));
    EXPECT_EQ(got.has_own, 0u);

    /* RFC 8032 §7.1 TEST 1 key; nonce 01..08; name 123456789 */
    const uint8_t seed[32] = { 0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
                               0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60 };
    const uint8_t nonce[ASH_OWN_NONCE_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    const uint8_t expected_sig[ASH_ED25519_SIG_LEN] = {
        0xb2, 0x6c, 0x12, 0x2b, 0x26, 0x8b, 0x37, 0x3f, 0xc5, 0xde, 0xb2, 0x71, 0x10, 0xd9, 0xcc, 0xb2,
        0x91, 0xc5, 0x37, 0xc7, 0x28, 0xbd, 0xa4, 0x7a, 0x2b, 0xc4, 0x07, 0x51, 0xad, 0x7a, 0x51, 0x9c,
        0xcf, 0x95, 0x5e, 0xad, 0x56, 0x5c, 0x5d, 0x73, 0xfa, 0xf1, 0x46, 0x9d, 0x23, 0xd9, 0x7a, 0xa6,
        0xb8, 0x47, 0xe9, 0x7d, 0x1a, 0xad, 0x6f, 0xb7, 0x04, 0xb7, 0x9f, 0x7a, 0xc8, 0x7f, 0x9c, 0x00 };
    uint8_t pub[ASH_ED25519_PUB_LEN], sec[ASH_ED25519_SEC_LEN];
    ash_ed25519_keypair(seed, pub, sec);
    ASSERT_TRUE(ash_rdv1_own_sign(&reg, nonce, pub, sec));
    EXPECT_EQ(std::memcmp(reg.own_sig, expected_sig, sizeof(expected_sig)), 0);
    EXPECT_TRUE(ash_rdv1_own_verify(&reg));

    const size_t n = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_EQ(n, plain + ASH_OWN_EXT_BYTES);
    EXPECT_EQ(buf[plain], ASH_OWN_EXT);
    ASSERT_TRUE(ash_rdv1_parse(buf, n, &got));
    EXPECT_EQ(got.has_own, 1u);
    EXPECT_EQ(std::memcmp(got.own_pub, pub, sizeof(pub)), 0);
    EXPECT_EQ(std::memcmp(got.own_nonce, nonce, sizeof(nonce)), 0);
    EXPECT_EQ(std::memcmp(got.own_sig, expected_sig, sizeof(expected_sig)), 0);
    EXPECT_TRUE(ash_rdv1_own_verify(&got));
    EXPECT_FALSE(ash_rdv1_parse(buf, n - 1u, &got));  /* Truncated proof */
    buf[n] = 0u;
    EXPECT_FALSE(ash_rdv1_parse(buf, n + 1u, &got));  /* Trailing byte */
    buf[plain] = 0xE3u;
    EXPECT_FALSE(ash_rdv1_parse(buf, n, &got));       /* Unknown extension marker */

    /* The proof covers nonce and name, and belongs to one key */
    ash_rdv1_msg_t bad = reg;
    bad.name[8] = '0';
    EXPECT_FALSE(ash_rdv1_own_verify(&bad));
    bad = reg;
    bad.own_nonce[7] ^= 1u;
    EXPECT_FALSE(ash_rdv1_own_verify(&bad));
    bad = reg;
    bad.own_sig[10] ^= 1u;
    EXPECT_FALSE(ash_rdv1_own_verify(&bad));
    bad = reg;
    bad.own_pub[0] ^= 1u;
    EXPECT_FALSE(ash_rdv1_own_verify(&bad));
    bad = reg;
    bad.has_own = 0u;
    EXPECT_FALSE(ash_rdv1_own_verify(&bad));
    bad = reg;
    bad.name[0] = '\0';
    EXPECT_FALSE(ash_rdv1_own_sign(&bad, nonce, pub, sec));

    /* Both extensions: host flags first (0x10 is AshDesk's "accepts connection passwords"), then the proof */
    reg.host_flags = ASH_HF_DTLS_READY | ASH_HF_PASSWORD;
    const size_t both = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_EQ(both, plain + 6u + ASH_OWN_EXT_BYTES);
    EXPECT_EQ(buf[plain], ASH_EXT_MAGIC);
    EXPECT_EQ(buf[plain + 6u], ASH_OWN_EXT);
    ASSERT_TRUE(ash_rdv1_parse(buf, both, &got));
    EXPECT_EQ(got.host_flags, ASH_HF_DTLS_READY | ASH_HF_PASSWORD);
    EXPECT_EQ(got.has_own, 1u);

    /* Only REG carries a proof */
    ash_rdv1_msg_t lookup = reg;
    lookup.type       = ASH_RDV1_LOOKUP;
    lookup.host_flags = 0u;
    const size_t ln = ash_rdv1_build(buf, sizeof(buf), &lookup);
    ASSERT_EQ(ln, 2u + 4u + 1u + 9u + 1u + 7u);
    buf[ln] = ASH_OWN_EXT;
    std::memset(buf + ln + 1u, 7, ASH_OWN_EXT_BYTES - 1u);
    EXPECT_FALSE(ash_rdv1_parse(buf, ln + ASH_OWN_EXT_BYTES, &got));

    /* REG_CHAL (10 B) and REG_TAKEN (12 B) are shorter than the shortest REG for a number (13 B): no amplification */
    ash_rdv1_msg_t chal;
    std::memset(&chal, 0, sizeof(chal));
    chal.type = ASH_RDV1_REG_CHAL;
    std::memcpy(chal.own_nonce, nonce, sizeof(nonce));
    const size_t cn = ash_rdv1_build(buf, sizeof(buf), &chal);
    ASSERT_EQ(cn, 10u);
    ASSERT_TRUE(ash_rdv1_parse(buf, cn, &got));
    EXPECT_EQ(got.type, ASH_RDV1_REG_CHAL);
    EXPECT_EQ(std::memcmp(got.own_nonce, nonce, sizeof(nonce)), 0);
    EXPECT_EQ(got.has_own, 0u);
    EXPECT_FALSE(ash_rdv1_parse(buf, cn - 1u, &got));
    buf[cn] = 0u;
    EXPECT_FALSE(ash_rdv1_parse(buf, cn + 1u, &got));

    ash_rdv1_msg_t taken;
    std::memset(&taken, 0, sizeof(taken));
    taken.type = ASH_RDV1_REG_TAKEN;
    std::strcpy(taken.name, "123456789");
    const size_t tn = ash_rdv1_build(buf, sizeof(buf), &taken);
    ASSERT_EQ(tn, 12u);
    ASSERT_TRUE(ash_rdv1_parse(buf, tn, &got));
    EXPECT_EQ(got.type, ASH_RDV1_REG_TAKEN);
    EXPECT_STREQ(got.name, "123456789");
    EXPECT_FALSE(ash_rdv1_parse(buf, tn - 1u, &got));
    taken.name[0] = '\0';
    EXPECT_EQ(ash_rdv1_build(buf, sizeof(buf), &taken), 0u);
}

TEST(WireCodec, V2AuthLicenseTicketAndTcp443Framing) {
    uint8_t lic_sec[32], clus_sec[32];
    std::memset(lic_sec, 0x42, sizeof(lic_sec));
    std::memset(clus_sec, 0x99, sizeof(clus_sec));

    ash_license_claims_t lc;
    lc.tier         = ASH_TIER_VIP;
    lc.pool_id      = 7u;
    lc.max_kbps     = 80000u;
    lc.expire_ms    = 2000000000000ULL;
    lc.subject_hash = ash_device_hash32("vip-workstation");

    uint8_t lic_raw[ASH_LICENSE_BYTES];
    ash_license_sign(lic_sec, &lc, lic_raw);

    ash_license_claims_t lc_out;
    ASSERT_TRUE(ash_license_verify(lic_sec, lic_raw, "vip-workstation", 1900000000000ULL, &lc_out));
    EXPECT_EQ(lc_out.tier, ASH_TIER_VIP);
    EXPECT_EQ(lc_out.pool_id, 7u);
    EXPECT_EQ(lc_out.max_kbps, 80000u);
    /* Wrong device name or expired timestamp must fail */
    EXPECT_FALSE(ash_license_verify(lic_sec, lic_raw, "other-pc", 1900000000000ULL, &lc_out));
    EXPECT_FALSE(ash_license_verify(lic_sec, lic_raw, "vip-workstation", 2100000000000ULL, &lc_out));

    /* v2 Signed Registration */
    uint8_t seed[32], pub[32], sec[64];
    std::memset(seed, 0x11, sizeof(seed));
    ash_ed25519_keypair(seed, pub, sec);

    ash_msg_reg_v2_t r2;
    std::memset(&r2, 0, sizeof(r2));
    r2.nat_type    = ASH_NAT_OPEN_CONE;
    r2.host_flags  = ASH_HF_DTLS_READY | ASH_HF_TCP_PUNCH;
    r2.tcp_port    = 44100u;
    r2.ts_ms       = 1700000000123ULL;
    std::strcpy(r2.name, "vip-workstation");
    r2.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("10.0.0.8:44100", 0u, &r2.cand[0]));
    r2.has_license = true;
    std::memcpy(r2.license, lic_raw, ASH_LICENSE_BYTES);
    ash_reg_v2_sign(&r2, sec);
    ASSERT_TRUE(ash_reg_v2_verify_sig(&r2));

    uint8_t buf[512];
    size_t r2_len = ash_build_reg_v2(buf, sizeof(buf), &r2);
    ASSERT_GT(r2_len, 0u);

    ash_msg_reg_v2_t r2_dec;
    ASSERT_TRUE(ash_parse_reg_v2(buf, r2_len, &r2_dec));
    EXPECT_TRUE(ash_reg_v2_verify_sig(&r2_dec));
    EXPECT_EQ(r2_dec.tcp_port, 44100u);
    EXPECT_TRUE(r2_dec.has_license);

    /* Tamper with host_flags -> Ed25519 verification must fail */
    r2_dec.host_flags ^= 0x04u;
    EXPECT_FALSE(ash_reg_v2_verify_sig(&r2_dec));

    /* TCP 443 Framing: HTTP Upgrade preface + split-stream TLS AppData & RFC 4571 */
    const char *http_upg =
        "GET /ashdesk-relay HTTP/1.1\r\nHost: relay.example.com\r\nUpgrade: ashdesk-relay/1\r\n\r\n";
    uint8_t stream[512];
    size_t slen = std::strlen(http_upg);
    std::memcpy(stream, http_upg, slen);
    size_t f1 = ash_tcp_frame_encode(ASH_TCP_FRAME_RFC4571, buf, r2_len,
                                     stream + slen, sizeof(stream) - slen);
    ASSERT_GT(f1, 0u);
    size_t total = slen + f1;

    ash_tcp_frame_mode_t mode = ASH_TCP_FRAME_UNKNOWN;
    const uint8_t *pl = nullptr;
    size_t pl_len = 0u;
    bool need_101 = false;

    /* Partial HTTP header returns 0 (need more bytes) */
    EXPECT_EQ(ash_tcp_frame_decode(&mode, stream, 12u, &pl, &pl_len, &need_101), 0);
    int c1 = ash_tcp_frame_decode(&mode, stream, total, &pl, &pl_len, &need_101);
    ASSERT_EQ(c1, (int)slen);
    EXPECT_TRUE(need_101);
    EXPECT_EQ(mode, ASH_TCP_FRAME_RFC4571);

    /* Partial payload returns 0 */
    EXPECT_EQ(ash_tcp_frame_decode(&mode, stream + slen, 5u, &pl, &pl_len, &need_101), 0);
    int c2 = ash_tcp_frame_decode(&mode, stream + slen, f1, &pl, &pl_len, &need_101);
    ASSERT_EQ(c2, (int)f1);
    ASSERT_EQ(pl_len, r2_len);
    EXPECT_EQ(std::memcmp(pl, buf, r2_len), 0);

    /* TLS 0x17 0x03 0x03 ApplicationData record mode */
    uint8_t tls_stream[512];
    size_t tf = ash_tcp_frame_encode(ASH_TCP_FRAME_TLS_APP, buf, r2_len, tls_stream, sizeof(tls_stream));
    ASSERT_EQ(tf, 5u + r2_len);
    ash_tcp_frame_mode_t tls_mode = ASH_TCP_FRAME_UNKNOWN;
    int tc = ash_tcp_frame_decode(&tls_mode, tls_stream, tf, &pl, &pl_len, &need_101);
    ASSERT_EQ(tc, (int)tf);
    EXPECT_EQ(tls_mode, ASH_TCP_FRAME_TLS_APP);
    EXPECT_EQ(pl_len, r2_len);
}

TEST(WireCodec, V1WolCapabilityAndMessagesKeepRegUntouchedAndStayAntiAmplificationSafe) {
    /* Verify WoL v1 types sit cleanly at 0x20..0x24 without colliding with v2 types 0x10..0x1E */
    EXPECT_EQ((uint8_t)ASH_RDV1_WOL_REG,    0x20u);
    EXPECT_EQ((uint8_t)ASH_RDV1_WOL_REG_OK, 0x21u);
    EXPECT_EQ((uint8_t)ASH_RDV1_WOL_REQ,    0x22u);
    EXPECT_EQ((uint8_t)ASH_RDV1_WOL_ACK,    0x23u);
    EXPECT_EQ((uint8_t)ASH_RDV1_WOL_PUSH,   0x24u);
    EXPECT_GT((uint8_t)ASH_RDV1_WOL_REG,    (uint8_t)ASH_MSG_NODE_HB);

    /* 1. Standard REG carries no unknown 0xE3 trailing bytes; unknown trailing tag is rejected (old-server compatibility) */
    ash_rdv1_msg_t reg;
    std::memset(&reg, 0, sizeof(reg));
    reg.type       = ASH_RDV1_REG;
    reg.host_flags = ASH_HF_DTLS_READY | ASH_HF_CAP_OK | ASH_HF_WOL_OK;
    std::strcpy(reg.name, "482913557");
    reg.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.10.50:44100", 0u, &reg.cand[0]));

    uint8_t wire[128];
    size_t reg_len = ash_rdv1_build(wire, sizeof(wire), &reg);
    ASSERT_GT(reg_len, 0u);
    ash_rdv1_msg_t parsed;
    ASSERT_TRUE(ash_rdv1_parse(wire, reg_len, &parsed));
    EXPECT_EQ(parsed.host_flags, reg.host_flags);

    uint8_t bad_reg[136];
    std::memcpy(bad_reg, wire, reg_len);
    bad_reg[reg_len]      = 0xE3u;
    bad_reg[reg_len + 1u] = 0x01u;
    EXPECT_FALSE(ash_rdv1_parse(bad_reg, reg_len + 2u, &parsed));

    /* 2. REG_OK advertises ASH_SRVF_WOL via 0xE1 */
    ash_rdv1_msg_t reg_ok;
    std::memset(&reg_ok, 0, sizeof(reg_ok));
    reg_ok.type       = ASH_RDV1_REG_OK;
    reg_ok.host_flags = ASH_SRVF_WOL;
    reg_ok.ncand      = 1u;
    ASSERT_TRUE(ash_ep_parse("203.0.113.5:44100", 0u, &reg_ok.cand[0]));
    size_t ok_len = ash_rdv1_build(wire, sizeof(wire), &reg_ok);
    ASSERT_GT(ok_len, 0u);
    ASSERT_LE(ok_len, reg_len);
    ASSERT_TRUE(ash_rdv1_parse(wire, ok_len, &parsed));
    EXPECT_EQ((uint32_t)(parsed.host_flags & ASH_SRVF_WOL), (uint32_t)ASH_SRVF_WOL);

    /* 3. WOL_REG (>= 34 B for 9-digit) -> WOL_REG_OK (fixed 6 B) */
    ash_rdv1_msg_t wreg;
    std::memset(&wreg, 0, sizeof(wreg));
    wreg.type        = ASH_RDV1_WOL_REG;
    wreg.req         = 0x11223344u;
    wreg.wol_enabled = 1u;
    wreg.wol_prefix  = 24u;
    std::strcpy(wreg.name, "482913557");
    for (size_t i = 0u; i < ASH_WOL_VERIFIER_LEN; ++i) wreg.wol_verifier[i] = (uint8_t)(0xA0u + i);
    size_t wreg_len = ash_rdv1_build(wire, sizeof(wire), &wreg);
    ASSERT_EQ(wreg_len, 34u);
    ASSERT_TRUE(ash_rdv1_parse(wire, wreg_len, &parsed));
    EXPECT_EQ(parsed.type, ASH_RDV1_WOL_REG);
    EXPECT_EQ(parsed.req, wreg.req);
    EXPECT_STREQ(parsed.name, "482913557");
    EXPECT_EQ(parsed.wol_enabled, 1u);
    EXPECT_EQ(parsed.wol_prefix, 24u);
    EXPECT_EQ(std::memcmp(parsed.wol_verifier, wreg.wol_verifier, ASH_WOL_VERIFIER_LEN), 0);
    EXPECT_FALSE(ash_rdv1_parse(wire, wreg_len - 1u, &parsed));

    ash_rdv1_msg_t wreg_ok;
    std::memset(&wreg_ok, 0, sizeof(wreg_ok));
    wreg_ok.type = ASH_RDV1_WOL_REG_OK;
    wreg_ok.req  = wreg.req;
    size_t wreg_ok_len = ash_rdv1_build(wire, sizeof(wire), &wreg_ok);
    ASSERT_EQ(wreg_ok_len, 6u);
    EXPECT_LT(wreg_ok_len, wreg_len);
    ASSERT_TRUE(ash_rdv1_parse(wire, wreg_ok_len, &parsed));
    EXPECT_EQ(parsed.req, wreg.req);
    /* Fixed WoL replies reject trailing 0xE1 extensions */
    wire[wreg_ok_len] = ASH_EXT_MAGIC;
    std::memset(wire + wreg_ok_len + 1u, 0, 5u);
    EXPECT_FALSE(ash_rdv1_parse(wire, wreg_ok_len + 6u, &parsed));

    /* 4. WOL_REQ (>= 43 B for 9-digit) -> WOL_ACK (fixed 8 B), WOL_PUSH (fixed 17 B) */
    ash_rdv1_msg_t wreq;
    std::memset(&wreq, 0, sizeof(wreq));
    wreq.type       = ASH_RDV1_WOL_REQ;
    wreq.req        = 0x55667788u;
    wreq.wol_prefix = 24u;
    std::strcpy(wreq.name, "482913557");
    const uint8_t mac[6] = { 0xAAu, 0xBBu, 0xCCu, 0x11u, 0x22u, 0x33u };
    const uint8_t ip[4]  = { 192u, 168u, 10u, 50u };
    std::memcpy(wreq.wol_mac, mac, 6u);
    std::memcpy(wreq.wol_ip, ip, 4u);
    for (size_t i = 0u; i < ASH_WOL_TOK_LEN; ++i) wreq.wol_tok[i] = (uint8_t)(0x20u + i);
    size_t wreq_len = ash_rdv1_build(wire, sizeof(wire), &wreq);
    ASSERT_EQ(wreq_len, 43u);
    ASSERT_TRUE(ash_rdv1_parse(wire, wreq_len, &parsed));
    EXPECT_EQ(std::memcmp(parsed.wol_mac, mac, 6u), 0);
    EXPECT_EQ(std::memcmp(parsed.wol_ip, ip, 4u), 0);
    EXPECT_EQ(parsed.wol_prefix, 24u);
    EXPECT_EQ(std::memcmp(parsed.wol_tok, wreq.wol_tok, ASH_WOL_TOK_LEN), 0);

    ash_rdv1_msg_t wack;
    std::memset(&wack, 0, sizeof(wack));
    wack.type        = ASH_RDV1_WOL_ACK;
    wack.req         = wreq.req;
    wack.wol_status  = ASH_WOL_DISPATCHED;
    wack.wol_relayed = 2u;
    size_t wack_len = ash_rdv1_build(wire, sizeof(wire), &wack);
    ASSERT_EQ(wack_len, 8u);
    EXPECT_LT(wack_len, wreq_len);
    ASSERT_TRUE(ash_rdv1_parse(wire, wack_len, &parsed));
    EXPECT_EQ(parsed.wol_status, (uint8_t)ASH_WOL_DISPATCHED);
    EXPECT_EQ(parsed.wol_relayed, 2u);

    ash_rdv1_msg_t wpush;
    std::memset(&wpush, 0, sizeof(wpush));
    wpush.type       = ASH_RDV1_WOL_PUSH;
    wpush.req        = wreq.req;
    wpush.wol_prefix = 24u;
    std::memcpy(wpush.wol_mac, mac, 6u);
    std::memcpy(wpush.wol_ip, ip, 4u);
    size_t wpush_len = ash_rdv1_build(wire, sizeof(wire), &wpush);
    ASSERT_EQ(wpush_len, 17u);
    ASSERT_TRUE(ash_rdv1_parse(wire, wpush_len, &parsed));
    EXPECT_EQ(std::memcmp(parsed.wol_mac, mac, 6u), 0);
    EXPECT_EQ(std::memcmp(parsed.wol_ip, ip, 4u), 0);
    EXPECT_EQ(parsed.wol_prefix, 24u);
}

TEST(Rdv1Codec, ServerKeyExtensionsAndBadKey) {
    EXPECT_EQ((unsigned)ASH_RDV1_BAD_KEY, 0x25u);
    EXPECT_EQ((unsigned)ASH_MAX_FRAME_PAYLOAD, 2048u);

    uint8_t seed[ASH_ED25519_SEED_LEN], pub[ASH_ED25519_PUB_LEN], sec[ASH_ED25519_SEC_LEN];
    ASSERT_TRUE(ash_skey_generate_seed(seed, pub));
    ash_ed25519_keypair(seed, pub, sec);

    char b64[ASH_SKEY_B64_MAX];
    ash_skey_encode_pub(pub, b64);
    EXPECT_EQ(std::strlen(b64), 43u);
    uint8_t parsed_pub[ASH_ED25519_PUB_LEN];
    ASSERT_TRUE(ash_skey_parse_pub(b64, parsed_pub));
    EXPECT_EQ(std::memcmp(parsed_pub, pub, sizeof(pub)), 0);

    const uint8_t nonce[ASH_SKEY_NONCE_LEN] = { 10u, 20u, 30u, 40u, 50u, 60u, 70u, 80u };
    ash_rdv1_msg_t lk, dec;
    std::memset(&lk, 0, sizeof(lk));
    lk.type  = ASH_RDV1_LOOKUP;
    lk.req   = 0x12345678u;
    lk.ncand = 1u;
    std::strcpy(lk.name, "987654321");
    ASSERT_TRUE(ash_ep_parse("10.0.0.5:44101", 0u, &lk.cand[0]));

    uint8_t wire[512];
    size_t wn = ash_rdv1_build_signed_req(wire, sizeof(wire), &lk, pub, nonce);
    ASSERT_GT(wn, ASH_SKEY_EXT_REQ_BYTES);
    ASSERT_TRUE(ash_rdv1_parse(wire, wn, &dec));
    EXPECT_EQ(dec.has_skey_req, 1u);
    EXPECT_EQ(std::memcmp(dec.skey_nonce, nonce, sizeof(nonce)), 0);

    uint8_t tag[ASH_SKEY_TAG_LEN];
    ash_skey_compute_tag(pub, wire, dec.skey_prefix_len, dec.skey_nonce, tag);
    EXPECT_EQ(std::memcmp(tag, dec.skey_tag, sizeof(tag)), 0);

    ash_rdv1_msg_t nf;
    std::memset(&nf, 0, sizeof(nf));
    nf.type = ASH_RDV1_NOTFOUND;
    nf.req  = lk.req;
    size_t nn = ash_rdv1_build_signed_rsp(wire, sizeof(wire), &nf, sec, nonce);
    ASSERT_EQ(nn, 6u + ASH_SKEY_EXT_RSP_BYTES);
    ASSERT_TRUE(ash_rdv1_parse(wire, nn, &dec));
    EXPECT_EQ(dec.has_skey_rsp, 1u);
    EXPECT_TRUE(ash_skey_verify(pub, nonce, wire, dec.skey_prefix_len, dec.skey_sig));

    ash_rdv1_msg_t bk;
    std::memset(&bk, 0, sizeof(bk));
    bk.type = ASH_RDV1_BAD_KEY;
    bk.req  = lk.req;
    size_t bn = ash_rdv1_build(wire, sizeof(wire), &bk);
    ASSERT_EQ(bn, 6u);
    ASSERT_TRUE(ash_rdv1_parse(wire, bn, &dec));
    EXPECT_EQ(dec.type, (uint8_t)ASH_RDV1_BAD_KEY);
    EXPECT_EQ(dec.req, lk.req);
}

TEST(WireCodec, Rfc6455WebSocketHandshakeAndMaskedFrames) {
    /* 1. RFC 6455 §4.2.2 test vector */
    const char *ws_req =
        "GET /ws HTTP/1.1\r\n"
        "Host: relay.example.com\r\n"
        "Upgrade: websocket\r\n"
        "Connection: keep-alive, Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "X-Real-IP: 203.0.113.45\r\n\r\n";
    char resp[256] = {};
    ash_ep_t real_ip;
    int got = ash_ws_accept_handshake((const uint8_t *)ws_req, std::strlen(ws_req),
                                      resp, sizeof(resp), &real_ip);
    ASSERT_EQ(got, (int)std::strlen(ws_req));
    EXPECT_NE(std::strstr(resp, "HTTP/1.1 101 Switching Protocols\r\n"), nullptr);
    EXPECT_NE(std::strstr(resp, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), nullptr);
    EXPECT_EQ(real_ip.fam, 4u);
    EXPECT_EQ(real_ip.ip[0], 203u);
    EXPECT_EQ(real_ip.ip[1], 0u);
    EXPECT_EQ(real_ip.ip[2], 113u);
    EXPECT_EQ(real_ip.ip[3], 45u);

    /* The proxy appends the real client last: that hop wins over a client-supplied X-Real-IP or a forged left entry */
    auto ws_real_ip = [](const std::string &extra, ash_ep_t *out) {
        const std::string req =
            "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" + extra + "\r\n";
        char r101[256] = {};
        return ash_ws_accept_handshake(reinterpret_cast<const uint8_t *>(req.data()), req.size(),
                                       r101, sizeof(r101), out) == static_cast<int>(req.size());
    };
    ash_ep_t hop{};
    ASSERT_TRUE(ws_real_ip("X-Forwarded-For: 7.7.7.7, 203.0.113.45\r\n", &hop));
    EXPECT_EQ(hop.fam, 4u);
    EXPECT_EQ(hop.ip[0], 203u);
    EXPECT_EQ(hop.ip[3], 45u);
    ASSERT_TRUE(ws_real_ip("X-Real-IP: 7.7.7.7\r\nX-Forwarded-For: 198.51.100.1, 203.0.113.45\r\n", &hop));
    EXPECT_EQ(hop.ip[0], 203u);
    EXPECT_EQ(hop.ip[3], 45u);
    ASSERT_TRUE(ws_real_ip("X-Forwarded-For: 203.0.113.45\r\nX-Real-IP: 7.7.7.7\r\n", &hop));
    EXPECT_EQ(hop.ip[0], 203u);
    EXPECT_EQ(hop.ip[3], 45u);
    ASSERT_TRUE(ws_real_ip("X-Real-IP: 203.0.113.45\r\n", &hop));
    EXPECT_EQ(hop.ip[0], 203u);
    ASSERT_TRUE(ws_real_ip("X-Forwarded-For: 7.7.7.7, not-an-ip\r\n", &hop));
    EXPECT_EQ(hop.fam, 0u);

    /* Partial HTTP header -> 0; oversized >2048 B without end -> -1 */
    EXPECT_EQ(ash_ws_accept_handshake((const uint8_t *)ws_req, 20u, resp, sizeof(resp), nullptr), 0);
    std::string big_req = "GET /ws HTTP/1.1\r\nX-Pad: " + std::string(2060u, 'a') + "\r\n\r\n";
    EXPECT_EQ(ash_ws_accept_handshake((const uint8_t *)big_req.data(), big_req.size(),
                                      resp, sizeof(resp), nullptr), -1);

    /* Non-websocket Upgrade (legacy ashdesk-relay/1) rejected by WS parser, accepted by ash_tcp_frame_decode */
    const char *leg_req = "GET /ashdesk-relay HTTP/1.1\r\nHost: x\r\nUpgrade: ashdesk-relay/1\r\n\r\n";
    EXPECT_EQ(ash_ws_accept_handshake((const uint8_t *)leg_req, std::strlen(leg_req),
                                      resp, sizeof(resp), nullptr), -1);

    /* 2. Encode/Decode round-trip for 125 B and 1200 B binary frames */
    auto build_masked = [](uint8_t fin_op, const uint8_t *pl, size_t plen, std::vector<uint8_t> &out) {
        out.clear();
        out.push_back(fin_op);
        if (plen <= 125u) {
            out.push_back((uint8_t)(0x80u | plen));
        } else {
            out.push_back(0x80u | 126u);
            out.push_back((uint8_t)(plen >> 8u));
            out.push_back((uint8_t)(plen & 0xFFu));
        }
        const uint8_t mask[4] = { 0x37u, 0xFAu, 0x21u, 0x3Du };
        out.insert(out.end(), mask, mask + 4u);
        for (size_t i = 0u; i < plen; ++i) out.push_back((uint8_t)(pl[i] ^ mask[i & 3u]));
    };

    for (size_t sz : { size_t{125u}, size_t{1200u} }) {
        std::vector<uint8_t> pl(sz);
        for (size_t i = 0u; i < sz; ++i) pl[i] = (uint8_t)((i * 29u) & 0xFFu);

        std::vector<uint8_t> cli_wire;
        build_masked(0x82u, pl.data(), sz, cli_wire);
        uint8_t dec_pl[ASH_MAX_FRAME_PAYLOAD];
        size_t dec_len = 0u;
        uint8_t op = 0u;
        EXPECT_EQ(ash_ws_frame_decode(cli_wire.data(), cli_wire.size() - 1u,
                                      dec_pl, sizeof(dec_pl), &dec_len, &op), 0);
        ASSERT_EQ(ash_ws_frame_decode(cli_wire.data(), cli_wire.size(),
                                      dec_pl, sizeof(dec_pl), &dec_len, &op), (int)cli_wire.size());
        EXPECT_EQ(op, 0x02u);
        ASSERT_EQ(dec_len, sz);
        EXPECT_EQ(std::memcmp(dec_pl, pl.data(), sz), 0);

        uint8_t srv_wire[4u + ASH_MAX_FRAME_PAYLOAD];
        size_t sn = ash_tcp_frame_encode(ASH_TCP_FRAME_WEBSOCKET, pl.data(), sz, srv_wire, sizeof(srv_wire));
        ASSERT_GT(sn, sz);
        EXPECT_EQ(srv_wire[0], 0x82u);
        EXPECT_EQ((srv_wire[1] & 0x80u), 0u);
    }

    /* 3. Security violations return -1 at header check */
    uint8_t bad_unmasked[4] = { 0x82u, 0x02u, 0x41u, 0x42u };
    uint8_t dec_out[ASH_MAX_FRAME_PAYLOAD];
    size_t out_l = 0u;
    uint8_t op = 0u;
    EXPECT_EQ(ash_ws_frame_decode(bad_unmasked, sizeof(bad_unmasked), dec_out, sizeof(dec_out), &out_l, &op), -1);

    uint8_t bad_rsv[7] = { 0xC2u, 0x81u, 1u, 2u, 3u, 4u, 5u };
    EXPECT_EQ(ash_ws_frame_decode(bad_rsv, sizeof(bad_rsv), dec_out, sizeof(dec_out), &out_l, &op), -1);

    uint8_t bad_frag[7] = { 0x02u, 0x81u, 1u, 2u, 3u, 4u, 5u };
    EXPECT_EQ(ash_ws_frame_decode(bad_frag, sizeof(bad_frag), dec_out, sizeof(dec_out), &out_l, &op), -1);

    /* Declared length 2049 > ASH_MAX_FRAME_PAYLOAD (2048) rejected from 4B header alone */
    uint8_t bad_big[4] = { 0x82u, 0x80u | 126u, (uint8_t)(2049u >> 8u), (uint8_t)(2049u & 0xFFu) };
    EXPECT_EQ(ash_ws_frame_decode(bad_big, sizeof(bad_big), dec_out, sizeof(dec_out), &out_l, &op), -1);

    /* 64-bit length (len7 == 127) rejected immediately */
    uint8_t bad_64[2] = { 0x82u, 0xFFu };
    EXPECT_EQ(ash_ws_frame_decode(bad_64, sizeof(bad_64), dec_out, sizeof(dec_out), &out_l, &op), -1);
}

/* Relay cluster (12-13): RELAYS_REQ req | sess tok | pad_len | pad, RELAYS req | sess tok | ncand | cand*. Both are new
 * types after BAD_KEY (no v1 or v2 collision), keep the strict "no unknown trailing bytes" rule, and sign like the rest */
TEST(WireCodec, V1RelaysRequestAndAnswerRoundTripPaddedAndSigned) {
    EXPECT_EQ((uint8_t)ASH_RDV1_RELAYS_REQ, 0x26u);
    EXPECT_EQ((uint8_t)ASH_RDV1_RELAYS,     0x27u);
    EXPECT_EQ((uint32_t)ASH_SRVF_RELAYS & (uint32_t)ASH_SRVF_WOL, 0u);

    ash_rdv1_msg_t rq, dec;
    std::memset(&rq, 0, sizeof(rq));
    rq.type    = ASH_RDV1_RELAYS_REQ;
    rq.req     = 0x01020304u;
    rq.sess    = 0x2A345678u;
    rq.tok     = 0x11223347u;
    rq.pad_len = 120u;
    uint8_t wire[512];
    size_t qn = ash_rdv1_build(wire, sizeof(wire), &rq);
    ASSERT_EQ(qn, 2u + 4u + 8u + 1u + 120u);
    for (size_t i = 15u; i < qn; ++i) EXPECT_EQ(wire[i], 0u);
    ASSERT_TRUE(ash_rdv1_parse(wire, qn, &dec));
    EXPECT_EQ(dec.type, (uint8_t)ASH_RDV1_RELAYS_REQ);
    EXPECT_EQ(dec.req, rq.req);
    EXPECT_EQ(dec.sess, rq.sess);
    EXPECT_EQ(dec.tok, rq.tok);
    EXPECT_EQ(dec.pad_len, 120u);
    EXPECT_FALSE(ash_rdv1_parse(wire, qn - 1u, &dec));      /* padding cut short */
    wire[qn] = 0u;
    EXPECT_FALSE(ash_rdv1_parse(wire, qn + 1u, &dec));      /* one byte too many */
    rq.pad_len = 0u;
    ASSERT_EQ(ash_rdv1_build(wire, sizeof(wire), &rq), 15u);
    ASSERT_TRUE(ash_rdv1_parse(wire, 15u, &dec));
    EXPECT_EQ(dec.pad_len, 0u);
    EXPECT_FALSE(ash_rdv1_parse(wire, 14u, &dec));          /* no pad_len byte at all */

    uint8_t seed[32], pub[32], sec[64];
    std::memset(seed, 0x42, sizeof(seed));
    ash_ed25519_keypair(seed, pub, sec);
    const uint8_t nonce[ASH_SKEY_NONCE_LEN] = { 1u, 3u, 5u, 7u, 9u, 11u, 13u, 15u };
    rq.pad_len = 120u;
    qn = ash_rdv1_build_signed_req(wire, sizeof(wire), &rq, pub, nonce);
    ASSERT_EQ(qn, 135u + ASH_SKEY_EXT_REQ_BYTES);
    ASSERT_TRUE(ash_rdv1_parse(wire, qn, &dec));
    EXPECT_EQ(dec.has_skey_req, 1u);
    EXPECT_EQ(dec.skey_prefix_len, 135u);
    EXPECT_EQ(dec.pad_len, 120u);

    ash_rdv1_msg_t ans;
    std::memset(&ans, 0, sizeof(ans));
    ans.type  = ASH_RDV1_RELAYS;
    ans.req   = rq.req;
    ans.sess  = rq.sess;
    ans.ncand = 2u;
    ASSERT_TRUE(ash_ep_parse("154.36.173.34:44200", 0u, &ans.cand[0]));
    ASSERT_TRUE(ash_ep_parse("[2001:db8::7]:44200", 0u, &ans.cand[1]));
    size_t an = ash_rdv1_build_signed_rsp(wire, sizeof(wire), &ans, sec, nonce);
    ASSERT_EQ(an, 2u + 4u + 8u + 1u + 7u + 19u + ASH_SKEY_EXT_RSP_BYTES);
    ASSERT_LE(an, qn);                                       /* a padded request is never out-sized by its answer */
    ASSERT_TRUE(ash_rdv1_parse(wire, an, &dec));
    EXPECT_EQ(dec.type, (uint8_t)ASH_RDV1_RELAYS);
    EXPECT_EQ(dec.req, rq.req);
    EXPECT_EQ(dec.sess, rq.sess);
    EXPECT_EQ(dec.tok, 0u);
    ASSERT_EQ(dec.ncand, 2u);
    EXPECT_TRUE(ash_ep_eq(&dec.cand[0], &ans.cand[0]));
    EXPECT_TRUE(ash_ep_eq(&dec.cand[1], &ans.cand[1]));
    EXPECT_EQ(dec.has_skey_rsp, 1u);
    EXPECT_TRUE(ash_skey_verify(pub, nonce, wire, dec.skey_prefix_len, dec.skey_sig));
    wire[3] ^= 0x01u;                                        /* tampered req: the signature no longer holds */
    ASSERT_TRUE(ash_rdv1_parse(wire, an, &dec));
    EXPECT_FALSE(ash_skey_verify(pub, nonce, wire, dec.skey_prefix_len, dec.skey_sig));
}
