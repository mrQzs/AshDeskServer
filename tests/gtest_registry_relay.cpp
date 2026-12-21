#include <gtest/gtest.h>

#include "ash_ratelimit.h"
#include "ash_registry.h"
#include "ash_relay.h"

#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

TEST(RegistryAndAuth, Ed25519PinningPreventsHijackAndPersistsKeystore) {
    const char *ks_file = "test_devices_pin.db";
    std::remove(ks_file);

    ash_registry_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.allow_v1_unauth = true;
    cfg.host_ttl_us     = 60000000ULL;
    cfg.tier_kbps[0]    = 2000u;
    cfg.tier_kbps[1]    = 20000u;
    cfg.tier_kbps[2]    = 100000u;
    std::memset(cfg.license_secret, 0x5A, sizeof(cfg.license_secret));
    cfg.keystore_path   = ks_file;

    ash_registry_t reg;
    ASSERT_TRUE(ash_registry_init(&reg, 1024u, &cfg));

    uint8_t seed_a[32], pub_a[32], sec_a[64];
    uint8_t seed_b[32], pub_b[32], sec_b[64];
    std::memset(seed_a, 0xAA, 32u);
    std::memset(seed_b, 0xBB, 32u);
    ash_ed25519_keypair(seed_a, pub_a, sec_a);
    ash_ed25519_keypair(seed_b, pub_b, sec_b);

    ash_ep_t ep_a, ep_evil;
    ASSERT_TRUE(ash_ep_parse("203.0.113.10:44100", 0u, &ep_a));
    ASSERT_TRUE(ash_ep_parse("198.51.100.99:55000", 0u, &ep_evil));

    /* 1. Legitimate Host A claims "prod-render-node" via Ed25519 TOFU */
    ash_msg_reg_v2_t m_a;
    std::memset(&m_a, 0, sizeof(m_a));
    m_a.ts_ms = 1000ULL;
    std::strcpy(m_a.name, "prod-render-node");
    ash_reg_v2_sign(&m_a, sec_a);

    uint8_t tier = 99u;
    EXPECT_EQ(ash_registry_on_reg_v2(&reg, &m_a, &ep_a, 0ULL, 1000000ULL, 1000ULL, &tier),
              ASH_STATUS_OK);
    EXPECT_EQ(tier, ASH_TIER_FREE);

    /* 2. Attacker with Keypair B tries to hijack "prod-render-node" -> MUST FAIL */
    ash_msg_reg_v2_t m_evil = m_a;
    m_evil.ts_ms = 2000ULL;
    ash_reg_v2_sign(&m_evil, sec_b);
    EXPECT_EQ(ash_registry_on_reg_v2(&reg, &m_evil, &ep_evil, 0ULL, 1100000ULL, 2000ULL, &tier),
              ASH_STATUS_AUTH_FAILED);

    /* 3. Attacker tries v1 downgrade attack on pinned ID -> MUST FAIL */
    ash_rdv1_msg_t v1_evil;
    std::memset(&v1_evil, 0, sizeof(v1_evil));
    v1_evil.type = ASH_RDV1_REG;
    std::strcpy(v1_evil.name, "prod-render-node");
    EXPECT_EQ(ash_registry_on_reg_v1(&reg, &v1_evil, &ep_evil, 0ULL, 1200000ULL, nullptr),
              ASH_STATUS_AUTH_FAILED);

    /* 4. Replay of older timestamp with legitimate key -> REPLAY_REJECTED */
    ash_msg_reg_v2_t m_replay = m_a;
    m_replay.ts_ms = 500ULL;
    ash_reg_v2_sign(&m_replay, sec_a);
    EXPECT_EQ(ash_registry_on_reg_v2(&reg, &m_replay, &ep_a, 0ULL, 1300000ULL, 1300ULL, &tier),
              ASH_STATUS_REPLAY_REJECTED);

    /* Verify legitimate endpoint is untouched */
    ash_host_entry_t snap;
    ASSERT_TRUE(ash_registry_lookup_host(&reg, "prod-render-node", 1500000ULL, &snap));
    EXPECT_TRUE(ash_ep_eq(&snap.obs, &ep_a));

    ash_registry_destroy(&reg);

    /* 5. Restart Registry and reload keystore from disk -> Keypair B MUST still be rejected! */
    ash_registry_t reg_reloaded;
    ASSERT_TRUE(ash_registry_init(&reg_reloaded, 1024u, &cfg));
    EXPECT_EQ(ash_registry_on_reg_v2(&reg_reloaded, &m_evil, &ep_evil, 0ULL, 2000000ULL, 2000ULL, &tier),
              ASH_STATUS_AUTH_FAILED);
    m_a.ts_ms = 3000ULL;
    ash_reg_v2_sign(&m_a, sec_a);
    EXPECT_EQ(ash_registry_on_reg_v2(&reg_reloaded, &m_a, &ep_a, 0ULL, 2100000ULL, 3000ULL, &tier),
              ASH_STATUS_OK);

    ash_registry_destroy(&reg_reloaded);
    std::remove(ks_file);
}

/* AshDesk number ownership (docs/号码连接设计.md §4.2) at the registry: a 9-digit name belongs to the first key that proves
 * it; the proof answers a nonce issued to the sender's own address. */
TEST(RegistryAndAuth, NumberBelongsToItsFirstKeyAndTheProofIsBoundToTheSenderAddress) {
    const char *ks_file = "test_numbers_pin.db";
    std::remove(ks_file);

    ash_registry_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.allow_v1_unauth = true;
    cfg.host_ttl_us     = 60000000ULL;
    cfg.keystore_path   = ks_file;
    ash_registry_t reg;
    ASSERT_TRUE(ash_registry_init(&reg, 1024u, &cfg));

    uint8_t seed_a[32], pub_a[32], sec_a[64];
    uint8_t seed_b[32], pub_b[32], sec_b[64];
    std::memset(seed_a, 0xA1, 32u);
    std::memset(seed_b, 0xB2, 32u);
    ash_ed25519_keypair(seed_a, pub_a, sec_a);
    ash_ed25519_keypair(seed_b, pub_b, sec_b);
    ash_ep_t ep_a, ep_a_moved, ep_evil;
    ASSERT_TRUE(ash_ep_parse("203.0.113.10:44100", 0u, &ep_a));
    ASSERT_TRUE(ash_ep_parse("203.0.113.77:51000", 0u, &ep_a_moved));
    ASSERT_TRUE(ash_ep_parse("198.51.100.99:55000", 0u, &ep_evil));

    ash_rdv1_msg_t plain;
    std::memset(&plain, 0, sizeof(plain));
    plain.type = ASH_RDV1_REG;
    std::strcpy(plain.name, "300000001");
    const auto reg_number = [&](ash_registry_t *r, const ash_rdv1_msg_t &m, const ash_ep_t &from, uint64_t now_us, bool *moved,
                                uint8_t *nonce) {
        return ash_registry_on_reg_number(r, &m, &from, 0ULL, now_us, true, moved, nullptr, nonce);
    };
    const auto online_at = [&](ash_registry_t *r, const ash_ep_t &ep, uint64_t now_us) {
        ash_host_entry_t snap;
        return ash_registry_lookup_host(r, "300000001", now_us, &snap) && ash_ep_eq(&snap.obs, &ep);
    };
    const uint64_t t0 = 1000000000ULL;
    const uint64_t second = 1000000ULL;
    uint8_t nonce_a[ASH_OWN_NONCE_LEN], nonce_evil[ASH_OWN_NONCE_LEN], unused[ASH_OWN_NONCE_LEN];
    bool moved = false;
    ash_host_entry_t snap;

    /* 1. No proof: a challenge, nothing registered. The nonce depends on the sender's address. */
    EXPECT_EQ(reg_number(&reg, plain, ep_a, t0, &moved, nonce_a), ASH_NUMBER_CHALLENGE);
    EXPECT_FALSE(ash_registry_lookup_host(&reg, "300000001", t0, &snap));
    EXPECT_EQ(reg_number(&reg, plain, ep_evil, t0, &moved, nonce_evil), ASH_NUMBER_CHALLENGE);
    EXPECT_NE(std::memcmp(nonce_a, nonce_evil, sizeof(nonce_a)), 0);

    /* 2. Key A proves the number: registered and pinned */
    ash_rdv1_msg_t proof_a = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&proof_a, nonce_a, pub_a, sec_a));
    EXPECT_EQ(reg_number(&reg, proof_a, ep_a, t0 + second, &moved, unused), ASH_NUMBER_REGISTERED);
    EXPECT_TRUE(moved);
    EXPECT_TRUE(online_at(&reg, ep_a, t0 + second));

    /* 2b. A sender out of its daily allowance cannot claim a number nobody owns; the ones it owns still register */
    ash_rdv1_msg_t fresh = plain;
    std::strcpy(fresh.name, "300000003");
    uint8_t nonce_fresh[ASH_OWN_NONCE_LEN];
    bool pinned = true;
    EXPECT_EQ(ash_registry_on_reg_number(&reg, &fresh, &ep_a, 0ULL, t0, false, &moved, &pinned, nonce_fresh), ASH_NUMBER_CHALLENGE);
    ASSERT_TRUE(ash_rdv1_own_sign(&fresh, nonce_fresh, pub_a, sec_a));
    EXPECT_EQ(ash_registry_on_reg_number(&reg, &fresh, &ep_a, 0ULL, t0 + second, false, &moved, &pinned, unused), ASH_NUMBER_LIMITED);
    EXPECT_FALSE(pinned);
    EXPECT_FALSE(ash_registry_lookup_host(&reg, "300000003", t0 + second, &snap));
    EXPECT_EQ(ash_registry_on_reg_number(&reg, &proof_a, &ep_a, 0ULL, t0 + 2u * second, false, &moved, &pinned, unused),
              ASH_NUMBER_REGISTERED);
    EXPECT_FALSE(pinned);
    EXPECT_EQ(ash_registry_on_reg_number(&reg, &fresh, &ep_a, 0ULL, t0 + 3u * second, true, &moved, &pinned, unused),
              ASH_NUMBER_REGISTERED);
    EXPECT_TRUE(pinned);
    EXPECT_TRUE(ash_registry_lookup_host(&reg, "300000003", t0 + 3u * second, &snap));

    /* 3. Keepalive from the unchanged address carries no proof */
    EXPECT_EQ(reg_number(&reg, plain, ep_a, t0 + 10u * second, &moved, unused), ASH_NUMBER_REGISTERED);
    EXPECT_FALSE(moved);

    /* 4. A's captured proof replayed from another address: its nonce was not issued there */
    EXPECT_EQ(reg_number(&reg, proof_a, ep_evil, t0 + 11u * second, &moved, unused), ASH_NUMBER_CHALLENGE);
    EXPECT_TRUE(online_at(&reg, ep_a, t0 + 11u * second));

    /* 5. Key B with a proper proof of its own: taken, the owner is untouched */
    ash_rdv1_msg_t proof_b = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&proof_b, nonce_evil, pub_b, sec_b));
    EXPECT_EQ(reg_number(&reg, proof_b, ep_evil, t0 + 12u * second, &moved, unused), ASH_NUMBER_TAKEN);
    EXPECT_TRUE(online_at(&reg, ep_a, t0 + 12u * second));

    /* 6. Right nonce, broken signature; and a proof signed for another number */
    ash_rdv1_msg_t broken = proof_b;
    broken.own_sig[3] ^= 0x40u;
    EXPECT_EQ(reg_number(&reg, broken, ep_evil, t0 + 13u * second, &moved, unused), ASH_NUMBER_BAD_PROOF);
    ash_rdv1_msg_t renamed = proof_b;
    std::strcpy(renamed.name, "300000002");
    EXPECT_EQ(reg_number(&reg, renamed, ep_evil, t0 + 13u * second, &moved, unused), ASH_NUMBER_BAD_PROOF);
    EXPECT_FALSE(ash_registry_lookup_host(&reg, "300000002", t0 + 13u * second, &snap));

    /* 7. The owner moves: a plain REG from the new address is challenged, the proof moves the number */
    uint8_t nonce_moved[ASH_OWN_NONCE_LEN];
    EXPECT_EQ(reg_number(&reg, plain, ep_a_moved, t0 + 20u * second, &moved, nonce_moved), ASH_NUMBER_CHALLENGE);
    EXPECT_TRUE(online_at(&reg, ep_a, t0 + 20u * second));
    ash_rdv1_msg_t proof_moved = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&proof_moved, nonce_moved, pub_a, sec_a));
    EXPECT_EQ(reg_number(&reg, proof_moved, ep_a_moved, t0 + 21u * second, &moved, unused), ASH_NUMBER_REGISTERED);
    EXPECT_TRUE(moved);
    EXPECT_TRUE(online_at(&reg, ep_a_moved, t0 + 21u * second));

    /* 8. A nonce lives for its own 60 s slice and the next one: the same proof 3 minutes later is challenged again */
    EXPECT_EQ(reg_number(&reg, proof_moved, ep_a_moved, t0 + 200u * second, &moved, unused), ASH_NUMBER_CHALLENGE);

    /* 9. The plain v1 path (unauthenticated names are allowed here) can never take a pinned number */
    EXPECT_EQ(ash_registry_on_reg_v1(&reg, &plain, &ep_evil, 0ULL, t0 + 201u * second, nullptr), ASH_STATUS_AUTH_FAILED);
    ash_registry_destroy(&reg);

    /* 10. Restart: the pin comes back from the keystore; nonces of the old process are void. A proved number is
     * authenticated, so it registers even with plain v1 names switched off. */
    cfg.allow_v1_unauth = false;
    ash_registry_t reloaded;
    ASSERT_TRUE(ash_registry_init(&reloaded, 1024u, &cfg));
    EXPECT_EQ(reg_number(&reloaded, proof_moved, ep_a_moved, t0 + 21u * second, &moved, unused), ASH_NUMBER_CHALLENGE);
    EXPECT_EQ(reg_number(&reloaded, plain, ep_evil, t0, &moved, nonce_evil), ASH_NUMBER_CHALLENGE);
    proof_b = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&proof_b, nonce_evil, pub_b, sec_b));
    EXPECT_EQ(reg_number(&reloaded, proof_b, ep_evil, t0 + second, &moved, unused), ASH_NUMBER_TAKEN);
    EXPECT_EQ(reg_number(&reloaded, plain, ep_a, t0, &moved, nonce_a), ASH_NUMBER_CHALLENGE);
    proof_a = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&proof_a, nonce_a, pub_a, sec_a));
    EXPECT_EQ(reg_number(&reloaded, proof_a, ep_a, t0 + second, &moved, unused), ASH_NUMBER_REGISTERED);
    EXPECT_TRUE(online_at(&reloaded, ep_a, t0 + second));
    ash_registry_destroy(&reloaded);
    std::remove(ks_file);

    /* 11. A full registry: no slot for a new number, and no answer to give */
    ash_registry_cfg_t tiny_cfg = cfg;
    tiny_cfg.keystore_path = nullptr;
    ash_registry_t tiny;
    ASSERT_TRUE(ash_registry_init(&tiny, 1u, &tiny_cfg));
    int registered = 0;
    int full = 0;
    for (uint32_t i = 0u; i < 2048u; ++i) {  /* 64 shards of 16 slots: twice what fits */
        ash_rdv1_msg_t one = plain;
        std::snprintf(one.name, sizeof(one.name), "%u", 400000000u + i);
        uint8_t nonce[ASH_OWN_NONCE_LEN];
        ASSERT_EQ(reg_number(&tiny, one, ep_a, t0, &moved, nonce), ASH_NUMBER_CHALLENGE);
        ASSERT_TRUE(ash_rdv1_own_sign(&one, nonce, pub_a, sec_a));
        const ash_number_result_t result = reg_number(&tiny, one, ep_a, t0 + second, &moved, unused);
        ASSERT_TRUE((result == ASH_NUMBER_REGISTERED) || (result == ASH_NUMBER_FULL));
        registered += (result == ASH_NUMBER_REGISTERED) ? 1 : 0;
        full += (result == ASH_NUMBER_FULL) ? 1 : 0;
    }
    EXPECT_GT(registered, 0);
    EXPECT_GT(full, 0);
    ash_registry_destroy(&tiny);
}

/* The daily allowance of newly claimed numbers is per source address (any port) and starts over the next day */
TEST(RegistryAndAuth, NewNumberAllowanceIsPerSourceAndPerDay) {
    ash_ip_guard_t guard;
    ASSERT_TRUE(ash_ip_guard_init(&guard, 1024u, 100u, 16u, 10000000ULL));
    ash_ep_t source, same_source_other_port, other_source;
    ASSERT_TRUE(ash_ep_parse("203.0.113.10:44100", 0u, &source));
    ASSERT_TRUE(ash_ep_parse("203.0.113.10:51000", 0u, &same_source_other_port));
    ASSERT_TRUE(ash_ep_parse("203.0.113.11:44100", 0u, &other_source));
    const uint64_t now_us = 5000000ULL;
    const uint16_t today = 20000u;

    /* No limit configured: nothing is counted */
    for (int i = 0; i < 5; ++i) {
        EXPECT_TRUE(ash_ip_guard_may_pin(&guard, &source, now_us, today));
        ash_ip_guard_note_pin(&guard, &source, now_us, today);
    }
    guard.max_pins_per_day = 2u;
    EXPECT_TRUE(ash_ip_guard_may_pin(&guard, &source, now_us, today));
    ash_ip_guard_note_pin(&guard, &source, now_us, today);
    EXPECT_TRUE(ash_ip_guard_may_pin(&guard, &source, now_us, today));
    ash_ip_guard_note_pin(&guard, &source, now_us, today);
    EXPECT_FALSE(ash_ip_guard_may_pin(&guard, &source, now_us, today));
    EXPECT_FALSE(ash_ip_guard_may_pin(&guard, &same_source_other_port, now_us, today));
    EXPECT_TRUE(ash_ip_guard_may_pin(&guard, &other_source, now_us, today));
    EXPECT_TRUE(ash_ip_guard_may_pin(&guard, &source, now_us, (uint16_t)(today + 1u)));

    /* IPv6: one allowance for a whole /48. Another /64 inside it, or another interface ID, is the same source */
    ash_ep_t subnet_a, subnet_b, other_site, zero_subnet;
    ASSERT_TRUE(ash_ep_parse("[2001:db8:1:a::5]:44100", 0u, &subnet_a));
    ASSERT_TRUE(ash_ep_parse("[2001:db8:1:b::77]:44100", 0u, &subnet_b));
    ASSERT_TRUE(ash_ep_parse("[2001:db8:2:a::5]:44100", 0u, &other_site));
    ASSERT_TRUE(ash_ep_parse("[2001:db8:1::9]:44100", 0u, &zero_subnet));
    ash_ip_guard_note_pin(&guard, &subnet_a, now_us, today);
    EXPECT_TRUE(ash_ip_guard_may_pin(&guard, &subnet_b, now_us, today));
    ash_ip_guard_note_pin(&guard, &subnet_b, now_us, today);
    EXPECT_FALSE(ash_ip_guard_may_pin(&guard, &subnet_a, now_us, today));
    EXPECT_FALSE(ash_ip_guard_may_pin(&guard, &subnet_b, now_us, today));
    EXPECT_FALSE(ash_ip_guard_may_pin(&guard, &zero_subnet, now_us, today));
    EXPECT_TRUE(ash_ip_guard_may_pin(&guard, &other_site, now_us, today));
    /* The rate limit and the penalty stay per /64: a strike against one subnet does not block its neighbour, and
     * running out of allowance blocks nobody */
    for (int i = 0; i < 16; ++i) ash_ip_guard_add_strike(&guard, &subnet_a, now_us);
    EXPECT_TRUE(ash_ip_guard_is_blocked(&guard, &subnet_a, now_us));
    EXPECT_FALSE(ash_ip_guard_is_blocked(&guard, &subnet_b, now_us));
    EXPECT_FALSE(ash_ip_guard_is_blocked(&guard, &zero_subnet, now_us));
    EXPECT_TRUE(ash_ip_guard_allow_sig(&guard, &zero_subnet, now_us));
    ash_ip_guard_destroy(&guard);
}

TEST(RegistryAndAuth, NatClassificationAndHolePunchStrategy) {
    ash_registry_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.allow_v1_unauth = true;
    cfg.host_ttl_us     = 60000000ULL;

    ash_registry_t reg;
    ASSERT_TRUE(ash_registry_init(&reg, 256u, &cfg));

    ash_rdv1_msg_t r1;
    std::memset(&r1, 0, sizeof(r1));
    r1.type = ASH_RDV1_REG;
    std::strcpy(r1.name, "sym-host");
    r1.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.10.5:44100", 0u, &r1.cand[0]));

    ash_ep_t pub1, pub2_sym, same_wan_cli, other_wan_cli;
    ASSERT_TRUE(ash_ep_parse("198.51.100.10:30000", 0u, &pub1));
    ASSERT_TRUE(ash_ep_parse("198.51.100.10:30002", 0u, &pub2_sym));
    ASSERT_TRUE(ash_ep_parse("198.51.100.10:41234", 0u, &same_wan_cli));
    ASSERT_TRUE(ash_ep_parse("203.0.113.77:51000", 0u, &other_wan_cli));

    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &r1, &pub1, 0ULL, 1000000ULL, nullptr), ASH_STATUS_OK);
    /* Secondary probe sees port +2 => Symmetric NAT with stride +2 */
    ash_registry_on_nat_probe(&reg, &pub2_sym, 1005000ULL);

    ash_host_entry_t host;
    ASSERT_TRUE(ash_registry_lookup_host(&reg, "sym-host", 1010000ULL, &host));
    EXPECT_EQ(host.nat_type, ASH_NAT_SYMMETRIC);
    EXPECT_EQ(host.port_stride, 2);

    /* Same public IP + LAN candidate => LAN Direct */
    EXPECT_EQ(ash_decide_punch_strategy(&host, &same_wan_cli, nullptr, 0u, ASH_NAT_SYMMETRIC, false),
              ASH_PUNCH_LAN_DIRECT);
    /* Dual Symmetric with small stride => UDP Symmetric Prediction */
    EXPECT_EQ(ash_decide_punch_strategy(&host, &other_wan_cli, nullptr, 0u, ASH_NAT_SYMMETRIC, false),
              ASH_PUNCH_UDP_SYM_PREDICT);
    /* Cone client + Symmetric host => UDP Cone Punch */
    EXPECT_EQ(ash_decide_punch_strategy(&host, &other_wan_cli, nullptr, 0u, ASH_NAT_OPEN_CONE, false),
              ASH_PUNCH_UDP_CONE);

    ash_registry_destroy(&reg);
}

TEST(CommercialRelay, FreeTierThrottlingVsVipHighSpeedIsolationAndStatelessHydration) {
    ash_relay_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.sess_ttl_us          = 120000000ULL;
    cfg.stateless_window_min = 30u;
    cfg.tier_kbps[ASH_TIER_FREE] = 800u;     /* Free capped at 800 kbps (~100 KB/s, 10KB burst) */
    cfg.tier_kbps[ASH_TIER_VIP]  = 200000u;  /* VIP 200 Mbps */
    cfg.free_pool_total_kbps     = 800u;     /* Free pool strictly capped */
    cfg.total_bw_kbps            = 500000u;
    std::memset(cfg.cluster_secret, 0x77, sizeof(cfg.cluster_secret));

    ash_relay_table_t rt;
    ASSERT_TRUE(ash_relay_init(&rt, 1024u, &cfg));

    ash_ep_t h_ep, c_ep;
    ASSERT_TRUE(ash_ep_parse("10.1.1.1:44100", 0u, &h_ep));
    ASSERT_TRUE(ash_ep_parse("10.1.1.2:55100", 0u, &c_ep));

    /* Statelessly mint FREE and VIP sessions WITHOUT calling ash_relay_create_session! */
    uint32_t now_min = 1000u;
    uint32_t free_sess = ash_make_sess_id(ASH_TIER_FREE, now_min, 10u);
    uint32_t free_th = 0u, free_tc = 0u;
    ash_derive_sess_tokens(cfg.cluster_secret, free_sess, &free_th, &free_tc);

    uint32_t vip_sess = ash_make_sess_id(ASH_TIER_VIP, now_min, 11u);
    uint32_t vip_th = 0u, vip_tc = 0u;
    ash_derive_sess_tokens(cfg.cluster_secret, vip_sess, &vip_th, &vip_tc);

    uint8_t payload[1200];
    std::memset(payload, 0xCD, sizeof(payload));
    uint8_t pkt[ASH_RELAY_HDR_BYTES + sizeof(payload)];

    /* Prime client endpoints via stateless auto-hydration */
    size_t n = ash_relay_wrap(pkt, sizeof(pkt), free_sess, free_tc, payload, 64u);
    EXPECT_EQ(ash_relay_on_packet(&rt, pkt, n, &c_ep, 0ULL, 1000000ULL, now_min).kind, ASH_ROUTE_NONE);

    n = ash_relay_wrap(pkt, sizeof(pkt), vip_sess, vip_tc, payload, 64u);
    EXPECT_EQ(ash_relay_on_packet(&rt, pkt, n, &c_ep, 0ULL, 1000000ULL, now_min).kind, ASH_ROUTE_NONE);
    EXPECT_EQ(ash_atomic_load(&rt.stat_hydrated), 2ULL);

    /* Send 50 packets (60 KB) in 1 ms: Free must hit token bucket limit, VIP must pass 100%! */
    uint32_t free_passed = 0u, vip_passed = 0u;
    for (uint32_t i = 0u; i < 50u; ++i) {
        n = ash_relay_wrap(pkt, sizeof(pkt), free_sess, free_th, payload, sizeof(payload));
        if (ash_relay_on_packet(&rt, pkt, n, &h_ep, 0ULL, 1001000ULL + i, now_min).kind == ASH_ROUTE_UDP) {
            free_passed += 1u;
        }
        n = ash_relay_wrap(pkt, sizeof(pkt), vip_sess, vip_th, payload, sizeof(payload));
        ash_relay_route_t vr = ash_relay_on_packet(&rt, pkt, n, &h_ep, 0ULL, 1001000ULL + i, now_min);
        if (vr.kind == ASH_ROUTE_UDP) {
            vip_passed += 1u;
            /* Verify token bytes [5..8] were wiped to 0 before forwarding! */
            EXPECT_EQ(ash_get_be32(pkt + 5u), 0u);
        }
    }

    EXPECT_LT(free_passed, 15u);
    EXPECT_EQ(vip_passed, 50u);

    ash_relay_destroy(&rt);
}

TEST(ConcurrencyStress, MultiThreadedShardedRelayAndGuardRaceFree) {
    ash_relay_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.sess_ttl_us = 60000000ULL;
    std::memset(cfg.cluster_secret, 0x33, sizeof(cfg.cluster_secret));

    ash_relay_table_t rt;
    ASSERT_TRUE(ash_relay_init(&rt, 4096u, &cfg));

    ash_ip_guard_t guard;
    ASSERT_TRUE(ash_ip_guard_init(&guard, 1024u, 500u, 10u, 5000000ULL));

    constexpr int kThreads = 6;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            ash_ep_t h_ep, c_ep;
            std::memset(&h_ep, 0, sizeof(h_ep));
            std::memset(&c_ep, 0, sizeof(c_ep));
            h_ep.fam = 4u; h_ep.ip[0] = 10u; h_ep.ip[1] = (uint8_t)t; h_ep.port = 10000u;
            c_ep.fam = 4u; c_ep.ip[0] = 10u; c_ep.ip[1] = (uint8_t)t; c_ep.port = 20000u;

            for (uint32_t i = 0u; i < 250u; ++i) {
                uint64_t now = 1000000ULL + i;
                (void)ash_ip_guard_allow_sig(&guard, &h_ep, now);

                uint32_t sess = 0u, th = 0u, tc = 0u;
                char hname[32];
                std::snprintf(hname, sizeof(hname), "mt-host-%d-%u", t, i & 31u);
                ASSERT_TRUE(ash_relay_create_session(&rt, hname, i + 1u, &h_ep, 0ULL, &c_ep, 0ULL,
                                                     ASH_TIER_PRO, 0u, 0u, now, 100u,
                                                     &sess, &th, &tc));
                uint8_t pl[64] = { 1, 2, 3, 4 };
                uint8_t pkt[ASH_RELAY_HDR_BYTES + sizeof(pl)];
                size_t len = ash_relay_wrap(pkt, sizeof(pkt), sess, th, pl, sizeof(pl));
                ash_relay_route_t r = ash_relay_on_packet(&rt, pkt, len, &h_ep, 0ULL, now, 100u);
                EXPECT_EQ(r.kind, ASH_ROUTE_UDP);
            }
        });
    }

    for (auto &th : workers) th.join();
    EXPECT_GE(ash_atomic_load(&rt.stat_fwd_pkts), (uint64_t)(kThreads * 250));

    ash_ip_guard_destroy(&guard);
    ash_relay_destroy(&rt);
}

TEST(RegistryAndAuth, WolRegChecksOnlineOriginAndDisableClearsVerifier) {
    ash_registry_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.allow_v1_unauth = true;
    cfg.host_ttl_us     = 60000000ULL;

    ash_registry_t reg;
    ASSERT_TRUE(ash_registry_init(&reg, 256u, &cfg));

    ash_ep_t ep_b, ep_a, ep_other;
    ASSERT_TRUE(ash_ep_parse("203.0.113.5:44100", 0u, &ep_b));
    ASSERT_TRUE(ash_ep_parse("203.0.113.5:44101", 0u, &ep_a));
    ASSERT_TRUE(ash_ep_parse("198.51.100.9:44102", 0u, &ep_other));

    uint8_t tok[ASH_WOL_TOK_LEN];
    uint8_t digest[ASH_SHA256_BYTES];
    for (size_t i = 0u; i < ASH_WOL_TOK_LEN; ++i) tok[i] = (uint8_t)(0x40u + i);
    ash_sha256(tok, sizeof(tok), digest);

    ash_rdv1_msg_t reg_msg;
    std::memset(&reg_msg, 0, sizeof(reg_msg));
    reg_msg.type       = ASH_RDV1_REG;
    reg_msg.host_flags = ASH_HF_WOL_OK;
    std::strcpy(reg_msg.name, "wol-b");
    reg_msg.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.10.50:44100", 0u, &reg_msg.cand[0]));
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &reg_msg, &ep_b, 0ULL, 1000000ULL, nullptr), ASH_STATUS_OK);

    ash_rdv1_msg_t wreg;
    std::memset(&wreg, 0, sizeof(wreg));
    wreg.type        = ASH_RDV1_WOL_REG;
    wreg.wol_enabled = 1u;
    wreg.wol_prefix  = 24u;
    std::strcpy(wreg.name, "wol-b");
    std::memcpy(wreg.wol_verifier, digest, ASH_WOL_VERIFIER_LEN);

    /* Wrong source endpoint or invalid prefix must fail */
    EXPECT_FALSE(ash_registry_on_wol_reg(&reg, &wreg, &ep_other, 0ULL, 1000100ULL));
    wreg.wol_prefix = 31u;
    EXPECT_FALSE(ash_registry_on_wol_reg(&reg, &wreg, &ep_b, 0ULL, 1000200ULL));
    wreg.wol_prefix = 24u;
    ASSERT_TRUE(ash_registry_on_wol_reg(&reg, &wreg, &ep_b, 0ULL, 1000300ULL));

    /* While target is online, WOL returns ALREADY_ONLINE */
    ash_rdv1_msg_t wreq;
    std::memset(&wreq, 0, sizeof(wreq));
    wreq.type       = ASH_RDV1_WOL_REQ;
    wreq.wol_prefix = 24u;
    std::strcpy(wreq.name, "wol-b");
    wreq.wol_ip[0] = 192u; wreq.wol_ip[1] = 168u; wreq.wol_ip[2] = 10u; wreq.wol_ip[3] = 50u;
    std::memcpy(wreq.wol_tok, tok, ASH_WOL_TOK_LEN);
    ash_wol_peer_t peers[ASH_WOL_MAX_PEERS];
    uint8_t npeers = 0u;
    EXPECT_EQ(ash_registry_handle_wol(&reg, &wreq, 2000000ULL, peers, &npeers), ASH_WOL_ALREADY_ONLINE);

    /* Once target expires offline and no neighbor is online, returns NO_NEIGHBOR */
    EXPECT_EQ(ash_registry_handle_wol(&reg, &wreq, 70000000ULL, peers, &npeers), ASH_WOL_NO_NEIGHBOR);

    /* Register peer A on TCP 443 in same public IP + same subnet -> dispatched to A */
    std::strcpy(reg_msg.name, "wol-a");
    ASSERT_TRUE(ash_ep_parse("192.168.10.12:44100", 0u, &reg_msg.cand[0]));
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &reg_msg, &ep_a, 77ULL, 70000000ULL, nullptr), ASH_STATUS_OK);
    EXPECT_EQ(ash_registry_handle_wol(&reg, &wreq, 70000100ULL, peers, &npeers), ASH_WOL_DISPATCHED);
    ASSERT_EQ(npeers, 1u);
    EXPECT_EQ(peers[0].tcp_conn_id, 77ULL);

    /* Target comes back online and disables WoL -> verifier cleared, WOL denied after offline */
    std::strcpy(reg_msg.name, "wol-b");
    reg_msg.host_flags = 0u;
    ASSERT_TRUE(ash_ep_parse("192.168.10.50:44100", 0u, &reg_msg.cand[0]));
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &reg_msg, &ep_b, 0ULL, 70000200ULL, nullptr), ASH_STATUS_OK);
    wreg.wol_enabled = 0u;
    wreg.wol_prefix  = 0u;
    std::memset(wreg.wol_verifier, 0, sizeof(wreg.wol_verifier));
    ASSERT_TRUE(ash_registry_on_wol_reg(&reg, &wreg, &ep_b, 0ULL, 70000300ULL));
    EXPECT_EQ(ash_registry_handle_wol(&reg, &wreq, 140000000ULL, peers, &npeers), ASH_WOL_DISABLED_OR_UNAUTH);

    /* Unknown target */
    std::strcpy(wreq.name, "never-registered");
    EXPECT_EQ(ash_registry_handle_wol(&reg, &wreq, 140000000ULL, peers, &npeers), ASH_WOL_UNKNOWN_TARGET);

    ash_registry_destroy(&reg);
}

/* Relay cluster (12-13): RELAYS answers list the live shared-pool nodes that can carry the session's tier, in node id
 * order (both endpoints of a session must get the same list), without the asking server itself or duplicates */
TEST(RelayCluster, ListRelaysKeepsLiveSharedPoolNodesInIdOrder) {
    ash_registry_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.allow_v1_unauth = true;
    cfg.host_ttl_us     = 60000000ULL;
    cfg.node_ttl_us     = 15000000ULL;
    ash_registry_t reg;
    ASSERT_TRUE(ash_registry_init(&reg, 64u, &cfg));

    const auto hb = [&](uint32_t id, const char *udp, uint8_t tier_max, uint16_t pool, uint64_t at_us) {
        ash_msg_node_hb_t h;
        std::memset(&h, 0, sizeof(h));
        h.node_id  = id;
        h.tier_max = tier_max;
        h.pool_id  = pool;
        if (udp != nullptr) {
            EXPECT_TRUE(ash_ep_parse(udp, 0u, &h.public_udp));
        }
        ash_registry_upsert_node(&reg, &h, at_us);
    };
    const uint64_t t = 100000000ULL;
    hb(9u, "203.0.113.9:44200", 3u, 0u, t);
    hb(2u, "198.51.100.2:44200", 3u, 0u, t);
    hb(5u, "192.0.2.5:5000", 0u, 0u, t);           /* free tier only */
    hb(7u, "192.0.2.7:44200", 3u, 12u, t);         /* dedicated enterprise pool: never in the shared list */
    hb(8u, nullptr, 3u, 0u, t);                    /* no usable UDP endpoint */
    hb(4u, "0.0.0.0:44200", 3u, 0u, t);            /* address not known */
    hb(6u, "198.51.100.2:44200", 3u, 0u, t);       /* same endpoint as node 2 */
    hb(3u, "192.0.2.3:44200", 3u, 0u, t - 20000000ULL);   /* last heard 20 s ago: past the 15 s ttl */

    ash_ep_t out[8];
    std::memset(out, 0, sizeof(out));
    ASSERT_EQ(ash_registry_list_relays(&reg, 0u, t + 1000ULL, nullptr, out, 8u), 3u);
    ash_ep_t want;
    ASSERT_TRUE(ash_ep_parse("198.51.100.2:44200", 0u, &want));
    EXPECT_TRUE(ash_ep_eq(&out[0], &want));
    ASSERT_TRUE(ash_ep_parse("192.0.2.5:5000", 0u, &want));
    EXPECT_TRUE(ash_ep_eq(&out[1], &want));
    ASSERT_TRUE(ash_ep_parse("203.0.113.9:44200", 0u, &want));
    EXPECT_TRUE(ash_ep_eq(&out[2], &want));
    EXPECT_EQ(out[0].proto, 17u);

    /* a VIP (tier 2) session: the free-only node 5 cannot carry it */
    ASSERT_EQ(ash_registry_list_relays(&reg, 2u, t + 1000ULL, nullptr, out, 8u), 2u);
    ASSERT_TRUE(ash_ep_parse("203.0.113.9:44200", 0u, &want));
    EXPECT_TRUE(ash_ep_eq(&out[1], &want));
    /* the asking server's own endpoint is left out; cap cuts the tail */
    ash_ep_t self;
    ASSERT_TRUE(ash_ep_parse("198.51.100.2:44200", 0u, &self));
    ASSERT_EQ(ash_registry_list_relays(&reg, 0u, t + 1000ULL, &self, out, 1u), 1u);
    ASSERT_TRUE(ash_ep_parse("192.0.2.5:5000", 0u, &want));
    EXPECT_TRUE(ash_ep_eq(&out[0], &want));
    /* every node goes quiet: nothing is listed */
    EXPECT_EQ(ash_registry_list_relays(&reg, 0u, t + 16000000ULL, nullptr, out, 8u), 0u);
    EXPECT_EQ(ash_registry_list_relays(&reg, 0u, t, nullptr, nullptr, 8u), 0u);
    ash_registry_destroy(&reg);
}

TEST(RelayCluster, SelectRelayRequiresUsableTcpEndpointWhenNeedTcp) {
    ash_registry_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.allow_v1_unauth = true;
    cfg.host_ttl_us     = 60000000ULL;
    cfg.node_ttl_us     = 15000000ULL;
    ash_registry_t reg;
    ASSERT_TRUE(ash_registry_init(&reg, 64u, &cfg));

    const uint64_t t = 100000000ULL;
    auto upsert = [&](uint32_t id, const char *udp, const char *tcp, uint16_t tcp_port_override,
                      uint32_t active_sessions, uint64_t at_us) {
        ash_msg_node_hb_t hb;
        std::memset(&hb, 0, sizeof(hb));
        hb.node_id         = id;
        hb.tier_max        = ASH_TIER_VIP;
        hb.pool_id         = 0u;
        hb.active_sessions = active_sessions;
        hb.cap_kbps        = 1000000u;
        if (udp != nullptr) {
            EXPECT_TRUE(ash_ep_parse(udp, 0u, &hb.public_udp));
        }
        if (tcp != nullptr) {
            EXPECT_TRUE(ash_ep_parse(tcp, 0u, &hb.public_tcp));
            hb.public_tcp.proto = 6u;
            if (tcp_port_override != 0xFFFFu) {
                hb.public_tcp.port = tcp_port_override;
            }
        }
        ash_registry_upsert_node(&reg, &hb, at_us);
    };

    upsert(1u, "198.51.100.1:44200", nullptr, 0xFFFFu, 0u, t);            /* UDP-only */
    upsert(2u, "198.51.100.2:44200", "0.0.0.0:44200", 0xFFFFu, 1u, t);    /* all-zero IPv4 TCP */
    upsert(3u, "198.51.100.3:44200", "[::]:44200", 0xFFFFu, 2u, t);       /* all-zero IPv6 TCP */
    upsert(4u, "198.51.100.4:44200", "198.51.100.4:443", 0u, 3u, t);      /* port 0 TCP */
    upsert(5u, "198.51.100.5:44200", "198.51.100.5:443", 0xFFFFu, 50u, t);/* usable TCP, higher load */

    ash_ep_t sel_udp, sel_tcp, want_udp, want_tcp;
    ASSERT_TRUE(ash_registry_select_relay(&reg, ASH_TIER_FREE, 0u, false, t + 1000ULL, &sel_udp, &sel_tcp));
    ASSERT_TRUE(ash_ep_parse("198.51.100.1:44200", 0u, &want_udp));
    EXPECT_TRUE(ash_ep_eq(&sel_udp, &want_udp));

    ASSERT_TRUE(ash_registry_select_relay(&reg, ASH_TIER_FREE, 0u, true, t + 1000ULL, &sel_udp, &sel_tcp));
    ASSERT_TRUE(ash_ep_parse("198.51.100.5:44200", 0u, &want_udp));
    ASSERT_TRUE(ash_ep_parse("198.51.100.5:443", 0u, &want_tcp));
    EXPECT_TRUE(ash_ep_eq(&sel_udp, &want_udp));
    EXPECT_TRUE(ash_ep_eq(&sel_tcp, &want_tcp));

    /* When only nodes 1..4 remain alive (node 5 expired), need_tcp must return false */
    for (uint32_t id = 1u; id <= 4u; ++id) {
        char udp_str[32];
        std::snprintf(udp_str, sizeof(udp_str), "198.51.100.%u:44200", id);
        if (id == 1u) upsert(1u, udp_str, nullptr, 0xFFFFu, 0u, t + 16000000ULL);
        if (id == 2u) upsert(2u, udp_str, "0.0.0.0:44200", 0xFFFFu, 1u, t + 16000000ULL);
        if (id == 3u) upsert(3u, udp_str, "[::]:44200", 0xFFFFu, 2u, t + 16000000ULL);
        if (id == 4u) upsert(4u, udp_str, "198.51.100.4:443", 0u, 3u, t + 16000000ULL);
    }
    EXPECT_FALSE(ash_registry_select_relay(&reg, ASH_TIER_FREE, 0u, true, t + 16001000ULL, &sel_udp, &sel_tcp));
    EXPECT_TRUE(ash_registry_select_relay(&reg, ASH_TIER_FREE, 0u, false, t + 16001000ULL, &sel_udp, &sel_tcp));

    ash_registry_destroy(&reg);
}

TEST(RegistryAndAuth, TcpRebindMarksChangedAndV2UdpRecoveryResetsNatBlocked) {
    ash_registry_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.allow_v1_unauth = true;
    cfg.host_ttl_us     = 60000000ULL;
    ash_registry_t reg;
    ASSERT_TRUE(ash_registry_init(&reg, 256u, &cfg));

    ash_ep_t from;
    ASSERT_TRUE(ash_ep_parse("203.0.113.50:44100", 0u, &from));

    ash_rdv1_msg_t r1;
    std::memset(&r1, 0, sizeof(r1));
    r1.type = ASH_RDV1_REG;
    std::strcpy(r1.name, "rebind-v1");
    bool changed = false;
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &r1, &from, 0ULL, 1000000ULL, &changed), ASH_STATUS_OK);
    EXPECT_TRUE(changed);
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &r1, &from, 0ULL, 2000000ULL, &changed), ASH_STATUS_OK);
    EXPECT_FALSE(changed);
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &r1, &from, 101ULL, 3000000ULL, &changed), ASH_STATUS_OK);
    EXPECT_TRUE(changed);
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &r1, &from, 202ULL, 4000000ULL, &changed), ASH_STATUS_OK);
    EXPECT_TRUE(changed);
    ASSERT_EQ(ash_registry_on_reg_v1(&reg, &r1, &from, 0ULL, 5000000ULL, &changed), ASH_STATUS_OK);
    EXPECT_TRUE(changed);

    /* Number ownership: changing tcp_conn_id bypasses keepalive fast-path and marks changed=true after proof */
    uint8_t seed[32], pub[32], sec[64];
    std::memset(seed, 0x3C, sizeof(seed));
    ash_ed25519_keypair(seed, pub, sec);
    ash_rdv1_msg_t num;
    std::memset(&num, 0, sizeof(num));
    num.type = ASH_RDV1_REG;
    std::strcpy(num.name, "500000001");
    uint8_t nonce[ASH_OWN_NONCE_LEN];
    ASSERT_EQ(ash_registry_on_reg_number(&reg, &num, &from, 0ULL, 10000000ULL, true, &changed, nullptr, nonce),
              ASH_NUMBER_CHALLENGE);
    ash_rdv1_msg_t num_proof = num;
    ASSERT_TRUE(ash_rdv1_own_sign(&num_proof, nonce, pub, sec));
    ASSERT_EQ(ash_registry_on_reg_number(&reg, &num_proof, &from, 0ULL, 11000000ULL, true, &changed, nullptr, nonce),
              ASH_NUMBER_REGISTERED);
    EXPECT_TRUE(changed);
    ASSERT_EQ(ash_registry_on_reg_number(&reg, &num, &from, 0ULL, 12000000ULL, true, &changed, nullptr, nonce),
              ASH_NUMBER_REGISTERED);
    EXPECT_FALSE(changed);
    /* Same IP:port but now on TCP conn 55 -> keepalive rejected, full proof gives changed=true */
    ASSERT_EQ(ash_registry_on_reg_number(&reg, &num, &from, 55ULL, 13000000ULL, true, &changed, nullptr, nonce),
              ASH_NUMBER_CHALLENGE);
    num_proof = num;
    ASSERT_TRUE(ash_rdv1_own_sign(&num_proof, nonce, pub, sec));
    ASSERT_EQ(ash_registry_on_reg_number(&reg, &num_proof, &from, 55ULL, 14000000ULL, true, &changed, nullptr, nonce),
              ASH_NUMBER_REGISTERED);
    EXPECT_TRUE(changed);

    /* v2 registration: TCP sets ASH_NAT_UDP_BLOCKED; UDP recovery with ASH_NAT_UNKNOWN resets it */
    ash_msg_reg_v2_t r2;
    std::memset(&r2, 0, sizeof(r2));
    r2.nat_type = ASH_NAT_UNKNOWN;
    r2.ts_ms    = 1000ULL;
    std::strcpy(r2.name, "v2-recover-host");
    ash_reg_v2_sign(&r2, sec);
    ASSERT_EQ(ash_registry_on_reg_v2(&reg, &r2, &from, 77ULL, 20000000ULL, 1000ULL, nullptr), ASH_STATUS_OK);
    ash_host_entry_t snap;
    ASSERT_TRUE(ash_registry_lookup_host(&reg, "v2-recover-host", 20001000ULL, &snap));
    EXPECT_EQ(snap.nat_type, (uint8_t)ASH_NAT_UDP_BLOCKED);

    r2.ts_ms = 2000ULL;
    ash_reg_v2_sign(&r2, sec);
    ASSERT_EQ(ash_registry_on_reg_v2(&reg, &r2, &from, 0ULL, 21000000ULL, 2000ULL, nullptr), ASH_STATUS_OK);
    ASSERT_TRUE(ash_registry_lookup_host(&reg, "v2-recover-host", 21001000ULL, &snap));
    EXPECT_EQ(snap.nat_type, (uint8_t)ASH_NAT_UNKNOWN);
    EXPECT_EQ(snap.tcp_conn_id, 0ULL);

    /* Non-blocked probed NAT type (e.g. OPEN_CONE) stays intact when subsequent UDP reg carries ASH_NAT_UNKNOWN */
    r2.nat_type = ASH_NAT_OPEN_CONE;
    r2.ts_ms    = 3000ULL;
    ash_reg_v2_sign(&r2, sec);
    ASSERT_EQ(ash_registry_on_reg_v2(&reg, &r2, &from, 0ULL, 22000000ULL, 3000ULL, nullptr), ASH_STATUS_OK);
    r2.nat_type = ASH_NAT_UNKNOWN;
    r2.ts_ms    = 4000ULL;
    ash_reg_v2_sign(&r2, sec);
    ASSERT_EQ(ash_registry_on_reg_v2(&reg, &r2, &from, 0ULL, 23000000ULL, 4000ULL, nullptr), ASH_STATUS_OK);
    ASSERT_TRUE(ash_registry_lookup_host(&reg, "v2-recover-host", 23001000ULL, &snap));
    EXPECT_EQ(snap.nat_type, (uint8_t)ASH_NAT_OPEN_CONE);

    ash_registry_destroy(&reg);
}

TEST(CommercialRelay, RelayTableSessionLegInfoTracksHostAndClientTcpAndRebind) {
    ash_relay_cfg_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.sess_ttl_us          = 10000000ULL;
    cfg.stateless_window_min = 30u;
    std::memset(cfg.cluster_secret, 0x91, sizeof(cfg.cluster_secret));

    ash_relay_table_t rt;
    ASSERT_TRUE(ash_relay_init(&rt, 256u, &cfg));

    bool uses_tcp = true;
    char hname[ASH_MAX_NAME_LEN + 1u];
    std::strcpy(hname, "sentinel");
    EXPECT_FALSE(ash_relay_get_session_leg_info(nullptr, 1u, 1000ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_FALSE(uses_tcp);
    EXPECT_EQ(hname[0], '\0');
    EXPECT_FALSE(ash_relay_get_session_leg_info(&rt, 0u, 1000ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_FALSE(ash_relay_get_session_leg_info(&rt, 0x123456u, 1000ULL, &uses_tcp, hname, sizeof(hname)));

    ash_ep_t h_ep, c_ep, h_ep2;
    ASSERT_TRUE(ash_ep_parse("198.51.100.10:44100", 0u, &h_ep));
    ASSERT_TRUE(ash_ep_parse("203.0.113.20:55100", 0u, &c_ep));
    ASSERT_TRUE(ash_ep_parse("198.51.100.11:44100", 0u, &h_ep2));

    const uint64_t t0 = 5000000ULL;
    uint32_t s_udp = 0u, s_htcp = 0u, s_ctcp = 0u, s_pref = 0u;
    uint32_t th = 0u, tc = 0u, th_pref = 0u, tc_pref = 0u;

    ASSERT_TRUE(ash_relay_create_session(&rt, "host-udp", 1u, &h_ep, 0ULL, &c_ep, 0ULL,
                                         ASH_TIER_FREE, 0u, 0u, t0, 100u, &s_udp, &th, &tc));
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_udp, t0 + 1000ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_FALSE(uses_tcp);
    EXPECT_STREQ(hname, "host-udp");

    /* Client packet arrives over TCP -> uses_tcp flips true; back to UDP -> false */
    uint8_t pl[16] = { 1, 2, 3, 4 };
    uint8_t pkt[ASH_RELAY_HDR_BYTES + sizeof(pl)];
    size_t plen = ash_relay_wrap(pkt, sizeof(pkt), s_udp, tc, pl, sizeof(pl));
    EXPECT_EQ(ash_relay_on_packet(&rt, pkt, plen, &c_ep, 33ULL, t0 + 2000ULL, 100u).kind, ASH_ROUTE_UDP);
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_udp, t0 + 2500ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_TRUE(uses_tcp);

    plen = ash_relay_wrap(pkt, sizeof(pkt), s_udp, tc, pl, sizeof(pl));
    EXPECT_EQ(ash_relay_on_packet(&rt, pkt, plen, &c_ep, 0ULL, t0 + 3000ULL, 100u).kind, ASH_ROUTE_UDP);
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_udp, t0 + 3500ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_FALSE(uses_tcp);

    /* Host rebind onto TCP -> uses_tcp flips true; rebind back to UDP -> false */
    ash_relay_on_host_rebind(&rt, "host-udp", &h_ep2, 44ULL, t0 + 4000ULL);
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_udp, t0 + 4500ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_TRUE(uses_tcp);

    ash_relay_on_host_rebind(&rt, "host-udp", &h_ep, 0ULL, t0 + 5000ULL);
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_udp, t0 + 5500ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_FALSE(uses_tcp);

    /* Host TCP at creation */
    ASSERT_TRUE(ash_relay_create_session(&rt, "host-htcp", 2u, &h_ep, 11ULL, &c_ep, 0ULL,
                                         ASH_TIER_FREE, 0u, 0u, t0, 100u, &s_htcp, &th_pref, &tc_pref));
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_htcp, t0 + 1000ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_TRUE(uses_tcp);
    EXPECT_STREQ(hname, "host-htcp");

    /* Client TCP at creation */
    ASSERT_TRUE(ash_relay_create_session(&rt, "host-ctcp", 3u, &h_ep, 0ULL, &c_ep, 22ULL,
                                         ASH_TIER_FREE, 0u, 0u, t0, 100u, &s_ctcp, &th_pref, &tc_pref));
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_ctcp, t0 + 1000ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_TRUE(uses_tcp);
    EXPECT_STREQ(hname, "host-ctcp");

    /* ash_relay_mark_prefer_tcp sets ASH_SESS_F_PREFER_TCP permanently on the session */
    ASSERT_TRUE(ash_relay_create_session(&rt, "host-pref", 4u, &h_ep, 0ULL, &c_ep, 0ULL,
                                         ASH_TIER_FREE, 0u, 0u, t0, 100u, &s_pref, &th_pref, &tc_pref));
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_pref, t0 + 1000ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_FALSE(uses_tcp);
    ash_relay_mark_prefer_tcp(&rt, s_pref);
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_pref, t0 + 1000ULL, &uses_tcp, hname, sizeof(hname)));
    EXPECT_TRUE(uses_tcp);

    /* Truncated buffer cap check */
    char tiny[5];
    ASSERT_TRUE(ash_relay_get_session_leg_info(&rt, s_pref, t0 + 1000ULL, &uses_tcp, tiny, sizeof(tiny)));
    EXPECT_STREQ(tiny, "host");

    /* Expiration check */
    EXPECT_FALSE(ash_relay_get_session_leg_info(&rt, s_pref, t0 + cfg.sess_ttl_us + 1ULL,
                                                &uses_tcp, hname, sizeof(hname)));

    ash_relay_destroy(&rt);
}
