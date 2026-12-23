#include "ash_account.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ASHA_MAGIC_0 'A'
#define ASHA_MAGIC_1 'S'
#define ASHA_MAGIC_2 'H'
#define ASHA_MAGIC_3 'A'
#define ASHA_VERSION_1 1u
#define ASHA_VERSION_2 2u
#define ASHA_VERSION 3u

#define ASHM_MAGIC_0 'A'
#define ASHM_MAGIC_1 'S'
#define ASHM_MAGIC_2 'H'
#define ASHM_MAGIC_3 'M'
#define ASHM_VERSION 1u

#define ASHG_MAGIC_0 'A'
#define ASHG_MAGIC_1 'S'
#define ASHG_MAGIC_2 'H'
#define ASHG_MAGIC_3 'G'
#define ASHG_VERSION 1u

#define ASHS_MAGIC_0 'A'
#define ASHS_MAGIC_1 'S'
#define ASHS_MAGIC_2 'H'
#define ASHS_MAGIC_3 'S'
#define ASHS_VERSION 1u

#define ASH_SHARD_COUNT 256u

#define ACC_OTP_CAP        4096u
#define ACC_TICKET_CAP     2048u
#define ACC_IP_RL_CAP      4096u
#define ACC_EMAIL_RL_CAP   4096u
#define ACC_MAIL_QUEUE_CAP   64u

#define ACC_SEND_IP_MAX      5u
#define ACC_SEND_IP_WIN_MS   (10ULL * 60ULL * 1000ULL)
#define ACC_SEND_DAY_MAX     10u
#define ACC_SEND_DAY_WIN_MS  (24ULL * 60ULL * 60ULL * 1000ULL)
#define ACC_AUTH_IP_MAX      15u
#define ACC_AUTH_IP_WIN_MS   (60ULL * 1000ULL)

typedef struct {
    bool                    used;
    bool                    revoked;
    ash_acc_revoke_reason_t revoke_reason;
    bool                    keep_signed_in;
    char                    device_id[ASH_ACC_DEV_ID_MAX];
    char                    device_name[ASH_ACC_DEV_NAME_MAX];
    char                    device_code[ASH_ACC_DEV_CODE_MAX];
    char                    platform[ASH_ACC_PLATFORM_MAX];
    char                    session_id[ASH_ACC_ID_STR_MAX];
    uint8_t                 access_hash[ASH_SHA256_BYTES];
    uint8_t                 refresh_hash[ASH_SHA256_BYTES];
    uint64_t                access_exp_ms;
    uint64_t                refresh_exp_ms;
    uint64_t                last_seen_ms;
} ash_acc_device_t;

typedef struct {
    uint8_t             account_id[ASH_ACC_ID_BYTES];
    uint64_t            email_hash;
    uint8_t             shard_id;
    char                email[ASH_ACC_EMAIL_MAX];
    uint64_t            created_at_ms;
    ash_acc_kdf_t       kdf;
    uint8_t             srv_salt[ASH_ACC_SRV_SALT_LEN];
    uint8_t             srv_verifier_hash[ASH_SHA256_BYTES];
    uint32_t            cfg_key_epoch;
    uint16_t            cfg_env_len;
    uint8_t            *cfg_env;

    /* D1-03 secrets envelope metadata & proof verifier */
    bool                sec_configured;
    uint32_t            sec_key_epoch;
    ash_acc_kdf_t       sec_kdf;
    uint8_t             sec_proof_verifier[ASH_SHA256_BYTES];
    uint16_t            sec_pass_env_len;
    uint8_t            *sec_pass_env;
    uint16_t            sec_rec_env_len;
    uint8_t            *sec_rec_env;

    /* Dynamic per-account device session table (unbounded when max_devices_per_account == 0) */
    ash_acc_device_t   *devices;
    uint32_t            device_count;
    uint32_t            device_cap;

    /* D1-02 variable-length devices sync slots */
    uint64_t            dev_sync_seq;
    uint64_t            dev_min_retained_seq;
    uint32_t            dev_count;
    uint32_t            dev_cap;
    ash_sync_dev_slot_t *devs;

    /* X-03 variable-length settings sync slots */
    ash_sync_cfg_slot_t cfg_basic;
    ash_sync_cfg_slot_t cfg_advanced;

    /* D1-03 variable-length secrets sync slots */
    uint64_t            sec_sync_seq;
    uint64_t            sec_min_retained_seq;
    uint32_t            sec_count;
    uint32_t            sec_cap;
    ash_sync_sec_slot_t *sec_items;
} ash_acc_t;

typedef struct {
    bool                  active;
    bool                  is_decoy;
    uint64_t              email_hash;
    ash_acc_otp_purpose_t purpose;
    uint8_t               otp_hmac[ASH_SHA256_BYTES];
    uint64_t              created_ms;
    uint64_t              expire_ms;
    uint8_t               attempts_left;
} ash_acc_otp_t;

typedef struct {
    bool     active;
    uint64_t email_hash;
    uint8_t  ticket_hash[ASH_SHA256_BYTES];
    uint64_t created_ms;
    uint64_t expire_ms;
} ash_acc_ticket_t;

typedef struct {
    bool     used;
    uint64_t tag;
    uint64_t last_used_ms;
    uint64_t send_win_start_ms;
    uint32_t send_count;
    uint64_t auth_win_start_ms;
    uint32_t auth_count;
} ash_acc_ip_rl_t;

typedef struct {
    bool     used;
    uint64_t email_hash;
    uint64_t last_used_ms;
    uint64_t last_send_ms;
    uint64_t day_win_start_ms;
    uint32_t day_send_count;
    uint32_t fail_streak;
    uint64_t backoff_until_ms;
} ash_acc_email_rl_t;

typedef struct {
    char                  email[ASH_ACC_EMAIL_MAX];
    ash_acc_otp_purpose_t purpose;
    char                  code6[8];
} ash_acc_mail_job_t;

struct ash_account_svc_s {
    ash_account_cfg_t cfg;
    char              db_path[1024];
    char              shards_dir[1036];
    uint32_t          pbkdf2_iters;

    ash_mutex_t       persist_mu;
    ash_mutex_t       mu;

    ash_mutex_t       mail_mu;
    ash_cond_t        mail_cond;
    ash_thread_t      mail_thread;
    bool              mail_started;
    bool              mail_stop;
    ash_acc_mail_job_t mail_q[ACC_MAIL_QUEUE_CAP];
    uint32_t          mail_head;
    uint32_t          mail_count;

    uint8_t           sip_key[16];
    uint8_t           prelogin_secret[16];
    uint8_t           otp_secret[16];

    ash_acc_t       **accounts;
    uint32_t          account_count;
    uint32_t          account_cap;

    /* Open-addressing hash index storing (index_in_accounts + 1), 0 = empty */
    uint32_t         *email_buckets;
    uint32_t          bucket_cap;

    ash_acc_otp_t      *otps;
    ash_acc_ticket_t   *tickets;
    ash_acc_ip_rl_t    *ip_rl;
    ash_acc_email_rl_t *email_rl;

    uint64_t          mut_gen;
    bool              sync_dirty;
    uint64_t          sync_dirty_gen;
    uint64_t          sync_dirty_since_ms;
    bool              soft_dirty;
    uint64_t          soft_dirty_gen;
    uint64_t          last_soft_flush_ms;

    bool              has_persisted_store;
    bool              dirty_manifest;
    bool              dirty_global;
    uint64_t          dirty_shards[4];
    uint64_t          shard_dirty_gen[ASH_SHARD_COUNT];
    uint64_t          manifest_disk_bytes;
    uint64_t          global_disk_bytes;
    uint64_t          shard_disk_bytes[ASH_SHARD_COUNT];

    ash_atomic_u64    auth_failures_total;
    ash_atomic_u64    rate_limited_total;
    ash_atomic_u64    mail_failed_total;
    /* Total on-disk byte count across <db_path>.shards/ as last loaded or written. */
    ash_atomic_u64    db_bytes;
    ash_atomic_u64    persist_failures_total;
};

/* ---------------- Generic helpers ---------------- */

static void set_detail(ash_acc_err_detail_t *d, ash_acc_err_t code, int32_t rem, uint32_t retry_s) {
    if (d != NULL) {
        d->code = code;
        d->remaining_attempts = rem;
        d->retry_after_sec = retry_s;
    }
}

static uint64_t svc_now_ms(const ash_account_svc_t *svc) {
    if ((svc != NULL) && (svc->cfg.now_ms_fn != NULL)) {
        return svc->cfg.now_ms_fn(svc->cfg.user_ctx);
    }
    return ash_wall_ms();
}

static bool has_ctl_chars(const char *s, size_t max_len_excl) {
    if (s == NULL) return true;
    size_t n = 0u;
    while (s[n] != '\0') {
        uint8_t c = (uint8_t)s[n];
        if ((c < 0x20u) || (c == 0x7Fu)) return true;
        ++n;
        if (n >= max_len_excl) return true;
    }
    return false;
}

static uint64_t email_siphash(const ash_account_svc_t *svc, const char *email_norm) {
    return ash_siphash24(svc->sip_key, email_norm, strlen(email_norm));
}

static uint64_t ip_tag(const ash_account_svc_t *svc, const char *client_ip) {
    if ((client_ip == NULL) || (client_ip[0] == '\0')) return 0ULL;
    ash_ep_t ep;
    if (ash_ep_parse(client_ip, 1u, &ep)) {
        if (ep.fam == 4u) {
            return ash_siphash24(svc->sip_key, ep.ip, 4u);
        }
        if (ep.fam == 6u) {
            return ash_siphash24(svc->sip_key, ep.ip, 8u); /* /64 prefix */
        }
    }
    return ash_siphash24(svc->sip_key, client_ip, strlen(client_ip));
}

static void free_cfg_slot(ash_sync_cfg_slot_t *slot) {
    if (slot == NULL) return;
    if (slot->ct != NULL) {
        ash_secure_zero(slot->ct, slot->ct_len);
        free(slot->ct);
        slot->ct = NULL;
    }
    memset(slot, 0, sizeof(*slot));
}

static void free_dev_slots(ash_acc_t *acc) {
    if (acc->devs != NULL) {
        for (uint32_t i = 0u; i < acc->dev_count; ++i) {
            if (acc->devs[i].ct != NULL) {
                ash_secure_zero(acc->devs[i].ct, acc->devs[i].ct_len);
                free(acc->devs[i].ct);
            }
        }
        free(acc->devs);
        acc->devs = NULL;
    }
    acc->dev_count = 0u;
    acc->dev_cap = 0u;
}

static void free_sec_slots(ash_acc_t *acc) {
    if (acc->sec_items != NULL) {
        for (uint32_t i = 0u; i < acc->sec_count; ++i) {
            if (acc->sec_items[i].ct != NULL) {
                ash_secure_zero(acc->sec_items[i].ct, acc->sec_items[i].ct_len);
                free(acc->sec_items[i].ct);
            }
        }
        free(acc->sec_items);
        acc->sec_items = NULL;
    }
    acc->sec_count = 0u;
    acc->sec_cap = 0u;
}

static uint8_t shard_index_for_email(const char *email_norm) {
    uint32_t h = 2166136261u;
    for (const uint8_t *p = (const uint8_t *)email_norm; *p != '\0'; ++p) {
        h ^= *p;
        h *= 16777619u;
    }
    return (uint8_t)(h & 0xFFu);
}

static void mark_shard_dirty_locked(ash_account_svc_t *svc, uint8_t shard_id) {
    svc->dirty_shards[shard_id >> 6u] |= (1ULL << (shard_id & 63u));
    svc->shard_dirty_gen[shard_id] = svc->mut_gen;
}

static bool is_shard_dirty(const uint64_t dirty_shards[4], uint8_t shard_id) {
    return (dirty_shards[shard_id >> 6u] & (1ULL << (shard_id & 63u))) != 0ULL;
}

static void clear_shard_dirty_locked(ash_account_svc_t *svc, uint8_t shard_id) {
    svc->dirty_shards[shard_id >> 6u] &= ~(1ULL << (shard_id & 63u));
}

static bool any_dirty_shard(const uint64_t dirty_shards[4]) {
    return (dirty_shards[0] | dirty_shards[1] | dirty_shards[2] | dirty_shards[3]) != 0ULL;
}

static uint64_t compute_total_disk_bytes(const ash_account_svc_t *svc) {
    uint64_t total = svc->manifest_disk_bytes + svc->global_disk_bytes;
    for (uint32_t i = 0u; i < ASH_SHARD_COUNT; ++i) {
        total += svc->shard_disk_bytes[i];
    }
    return total;
}

static void free_account(ash_acc_t *acc) {
    if (acc == NULL) return;
    if (acc->cfg_env != NULL) {
        ash_secure_zero(acc->cfg_env, acc->cfg_env_len);
        free(acc->cfg_env);
        acc->cfg_env = NULL;
    }
    if (acc->sec_pass_env != NULL) {
        ash_secure_zero(acc->sec_pass_env, acc->sec_pass_env_len);
        free(acc->sec_pass_env);
        acc->sec_pass_env = NULL;
    }
    if (acc->sec_rec_env != NULL) {
        ash_secure_zero(acc->sec_rec_env, acc->sec_rec_env_len);
        free(acc->sec_rec_env);
        acc->sec_rec_env = NULL;
    }
    if (acc->devices != NULL) {
        ash_secure_zero(acc->devices, (size_t)acc->device_cap * sizeof(ash_acc_device_t));
        free(acc->devices);
        acc->devices = NULL;
    }
    acc->device_count = 0u;
    acc->device_cap = 0u;
    free_dev_slots(acc);
    free_cfg_slot(&acc->cfg_basic);
    free_cfg_slot(&acc->cfg_advanced);
    free_sec_slots(acc);
    ash_secure_zero(acc, sizeof(*acc));
    free(acc);
}

/* ---------------- Hash index for accounts ---------------- */

static bool rebuild_email_index(ash_account_svc_t *svc, uint32_t new_cap) {
    uint32_t *nb = (uint32_t *)calloc(new_cap, sizeof(uint32_t));
    if (nb == NULL) return false;
    uint32_t mask = new_cap - 1u;
    for (uint32_t i = 0u; i < svc->account_count; ++i) {
        uint32_t pos = (uint32_t)(svc->accounts[i]->email_hash & mask);
        while (nb[pos] != 0u) {
            pos = (pos + 1u) & mask;
        }
        nb[pos] = i + 1u;
    }
    free(svc->email_buckets);
    svc->email_buckets = nb;
    svc->bucket_cap = new_cap;
    return true;
}

static ash_acc_t *find_account_by_email_hash(const ash_account_svc_t *svc,
                                             uint64_t h,
                                             const char *email_norm,
                                             uint32_t *out_idx) {
    if ((svc->email_buckets == NULL) || (svc->bucket_cap == 0u)) return NULL;
    uint32_t mask = svc->bucket_cap - 1u;
    uint32_t pos = (uint32_t)(h & mask);
    for (uint32_t step = 0u; step < svc->bucket_cap; ++step) {
        uint32_t entry = svc->email_buckets[pos];
        if (entry == 0u) return NULL;
        uint32_t idx = entry - 1u;
        if ((idx < svc->account_count) &&
            (svc->accounts[idx]->email_hash == h) &&
            (strcmp(svc->accounts[idx]->email, email_norm) == 0)) {
            if (out_idx != NULL) *out_idx = idx;
            return svc->accounts[idx];
        }
        pos = (pos + 1u) & mask;
    }
    return NULL;
}

static bool insert_account(ash_account_svc_t *svc, ash_acc_t *acc) {
    if (svc->account_count >= svc->account_cap) {
        uint32_t ncap = (svc->account_cap == 0u) ? 64u : (svc->account_cap * 2u);
        if (ncap < svc->account_cap) return false;
        ash_acc_t **na = (ash_acc_t **)realloc(svc->accounts, (size_t)ncap * sizeof(ash_acc_t *));
        if (na == NULL) return false;
        svc->accounts = na;
        svc->account_cap = ncap;
    }
    if ((svc->bucket_cap == 0u) || (((svc->account_count + 1u) * 10u) >= (svc->bucket_cap * 7u))) {
        uint32_t nb = (svc->bucket_cap == 0u) ? 128u : (svc->bucket_cap * 2u);
        if (nb < svc->bucket_cap) return false;
        if (!rebuild_email_index(svc, nb)) return false;
    }
    uint32_t idx = svc->account_count;
    svc->accounts[idx] = acc;
    svc->account_count++;
    uint32_t mask = svc->bucket_cap - 1u;
    uint32_t pos = (uint32_t)(acc->email_hash & mask);
    while (svc->email_buckets[pos] != 0u) {
        pos = (pos + 1u) & mask;
    }
    svc->email_buckets[pos] = idx + 1u;
    return true;
}

/* ---------------- Binary snapshot ("ASHA" v1) ---------------- */

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    bool     oom;
} ash_buf_t;

static void buf_reserve(ash_buf_t *b, size_t extra) {
    if (b->oom) return;
    if (extra > (SIZE_MAX - b->len)) {
        b->oom = true;
        return;
    }
    size_t need = b->len + extra;
    if (need <= b->cap) return;
    size_t ncap = (b->cap == 0u) ? 4096u : b->cap;
    while (ncap < need) {
        if (ncap > (SIZE_MAX / 2u)) {
            b->oom = true;
            return;
        }
        ncap *= 2u;
    }
    uint8_t *np = (uint8_t *)realloc(b->data, ncap);
    if (np == NULL) {
        b->oom = true;
        return;
    }
    b->data = np;
    b->cap = ncap;
}

static void buf_put_bytes(ash_buf_t *b, const void *p, size_t n) {
    if ((n == 0u) || b->oom) return;
    buf_reserve(b, n);
    if (b->oom) return;
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

static void buf_put_u8(ash_buf_t *b, uint8_t v) {
    buf_put_bytes(b, &v, 1u);
}

static void buf_put_u16(ash_buf_t *b, uint16_t v) {
    uint8_t tmp[2];
    ash_put_be16(tmp, v);
    buf_put_bytes(b, tmp, 2u);
}

static void buf_put_u32(ash_buf_t *b, uint32_t v) {
    uint8_t tmp[4];
    ash_put_be32(tmp, v);
    buf_put_bytes(b, tmp, 4u);
}

static void buf_put_u64(ash_buf_t *b, uint64_t v) {
    uint8_t tmp[8];
    ash_put_be64(tmp, v);
    buf_put_bytes(b, tmp, 8u);
}

static void buf_put_str_u8(ash_buf_t *b, const char *s) {
    size_t n = strlen(s);
    if (n > 255u) n = 255u;
    buf_put_u8(b, (uint8_t)n);
    buf_put_bytes(b, s, n);
}

static void buf_put_str_u16(ash_buf_t *b, const char *s) {
    size_t n = strlen(s);
    if (n > 65535u) n = 65535u;
    buf_put_u16(b, (uint16_t)n);
    buf_put_bytes(b, s, n);
}

static void serialize_cfg_slot(ash_buf_t *b, const ash_sync_cfg_slot_t *s) {
    buf_put_u8(b, s->present ? 1u : 0u);
    if (!s->present) return;
    buf_put_u32(b, s->key_epoch);
    buf_put_u64(b, s->version);
    buf_put_u16(b, (s->schema_version != 0u) ? s->schema_version : (uint16_t)1u);
    buf_put_u64(b, s->updated_at_ms);
    buf_put_str_u8(b, s->updated_by_device);
    buf_put_str_u8(b, s->last_mutation_id);
    buf_put_u32(b, s->ct_len);
    if (s->ct_len > 0u) buf_put_bytes(b, s->ct, s->ct_len);
}

static void serialize_account_record(ash_buf_t *out, const ash_acc_t *a, bool u32_active_slots) {
    buf_put_bytes(out, a->account_id, ASH_ACC_ID_BYTES);
    buf_put_str_u16(out, a->email);
    buf_put_u64(out, a->created_at_ms);

    buf_put_u8(out, a->kdf.alg);
    buf_put_bytes(out, a->kdf.salt, ASH_ACC_KDF_SALT_LEN);
    buf_put_u32(out, a->kdf.m_kib);
    buf_put_u32(out, a->kdf.t);
    buf_put_u32(out, a->kdf.p);

    buf_put_bytes(out, a->srv_salt, ASH_ACC_SRV_SALT_LEN);
    buf_put_bytes(out, a->srv_verifier_hash, ASH_SHA256_BYTES);

    buf_put_u32(out, a->cfg_key_epoch);
    buf_put_u16(out, a->cfg_env_len);
    if (a->cfg_env_len > 0u) buf_put_bytes(out, a->cfg_env, a->cfg_env_len);

    buf_put_u8(out, a->sec_configured ? 1u : 0u);
    buf_put_u32(out, a->sec_key_epoch);
    buf_put_u8(out, a->sec_kdf.alg);
    buf_put_bytes(out, a->sec_kdf.salt, ASH_ACC_KDF_SALT_LEN);
    buf_put_u32(out, a->sec_kdf.m_kib);
    buf_put_u32(out, a->sec_kdf.t);
    buf_put_u32(out, a->sec_kdf.p);
    buf_put_bytes(out, a->sec_proof_verifier, ASH_SHA256_BYTES);
    buf_put_u16(out, a->sec_pass_env_len);
    if (a->sec_pass_env_len > 0u) buf_put_bytes(out, a->sec_pass_env, a->sec_pass_env_len);
    buf_put_u16(out, a->sec_rec_env_len);
    if (a->sec_rec_env_len > 0u) buf_put_bytes(out, a->sec_rec_env, a->sec_rec_env_len);

    uint32_t active_slots = 0u;
    for (uint32_t j = 0u; j < a->device_count; ++j) {
        if (a->devices[j].used) active_slots++;
    }
    if (u32_active_slots) {
        buf_put_u32(out, active_slots);
    } else {
        buf_put_u8(out, (active_slots > 255u) ? (uint8_t)255u : (uint8_t)active_slots);
    }
    uint32_t emitted = 0u;
    for (uint32_t j = 0u; j < a->device_count; ++j) {
        const ash_acc_device_t *d = &a->devices[j];
        if (!d->used) continue;
        if (!u32_active_slots && (emitted >= 255u)) break;
        emitted++;
        buf_put_str_u8(out, d->device_id);
        buf_put_str_u8(out, d->device_name);
        buf_put_str_u8(out, d->device_code);
        buf_put_str_u8(out, d->platform);
        buf_put_str_u8(out, d->session_id);
        buf_put_bytes(out, d->access_hash, ASH_SHA256_BYTES);
        buf_put_bytes(out, d->refresh_hash, ASH_SHA256_BYTES);
        buf_put_u64(out, d->access_exp_ms);
        buf_put_u64(out, d->refresh_exp_ms);
        buf_put_u64(out, d->last_seen_ms);
        buf_put_u8(out, d->revoked ? 1u : 0u);
        buf_put_u8(out, (uint8_t)d->revoke_reason);
        buf_put_u8(out, d->keep_signed_in ? 1u : 0u);
    }

    buf_put_u64(out, a->dev_sync_seq);
    buf_put_u64(out, a->dev_min_retained_seq);
    buf_put_u32(out, a->dev_count);
    for (uint32_t j = 0u; j < a->dev_count; ++j) {
        const ash_sync_dev_slot_t *s = &a->devs[j];
        buf_put_bytes(out, s->record_id, ASH_ACC_ID_BYTES);
        buf_put_u32(out, s->key_epoch);
        buf_put_u64(out, s->version);
        buf_put_u64(out, s->sync_seq);
        buf_put_u8(out, s->deleted ? 1u : 0u);
        buf_put_u64(out, s->deleted_at_ms);
        buf_put_u64(out, s->updated_at_ms);
        buf_put_str_u8(out, s->updated_by_device);
        buf_put_str_u8(out, s->last_mutation_id);
        buf_put_u16(out, s->ct_len);
        if (s->ct_len > 0u) buf_put_bytes(out, s->ct, s->ct_len);
    }

    serialize_cfg_slot(out, &a->cfg_basic);
    serialize_cfg_slot(out, &a->cfg_advanced);

    buf_put_u64(out, a->sec_sync_seq);
    buf_put_u64(out, a->sec_min_retained_seq);
    buf_put_u32(out, a->sec_count);
    for (uint32_t j = 0u; j < a->sec_count; ++j) {
        const ash_sync_sec_slot_t *s = &a->sec_items[j];
        buf_put_bytes(out, s->secret_id, ASH_ACC_ID_BYTES);
        buf_put_u32(out, s->sec_key_epoch);
        buf_put_u64(out, s->version);
        buf_put_u64(out, s->sync_seq);
        buf_put_u8(out, s->deleted ? 1u : 0u);
        buf_put_u64(out, s->deleted_at_ms);
        buf_put_u64(out, s->updated_at_ms);
        buf_put_str_u8(out, s->updated_by_device);
        buf_put_str_u8(out, s->last_mutation_id);
        buf_put_u16(out, s->ct_len);
        if (s->ct_len > 0u) buf_put_bytes(out, s->ct, s->ct_len);
    }
}

static bool buf_finish_with_sha256(ash_buf_t *out) {
    if (out->oom) {
        if (out->data != NULL) {
            ash_secure_zero(out->data, out->cap);
            free(out->data);
            out->data = NULL;
        }
        return false;
    }

    uint8_t digest[ASH_SHA256_BYTES];
    ash_sha256(out->data, out->len, digest);
    buf_put_bytes(out, digest, sizeof(digest));
    if (out->oom) {
        if (out->data != NULL) {
            ash_secure_zero(out->data, out->cap);
            free(out->data);
            out->data = NULL;
        }
        return false;
    }
    return true;
}

static bool serialize_manifest(ash_buf_t *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t magic[4] = { ASHM_MAGIC_0, ASHM_MAGIC_1, ASHM_MAGIC_2, ASHM_MAGIC_3 };
    buf_put_bytes(out, magic, 4u);
    buf_put_u32(out, ASHM_VERSION);
    buf_put_u32(out, ASH_SHARD_COUNT);
    return buf_finish_with_sha256(out);
}

static bool serialize_global(const ash_account_svc_t *svc, ash_buf_t *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t magic[4] = { ASHG_MAGIC_0, ASHG_MAGIC_1, ASHG_MAGIC_2, ASHG_MAGIC_3 };
    buf_put_bytes(out, magic, 4u);
    buf_put_u32(out, ASHG_VERSION);
    buf_put_bytes(out, svc->prelogin_secret, sizeof(svc->prelogin_secret));
    buf_put_bytes(out, svc->otp_secret, sizeof(svc->otp_secret));
    return buf_finish_with_sha256(out);
}

static bool serialize_shard(uint32_t shard_id, ash_acc_t *const *accs, uint32_t acc_count, ash_buf_t *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t magic[4] = { ASHS_MAGIC_0, ASHS_MAGIC_1, ASHS_MAGIC_2, ASHS_MAGIC_3 };
    buf_put_bytes(out, magic, 4u);
    buf_put_u32(out, ASHS_VERSION);
    buf_put_u32(out, shard_id);
    buf_put_u32(out, acc_count);
    for (uint32_t i = 0u; i < acc_count; ++i) {
        serialize_account_record(out, accs[i], true);
    }
    return buf_finish_with_sha256(out);
}

typedef struct {
    const uint8_t *p;
    size_t         len;
    size_t         pos;
} ash_rd_t;

static bool rd_bytes(ash_rd_t *r, void *out, size_t n) {
    if (n > (r->len - r->pos)) return false;
    if (n > 0u) memcpy(out, r->p + r->pos, n);
    r->pos += n;
    return true;
}

static bool rd_u8(ash_rd_t *r, uint8_t *out) {
    return rd_bytes(r, out, 1u);
}

static bool rd_u16(ash_rd_t *r, uint16_t *out) {
    uint8_t tmp[2];
    if (!rd_bytes(r, tmp, 2u)) return false;
    *out = ash_get_be16(tmp);
    return true;
}

static bool rd_u32(ash_rd_t *r, uint32_t *out) {
    uint8_t tmp[4];
    if (!rd_bytes(r, tmp, 4u)) return false;
    *out = ash_get_be32(tmp);
    return true;
}

static bool rd_u64(ash_rd_t *r, uint64_t *out) {
    uint8_t tmp[8];
    if (!rd_bytes(r, tmp, 8u)) return false;
    *out = ash_get_be64(tmp);
    return true;
}

static bool rd_str_u8(ash_rd_t *r, char *out, size_t cap) {
    uint8_t n = 0u;
    if (!rd_u8(r, &n)) return false;
    if ((size_t)n >= cap) return false;
    if (!rd_bytes(r, out, n)) return false;
    out[n] = '\0';
    return true;
}

static bool rd_str_u16(ash_rd_t *r, char *out, size_t cap) {
    uint16_t n = 0u;
    if (!rd_u16(r, &n)) return false;
    if ((size_t)n >= cap) return false;
    if (!rd_bytes(r, out, n)) return false;
    out[n] = '\0';
    return true;
}

static bool deserialize_cfg_slot(ash_rd_t *r, uint32_t ver, ash_sync_cfg_slot_t *s) {
    uint8_t pres = 0u;
    if (!rd_u8(r, &pres)) return false;
    if (pres == 0u) return true;
    s->present = true;
    if (!rd_u32(r, &s->key_epoch)) return false;
    if (!rd_u64(r, &s->version)) return false;
    if (ver >= ASHA_VERSION) {
        if (!rd_u16(r, &s->schema_version)) return false;
    } else {
        s->schema_version = 1u;
    }
    if (s->schema_version == 0u) s->schema_version = 1u;
    if (!rd_u64(r, &s->updated_at_ms)) return false;
    if (!rd_str_u8(r, s->updated_by_device, sizeof(s->updated_by_device))) return false;
    if (!rd_str_u8(r, s->last_mutation_id, sizeof(s->last_mutation_id))) return false;
    if (!rd_u32(r, &s->ct_len)) return false;
    if (s->ct_len > ASH_SYNC_CFG_CT_MAX) return false;
    if (s->ct_len > 0u) {
        s->ct = (uint8_t *)malloc(s->ct_len);
        if (s->ct == NULL) return false;
        if (!rd_bytes(r, s->ct, s->ct_len)) return false;
    }
    return true;
}

static bool verify_sha256_tail(const uint8_t *buf, size_t len, size_t min_payload, size_t *out_payload_len) {
    if ((buf == NULL) || (len < (min_payload + ASH_SHA256_BYTES))) return false;
    size_t payload_len = len - ASH_SHA256_BYTES;
    uint8_t digest[ASH_SHA256_BYTES];
    ash_sha256(buf, payload_len, digest);
    if (!ash_ct_equal(digest, buf + payload_len, ASH_SHA256_BYTES)) return false;
    *out_payload_len = payload_len;
    return true;
}

static bool deserialize_account_record(ash_account_svc_t *svc,
                                       ash_rd_t *r,
                                       size_t payload_len,
                                       uint32_t ver,
                                       bool u32_active_slots,
                                       ash_acc_t **out_acc) {
    ash_acc_t *a = (ash_acc_t *)calloc(1u, sizeof(ash_acc_t));
    if (a == NULL) return false;

    bool ok = true;
    if (!rd_bytes(r, a->account_id, ASH_ACC_ID_BYTES) ||
        !rd_str_u16(r, a->email, sizeof(a->email)) ||
        !rd_u64(r, &a->created_at_ms)) {
        ok = false;
    }
    if (ok) {
        char norm[ASH_ACC_EMAIL_MAX];
        if (!ash_account_normalize_email(a->email, norm) || (strcmp(norm, a->email) != 0)) {
            ok = false;
        } else {
            a->email_hash = email_siphash(svc, a->email);
            a->shard_id   = shard_index_for_email(a->email);
        }
    }

    if (ok && (!rd_u8(r, &a->kdf.alg) ||
               !rd_bytes(r, a->kdf.salt, ASH_ACC_KDF_SALT_LEN) ||
               !rd_u32(r, &a->kdf.m_kib) ||
               !rd_u32(r, &a->kdf.t) ||
               !rd_u32(r, &a->kdf.p) ||
               !ash_account_validate_kdf(&a->kdf))) {
        ok = false;
    }

    if (ok && (!rd_bytes(r, a->srv_salt, ASH_ACC_SRV_SALT_LEN) ||
               !rd_bytes(r, a->srv_verifier_hash, ASH_SHA256_BYTES))) {
        ok = false;
    }

    if (ok && (!rd_u32(r, &a->cfg_key_epoch) || !rd_u16(r, &a->cfg_env_len) ||
               (a->cfg_env_len > ASH_ACC_ENV_MAX))) {
        ok = false;
    }
    if (ok && (a->cfg_env_len > 0u)) {
        a->cfg_env = (uint8_t *)malloc(a->cfg_env_len);
        if ((a->cfg_env == NULL) || !rd_bytes(r, a->cfg_env, a->cfg_env_len)) {
            ok = false;
        }
    }

    uint8_t sec_cfg_u8 = 0u;
    if (ok && (!rd_u8(r, &sec_cfg_u8) ||
               !rd_u32(r, &a->sec_key_epoch) ||
               !rd_u8(r, &a->sec_kdf.alg) ||
               !rd_bytes(r, a->sec_kdf.salt, ASH_ACC_KDF_SALT_LEN) ||
               !rd_u32(r, &a->sec_kdf.m_kib) ||
               !rd_u32(r, &a->sec_kdf.t) ||
               !rd_u32(r, &a->sec_kdf.p) ||
               !rd_bytes(r, a->sec_proof_verifier, ASH_SHA256_BYTES) ||
               !rd_u16(r, &a->sec_pass_env_len) ||
               (a->sec_pass_env_len > ASH_ACC_ENV_MAX))) {
        ok = false;
    }
    if (ok) {
        a->sec_configured = (sec_cfg_u8 != 0u);
        if (a->sec_configured && !ash_account_validate_kdf(&a->sec_kdf)) {
            ok = false;
        }
    }
    if (ok && (a->sec_pass_env_len > 0u)) {
        a->sec_pass_env = (uint8_t *)malloc(a->sec_pass_env_len);
        if ((a->sec_pass_env == NULL) || !rd_bytes(r, a->sec_pass_env, a->sec_pass_env_len)) {
            ok = false;
        }
    }
    if (ok && (!rd_u16(r, &a->sec_rec_env_len) || (a->sec_rec_env_len > ASH_ACC_ENV_MAX))) {
        ok = false;
    }
    if (ok && (a->sec_rec_env_len > 0u)) {
        a->sec_rec_env = (uint8_t *)malloc(a->sec_rec_env_len);
        if ((a->sec_rec_env == NULL) || !rd_bytes(r, a->sec_rec_env, a->sec_rec_env_len)) {
            ok = false;
        }
    }

    uint32_t dev_slot_cnt = 0u;
    if (ok) {
        if (u32_active_slots) {
            if (!rd_u32(r, &dev_slot_cnt)) ok = false;
        } else {
            uint8_t cnt8 = 0u;
            if (!rd_u8(r, &cnt8)) ok = false;
            dev_slot_cnt = cnt8;
        }
    }
    if (ok && ((size_t)dev_slot_cnt > (payload_len / 16u + 1u))) ok = false;
    if (ok && (svc->cfg.max_devices_per_account > 0u) && (dev_slot_cnt > svc->cfg.max_devices_per_account)) {
        ok = false;
    }
    if (ok && (dev_slot_cnt > 0u)) {
        a->devices = (ash_acc_device_t *)calloc(dev_slot_cnt, sizeof(ash_acc_device_t));
        if (a->devices == NULL) {
            ok = false;
        } else {
            a->device_count = dev_slot_cnt;
            a->device_cap   = dev_slot_cnt;
            for (uint32_t j = 0u; j < dev_slot_cnt; ++j) {
                ash_acc_device_t *d = &a->devices[j];
                uint8_t rev_u8 = 0u, reason_u8 = 0u, keep_u8 = 0u;
                d->used = true;
                if (!rd_str_u8(r, d->device_id, sizeof(d->device_id)) ||
                    !rd_str_u8(r, d->device_name, sizeof(d->device_name)) ||
                    !rd_str_u8(r, d->device_code, sizeof(d->device_code)) ||
                    !rd_str_u8(r, d->platform, sizeof(d->platform)) ||
                    !rd_str_u8(r, d->session_id, sizeof(d->session_id)) ||
                    !rd_bytes(r, d->access_hash, ASH_SHA256_BYTES) ||
                    !rd_bytes(r, d->refresh_hash, ASH_SHA256_BYTES) ||
                    !rd_u64(r, &d->access_exp_ms) ||
                    !rd_u64(r, &d->refresh_exp_ms) ||
                    !rd_u64(r, &d->last_seen_ms) ||
                    !rd_u8(r, &rev_u8) ||
                    !rd_u8(r, &reason_u8) ||
                    !rd_u8(r, &keep_u8)) {
                    ok = false; break;
                }
                d->revoked = (rev_u8 != 0u);
                d->revoke_reason = (ash_acc_revoke_reason_t)reason_u8;
                d->keep_signed_in = (keep_u8 != 0u);
            }
        }
    }

    if (ok && (!rd_u64(r, &a->dev_sync_seq) || !rd_u64(r, &a->dev_min_retained_seq) ||
               !rd_u32(r, &a->dev_count))) {
        ok = false;
    }
    if (ok && ((size_t)a->dev_count > (payload_len / 16u + 1u))) ok = false;
    if (ok && (svc->cfg.max_sync_dev_items > 0u) && (a->dev_count > svc->cfg.max_sync_dev_items)) {
        ok = false;
    }
    if (ok && (a->dev_count > 0u)) {
        a->devs = (ash_sync_dev_slot_t *)calloc(a->dev_count, sizeof(ash_sync_dev_slot_t));
        if (a->devs == NULL) {
            ok = false;
        } else {
            a->dev_cap = a->dev_count;
            for (uint32_t j = 0u; j < a->dev_count; ++j) {
                ash_sync_dev_slot_t *s = &a->devs[j];
                uint8_t del_u8 = 0u;
                if (!rd_bytes(r, s->record_id, ASH_ACC_ID_BYTES) ||
                    !rd_u32(r, &s->key_epoch) ||
                    !rd_u64(r, &s->version) ||
                    !rd_u64(r, &s->sync_seq) ||
                    !rd_u8(r, &del_u8) ||
                    !rd_u64(r, &s->deleted_at_ms) ||
                    !rd_u64(r, &s->updated_at_ms) ||
                    !rd_str_u8(r, s->updated_by_device, sizeof(s->updated_by_device)) ||
                    !rd_str_u8(r, s->last_mutation_id, sizeof(s->last_mutation_id)) ||
                    !rd_u16(r, &s->ct_len) ||
                    (s->ct_len > ASH_SYNC_DEV_CT_MAX)) {
                    ok = false; break;
                }
                s->deleted = (del_u8 != 0u);
                if (s->ct_len > 0u) {
                    s->ct = (uint8_t *)malloc(s->ct_len);
                    if ((s->ct == NULL) || !rd_bytes(r, s->ct, s->ct_len)) {
                        ok = false; break;
                    }
                }
            }
        }
    }

    if (ok && (!deserialize_cfg_slot(r, ver, &a->cfg_basic) ||
               !deserialize_cfg_slot(r, ver, &a->cfg_advanced))) {
        ok = false;
    }

    if (ok && (!rd_u64(r, &a->sec_sync_seq) || !rd_u64(r, &a->sec_min_retained_seq) ||
               !rd_u32(r, &a->sec_count))) {
        ok = false;
    }
    if (ok && ((size_t)a->sec_count > (payload_len / 16u + 1u))) ok = false;
    if (ok && (svc->cfg.max_sync_sec_items > 0u) && (a->sec_count > svc->cfg.max_sync_sec_items)) {
        ok = false;
    }
    if (ok && (a->sec_count > 0u)) {
        a->sec_items = (ash_sync_sec_slot_t *)calloc(a->sec_count, sizeof(ash_sync_sec_slot_t));
        if (a->sec_items == NULL) {
            ok = false;
        } else {
            a->sec_cap = a->sec_count;
            for (uint32_t j = 0u; j < a->sec_count; ++j) {
                ash_sync_sec_slot_t *s = &a->sec_items[j];
                uint8_t del_u8 = 0u;
                if (!rd_bytes(r, s->secret_id, ASH_ACC_ID_BYTES) ||
                    !rd_u32(r, &s->sec_key_epoch) ||
                    !rd_u64(r, &s->version) ||
                    !rd_u64(r, &s->sync_seq) ||
                    !rd_u8(r, &del_u8) ||
                    ((ver >= ASHA_VERSION_2) && !rd_u64(r, &s->deleted_at_ms)) ||
                    !rd_u64(r, &s->updated_at_ms) ||
                    !rd_str_u8(r, s->updated_by_device, sizeof(s->updated_by_device)) ||
                    !rd_str_u8(r, s->last_mutation_id, sizeof(s->last_mutation_id)) ||
                    !rd_u16(r, &s->ct_len) ||
                    (s->ct_len > ASH_SYNC_SEC_CT_MAX)) {
                    ok = false; break;
                }
                s->deleted = (del_u8 != 0u);
                if (ver < ASHA_VERSION_2) {
                    s->deleted_at_ms = s->deleted ? s->updated_at_ms : 0ULL;
                }
                if (s->ct_len > 0u) {
                    s->ct = (uint8_t *)malloc(s->ct_len);
                    if ((s->ct == NULL) || !rd_bytes(r, s->ct, s->ct_len)) {
                        ok = false; break;
                    }
                }
            }
        }
    }

    if (!ok) {
        free_account(a);
        return false;
    }
    *out_acc = a;
    return true;
}

static bool deserialize_manifest(const uint8_t *buf, size_t len) {
    size_t payload_len = 0u;
    if (!verify_sha256_tail(buf, len, 12u, &payload_len) || (payload_len != 12u)) return false;
    ash_rd_t r = { buf, payload_len, 0u };
    uint8_t magic[4];
    uint32_t ver = 0u, shards = 0u;
    if (!rd_bytes(&r, magic, 4u) || !rd_u32(&r, &ver) || !rd_u32(&r, &shards)) return false;
    return (magic[0] == ASHM_MAGIC_0) && (magic[1] == ASHM_MAGIC_1) &&
           (magic[2] == ASHM_MAGIC_2) && (magic[3] == ASHM_MAGIC_3) &&
           (ver == ASHM_VERSION) && (shards == ASH_SHARD_COUNT);
}

static bool deserialize_global(ash_account_svc_t *svc, const uint8_t *buf, size_t len) {
    size_t payload_len = 0u;
    if (!verify_sha256_tail(buf, len, 40u, &payload_len) || (payload_len != 40u)) return false;
    ash_rd_t r = { buf, payload_len, 0u };
    uint8_t magic[4];
    uint32_t ver = 0u;
    if (!rd_bytes(&r, magic, 4u) || !rd_u32(&r, &ver)) return false;
    if ((magic[0] != ASHG_MAGIC_0) || (magic[1] != ASHG_MAGIC_1) ||
        (magic[2] != ASHG_MAGIC_2) || (magic[3] != ASHG_MAGIC_3) ||
        (ver != ASHG_VERSION)) {
        return false;
    }
    return rd_bytes(&r, svc->prelogin_secret, sizeof(svc->prelogin_secret)) &&
           rd_bytes(&r, svc->otp_secret, sizeof(svc->otp_secret));
}

static bool deserialize_shard(ash_account_svc_t *svc, uint32_t expected_shard_id,
                              const uint8_t *buf, size_t len) {
    size_t payload_len = 0u;
    if (!verify_sha256_tail(buf, len, 16u, &payload_len)) return false;

    ash_rd_t r = { buf, payload_len, 0u };
    uint8_t magic[4];
    uint32_t ver = 0u, sid = 0u, acc_cnt = 0u;
    if (!rd_bytes(&r, magic, 4u) || !rd_u32(&r, &ver) ||
        !rd_u32(&r, &sid) || !rd_u32(&r, &acc_cnt)) {
        return false;
    }
    if ((magic[0] != ASHS_MAGIC_0) || (magic[1] != ASHS_MAGIC_1) ||
        (magic[2] != ASHS_MAGIC_2) || (magic[3] != ASHS_MAGIC_3) ||
        (ver != ASHS_VERSION) || (sid != expected_shard_id)) {
        return false;
    }
    if ((size_t)acc_cnt > (payload_len / 64u + 1u)) return false;

    ash_acc_t **parsed = NULL;
    if (acc_cnt > 0u) {
        parsed = (ash_acc_t **)calloc(acc_cnt, sizeof(ash_acc_t *));
        if (parsed == NULL) return false;
    }

    bool ok = true;
    for (uint32_t i = 0u; i < acc_cnt; ++i) {
        if (!deserialize_account_record(svc, &r, payload_len, ASHA_VERSION, true, &parsed[i]) ||
            ((uint32_t)parsed[i]->shard_id != expected_shard_id) ||
            (find_account_by_email_hash(svc, parsed[i]->email_hash, parsed[i]->email, NULL) != NULL)) {
            ok = false;
            break;
        }
        for (uint32_t j = 0u; j < i; ++j) {
            if (strcmp(parsed[j]->email, parsed[i]->email) == 0) {
                ok = false;
                break;
            }
        }
        if (!ok) break;
    }
    if (!ok || (r.pos != payload_len)) {
        if (parsed != NULL) {
            for (uint32_t i = 0u; i < acc_cnt; ++i) free_account(parsed[i]);
            free(parsed);
        }
        return false;
    }
    for (uint32_t i = 0u; i < acc_cnt; ++i) {
        if (!insert_account(svc, parsed[i])) {
            for (uint32_t j = i; j < acc_cnt; ++j) free_account(parsed[j]);
            free(parsed);
            return false;
        }
    }
    free(parsed);
    return true;
}

static bool deserialize_snapshot(ash_account_svc_t *svc, const uint8_t *buf, size_t len) {
    size_t payload_len = 0u;
    if (!verify_sha256_tail(buf, len, 44u, &payload_len)) return false;
    if ((svc->cfg.max_db_bytes > 0ULL) && ((uint64_t)len > svc->cfg.max_db_bytes)) return false;

    ash_rd_t r = { buf, payload_len, 0u };
    uint8_t magic[4];
    uint32_t ver = 0u;
    if (!rd_bytes(&r, magic, 4u) || !rd_u32(&r, &ver)) return false;
    if ((magic[0] != ASHA_MAGIC_0) || (magic[1] != ASHA_MAGIC_1) ||
        (magic[2] != ASHA_MAGIC_2) || (magic[3] != ASHA_MAGIC_3) ||
        (ver < ASHA_VERSION_1) || (ver > ASHA_VERSION)) {
        return false;
    }

    uint8_t pre_sec[16], otp_sec[16];
    uint32_t acc_cnt = 0u;
    if (!rd_bytes(&r, pre_sec, 16u) || !rd_bytes(&r, otp_sec, 16u) || !rd_u32(&r, &acc_cnt)) {
        return false;
    }
    if ((size_t)acc_cnt > (payload_len / 64u + 1u)) return false;

    ash_acc_t **parsed = NULL;
    if (acc_cnt > 0u) {
        parsed = (ash_acc_t **)calloc(acc_cnt, sizeof(ash_acc_t *));
        if (parsed == NULL) return false;
    }

    bool ok = true;
    for (uint32_t i = 0u; i < acc_cnt; ++i) {
        if (!deserialize_account_record(svc, &r, payload_len, ver, false, &parsed[i])) {
            ok = false;
            break;
        }
        for (uint32_t j = 0u; j < i; ++j) {
            if (strcmp(parsed[j]->email, parsed[i]->email) == 0) {
                ok = false;
                break;
            }
        }
        if (!ok) break;
    }

    if (!ok || (r.pos != payload_len)) {
        if (parsed != NULL) {
            for (uint32_t i = 0u; i < acc_cnt; ++i) free_account(parsed[i]);
            free(parsed);
        }
        return false;
    }

    memcpy(svc->prelogin_secret, pre_sec, sizeof(pre_sec));
    memcpy(svc->otp_secret, otp_sec, sizeof(otp_sec));
    for (uint32_t i = 0u; i < acc_cnt; ++i) {
        if (!insert_account(svc, parsed[i])) {
            for (uint32_t j = i; j < acc_cnt; ++j) free_account(parsed[j]);
            free(parsed);
            return false;
        }
    }
    free(parsed);
    return true;
}

static bool dir_exists(const char *path) {
#ifdef _WIN32
    wchar_t wpath[1072];
    if (MultiByteToWideChar(CP_UTF8, 0u, path, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0]))) <= 0) {
        return false;
    }
    DWORD attr = GetFileAttributesW(wpath);
    return (attr != INVALID_FILE_ATTRIBUTES) && ((attr & FILE_ATTRIBUTE_DIRECTORY) != 0u);
#else
    struct stat st;
    return (stat(path, &st) == 0) && S_ISDIR(st.st_mode);
#endif
}

static bool ensure_dir_exists(const char *path) {
#ifdef _WIN32
    wchar_t wpath[1072];
    if (MultiByteToWideChar(CP_UTF8, 0u, path, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0]))) <= 0) {
        return false;
    }
    if (CreateDirectoryW(wpath, NULL)) return true;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        DWORD attr = GetFileAttributesW(wpath);
        return (attr != INVALID_FILE_ATTRIBUTES) && ((attr & FILE_ATTRIBUTE_DIRECTORY) != 0u);
    }
    return false;
#else
    if (mkdir(path, 0700) == 0) return true;
    if (errno == EEXIST) return dir_exists(path);
    return false;
#endif
}

static bool read_entire_file(const char *path,
                             uint64_t max_bytes,
                             uint8_t **out_buf,
                             size_t *out_len,
                             bool *out_not_found) {
    *out_buf = NULL;
    *out_len = 0u;
    if (out_not_found != NULL) *out_not_found = false;

    FILE *f = NULL;
    uint64_t fsz = 0ULL;
#ifdef _WIN32
    wchar_t wpath[1072];
    if (MultiByteToWideChar(CP_UTF8, 0u, path, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0]))) <= 0) {
        return false;
    }
    struct _stat64 st;
    if (_wstat64(wpath, &st) != 0) {
        if ((errno == ENOENT) && (out_not_found != NULL)) *out_not_found = true;
        return false;
    }
    if ((st.st_mode & _S_IFDIR) != 0) return false;
    if (st.st_size <= 0) return false;
    fsz = (uint64_t)st.st_size;
    f = _wfopen(wpath, L"rb");
#else
    struct stat st;
    if (stat(path, &st) != 0) {
        if ((errno == ENOENT) && (out_not_found != NULL)) *out_not_found = true;
        return false;
    }
    if (S_ISDIR(st.st_mode)) return false;
    if (st.st_size <= 0) return false;
    fsz = (uint64_t)st.st_size;
    f = fopen(path, "rb");
#endif
    if (f == NULL) {
        if ((errno == ENOENT) && (out_not_found != NULL)) *out_not_found = true;
        return false;
    }

    if (((max_bytes > 0ULL) && (fsz > max_bytes)) || (fsz > (uint64_t)SIZE_MAX)) {
        fclose(f);
        return false;
    }
    size_t sz = (size_t)fsz;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (buf == NULL) {
        fclose(f);
        return false;
    }
    size_t rd = fread(buf, 1u, sz, f);
    fclose(f);
    if (rd != sz) {
        ash_secure_zero(buf, sz);
        free(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = sz;
    return true;
}

static bool write_atomic_file(const char *path, const uint8_t *data, size_t len) {
    char tmp_path[1072];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    if ((n <= 0) || ((size_t)n >= sizeof(tmp_path))) return false;

#ifdef _WIN32
    wchar_t wtmp[1072];
    wchar_t wdst[1072];
    if ((MultiByteToWideChar(CP_UTF8, 0u, tmp_path, -1, wtmp, (int)(sizeof(wtmp) / sizeof(wtmp[0]))) <= 0) ||
        (MultiByteToWideChar(CP_UTF8, 0u, path, -1, wdst, (int)(sizeof(wdst) / sizeof(wdst[0]))) <= 0)) {
        return false;
    }
    FILE *f = _wfopen(wtmp, L"wb");
    if (f == NULL) return false;
    if ((len > 0u) && (fwrite(data, 1u, len, f) != len)) {
        fclose(f);
        DeleteFileW(wtmp);
        return false;
    }
    if (fflush(f) != 0) {
        fclose(f);
        DeleteFileW(wtmp);
        return false;
    }
    int fd = _fileno(f);
    if (fd >= 0) {
        if (_commit(fd) != 0) {
            fclose(f);
            DeleteFileW(wtmp);
            return false;
        }
    }
    if (fclose(f) != 0) {
        DeleteFileW(wtmp);
        return false;
    }
    if (!MoveFileExW(wtmp, wdst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(wtmp);
        return false;
    }
    return true;
#else
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    (void)chmod(tmp_path, 0600);
    size_t off = 0u;
    while (off < len) {
        ssize_t wr = write(fd, data + off, len - off);
        if (wr < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp_path);
            return false;
        }
        off += (size_t)wr;
    }
    if (fsync(fd) != 0) {
        close(fd);
        unlink(tmp_path);
        return false;
    }
    if (close(fd) != 0) {
        unlink(tmp_path);
        return false;
    }
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return false;
    }
    return true;
#endif
}

static bool persist_snapshot(ash_account_svc_t *svc, bool force_disk);

static bool file_exists_any(const char *path) {
#ifdef _WIN32
    wchar_t wpath[1072];
    if (MultiByteToWideChar(CP_UTF8, 0u, path, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0]))) <= 0) {
        return false;
    }
    return GetFileAttributesW(wpath) != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return stat(path, &st) == 0;
#endif
}

static void unlink_if_present(const char *path) {
#ifdef _WIN32
    wchar_t wpath[1072];
    if (MultiByteToWideChar(CP_UTF8, 0u, path, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0]))) > 0) {
        (void)DeleteFileW(wpath);
    }
#else
    (void)unlink(path);
#endif
}

static bool load_existing_db(ash_account_svc_t *svc) {
    if (svc->db_path[0] == '\0') return true;

    if (dir_exists(svc->shards_dir)) {
        char path[1056];
        uint8_t *buf = NULL;
        size_t len = 0u;
        bool man_not_found = false;

        int mn = snprintf(path, sizeof(path), "%s/manifest.bin", svc->shards_dir);
        if ((mn <= 0) || ((size_t)mn >= sizeof(path))) return false;
        if (read_entire_file(path, svc->cfg.max_db_bytes, &buf, &len, &man_not_found)) {
            bool man_ok = deserialize_manifest(buf, len);
            ash_secure_zero(buf, len);
            free(buf);
            if (!man_ok) return false;
            svc->manifest_disk_bytes = (uint64_t)len;

            bool not_found = false;
            int gn = snprintf(path, sizeof(path), "%s/global.dat", svc->shards_dir);
            if ((gn <= 0) || ((size_t)gn >= sizeof(path))) return false;
            if (!read_entire_file(path, svc->cfg.max_db_bytes, &buf, &len, &not_found)) return false;
            bool glob_ok = deserialize_global(svc, buf, len);
            ash_secure_zero(buf, len);
            free(buf);
            if (!glob_ok) return false;
            svc->global_disk_bytes = (uint64_t)len;

            uint64_t total_bytes = svc->manifest_disk_bytes + svc->global_disk_bytes;
            for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
                int sn = snprintf(path, sizeof(path), "%s/shard_%02x.dat", svc->shards_dir, (unsigned)s);
                if ((sn <= 0) || ((size_t)sn >= sizeof(path))) return false;
                not_found = false;
                if (!read_entire_file(path, svc->cfg.max_db_bytes, &buf, &len, &not_found)) {
                    if (not_found) {
                        svc->shard_disk_bytes[s] = 0ULL;
                        continue;
                    }
                    return false;
                }
                bool sh_ok = deserialize_shard(svc, s, buf, len);
                ash_secure_zero(buf, len);
                free(buf);
                if (!sh_ok) return false;
                svc->shard_disk_bytes[s] = (uint64_t)len;
                total_bytes += (uint64_t)len;
                if ((svc->cfg.max_db_bytes > 0ULL) && (total_bytes > svc->cfg.max_db_bytes)) {
                    return false;
                }
            }

            svc->dirty_manifest = false;
            svc->dirty_global   = false;
            memset(svc->dirty_shards, 0, sizeof(svc->dirty_shards));
            svc->has_persisted_store = true;
            ash_atomic_store(&svc->db_bytes, total_bytes);
            return true;
        }
        if (!man_not_found) {
            /* manifest.bin exists on disk but is empty/corrupt/unreadable/over-cap: fail closed */
            return false;
        }
        if (!file_exists_any(svc->db_path)) {
            /* No manifest.bin and no legacy ASHA file: fail closed if any orphaned global/shard data exists */
            int gn = snprintf(path, sizeof(path), "%s/global.dat", svc->shards_dir);
            if ((gn <= 0) || ((size_t)gn >= sizeof(path)) || file_exists_any(path)) return false;
            for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
                int sn = snprintf(path, sizeof(path), "%s/shard_%02x.dat", svc->shards_dir, (unsigned)s);
                if ((sn <= 0) || ((size_t)sn >= sizeof(path)) || file_exists_any(path)) return false;
            }
        } else {
            /* Incomplete prior legacy ASHA migration (manifest.bin never committed): clean partial files and re-migrate */
            int gn = snprintf(path, sizeof(path), "%s/global.dat", svc->shards_dir);
            if ((gn > 0) && ((size_t)gn < sizeof(path))) unlink_if_present(path);
            for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
                int sn = snprintf(path, sizeof(path), "%s/shard_%02x.dat", svc->shards_dir, (unsigned)s);
                if ((sn > 0) && ((size_t)sn < sizeof(path))) unlink_if_present(path);
            }
        }
    }

    /* Legacy single-file ASHA check & automatic migration to <db_path>.shards/ */
    uint8_t *buf = NULL;
    size_t len = 0u;
    bool not_found = false;
    if (!read_entire_file(svc->db_path, svc->cfg.max_db_bytes, &buf, &len, &not_found)) {
        return not_found;
    }
    bool ok = deserialize_snapshot(svc, buf, len);
    ash_secure_zero(buf, len);
    free(buf);
    if (!ok) return false;

    svc->dirty_manifest = true;
    svc->dirty_global   = true;
    for (uint32_t i = 0u; i < svc->account_count; ++i) {
        mark_shard_dirty_locked(svc, svc->accounts[i]->shard_id);
    }
    return persist_snapshot(svc, true);
}

static void free_shard_bufs(ash_buf_t shard_bufs[ASH_SHARD_COUNT], ash_buf_t *man_buf, ash_buf_t *glob_buf) {
    if (man_buf->data != NULL) {
        ash_secure_zero(man_buf->data, man_buf->cap);
        free(man_buf->data);
        man_buf->data = NULL;
    }
    if (glob_buf->data != NULL) {
        ash_secure_zero(glob_buf->data, glob_buf->cap);
        free(glob_buf->data);
        glob_buf->data = NULL;
    }
    for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
        if (shard_bufs[s].data != NULL) {
            ash_secure_zero(shard_bufs[s].data, shard_bufs[s].cap);
            free(shard_bufs[s].data);
            shard_bufs[s].data = NULL;
        }
    }
}

static bool persist_snapshot(ash_account_svc_t *svc, bool force_disk) {
    if (svc == NULL) return false;
    if (svc->db_path[0] == '\0') {
        if (force_disk) {
            ash_mutex_lock(&svc->mu);
            svc->sync_dirty = false;
            svc->soft_dirty = false;
            ash_mutex_unlock(&svc->mu);
        }
        return true;
    }

    ash_mutex_lock(&svc->persist_mu);
    ash_mutex_lock(&svc->mu);
    uint64_t snap_gen = svc->mut_gen;
    uint64_t now_ms = svc_now_ms(svc);

    bool need_man  = svc->dirty_manifest;
    bool need_glob = svc->dirty_global;
    uint64_t dirty_mask[4];
    memcpy(dirty_mask, svc->dirty_shards, sizeof(dirty_mask));

    if (!need_man && !need_glob && !any_dirty_shard(dirty_mask)) {
        svc->sync_dirty = false;
        svc->soft_dirty = false;
        svc->last_soft_flush_ms = now_ms;
        ash_mutex_unlock(&svc->mu);
        ash_mutex_unlock(&svc->persist_mu);
        return true;
    }

    ash_buf_t man_buf  = { 0 };
    ash_buf_t glob_buf = { 0 };
    ash_buf_t *shard_bufs = (ash_buf_t *)calloc(ASH_SHARD_COUNT, sizeof(ash_buf_t));
    bool ok = (shard_bufs != NULL);

    if (ok && need_man) {
        ok = serialize_manifest(&man_buf);
    }
    if (ok && need_glob) {
        ok = serialize_global(svc, &glob_buf);
    }

    if (ok && any_dirty_shard(dirty_mask)) {
        uint32_t counts[ASH_SHARD_COUNT];
        memset(counts, 0, sizeof(counts));
        for (uint32_t i = 0u; i < svc->account_count; ++i) {
            uint8_t sid = svc->accounts[i]->shard_id;
            if (is_shard_dirty(dirty_mask, sid)) {
                counts[sid]++;
            }
        }
        ash_acc_t **shard_lists[ASH_SHARD_COUNT];
        uint32_t fill_idx[ASH_SHARD_COUNT];
        memset(shard_lists, 0, sizeof(shard_lists));
        memset(fill_idx, 0, sizeof(fill_idx));

        for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
            if (counts[s] > 0u) {
                shard_lists[s] = (ash_acc_t **)malloc((size_t)counts[s] * sizeof(ash_acc_t *));
                if (shard_lists[s] == NULL) {
                    ok = false;
                    break;
                }
            }
        }
        if (ok) {
            for (uint32_t i = 0u; i < svc->account_count; ++i) {
                uint8_t sid = svc->accounts[i]->shard_id;
                if (is_shard_dirty(dirty_mask, sid)) {
                    shard_lists[sid][fill_idx[sid]++] = svc->accounts[i];
                }
            }
            for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
                if (is_shard_dirty(dirty_mask, (uint8_t)s)) {
                    if (!serialize_shard(s, shard_lists[s], counts[s], &shard_bufs[s])) {
                        ok = false;
                        break;
                    }
                }
            }
        }
        for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
            free(shard_lists[s]);
        }
    }

    uint64_t projected_bytes = 0ULL;
    if (ok) {
        projected_bytes = need_man ? (uint64_t)man_buf.len : svc->manifest_disk_bytes;
        projected_bytes += need_glob ? (uint64_t)glob_buf.len : svc->global_disk_bytes;
        for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
            projected_bytes += is_shard_dirty(dirty_mask, (uint8_t)s)
                             ? (uint64_t)shard_bufs[s].len
                             : svc->shard_disk_bytes[s];
        }
    }
    ash_mutex_unlock(&svc->mu);

    bool refused = false;
    bool man_written = false;
    bool glob_written = false;
    uint64_t written_shards[4] = { 0ULL, 0ULL, 0ULL, 0ULL };

    if (ok) {
        refused = (svc->cfg.max_db_bytes > 0ULL) && (projected_bytes > svc->cfg.max_db_bytes);
        if (refused || !ensure_dir_exists(svc->shards_dir)) {
            ok = false;
        } else {
            char path[1056];
            if (need_glob) {
                int gn = snprintf(path, sizeof(path), "%s/global.dat", svc->shards_dir);
                if ((gn <= 0) || ((size_t)gn >= sizeof(path)) ||
                    !write_atomic_file(path, glob_buf.data, glob_buf.len)) {
                    ok = false;
                } else {
                    glob_written = true;
                }
            }
            if (ok) {
                for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
                    if (!is_shard_dirty(dirty_mask, (uint8_t)s)) continue;
                    int sn = snprintf(path, sizeof(path), "%s/shard_%02x.dat", svc->shards_dir, (unsigned)s);
                    if ((sn <= 0) || ((size_t)sn >= sizeof(path)) ||
                        !write_atomic_file(path, shard_bufs[s].data, shard_bufs[s].len)) {
                        ok = false;
                        break;
                    }
                    written_shards[s >> 6u] |= (1ULL << (s & 63u));
                }
            }
            /* Commit manifest.bin LAST so an interrupted initial migration never leaves a valid manifest over missing shards */
            if (ok && need_man) {
                int mn = snprintf(path, sizeof(path), "%s/manifest.bin", svc->shards_dir);
                if ((mn <= 0) || ((size_t)mn >= sizeof(path)) ||
                    !write_atomic_file(path, man_buf.data, man_buf.len)) {
                    ok = false;
                } else {
                    man_written = true;
                }
            }
        }
    }

    if (!ok) ash_atomic_inc(&svc->persist_failures_total);

    ash_mutex_lock(&svc->mu);
    if (man_written) {
        svc->manifest_disk_bytes = (uint64_t)man_buf.len;
        svc->dirty_manifest = false;
        svc->has_persisted_store = true;
    }
    if (glob_written) {
        svc->global_disk_bytes = (uint64_t)glob_buf.len;
        svc->dirty_global = false;
    }
    for (uint32_t s = 0u; s < ASH_SHARD_COUNT; ++s) {
        if (is_shard_dirty(written_shards, (uint8_t)s)) {
            svc->shard_disk_bytes[s] = (uint64_t)shard_bufs[s].len;
            if (svc->shard_dirty_gen[s] <= snap_gen) {
                clear_shard_dirty_locked(svc, (uint8_t)s);
            }
        }
    }
    if (man_written || glob_written || any_dirty_shard(written_shards)) {
        ash_atomic_store(&svc->db_bytes, compute_total_disk_bytes(svc));
    }
    if (ok || refused) {
        if (svc->sync_dirty && (svc->sync_dirty_gen <= snap_gen)) {
            svc->sync_dirty = false;
        }
        if (svc->soft_dirty && (svc->soft_dirty_gen <= snap_gen)) {
            svc->soft_dirty = false;
        }
        svc->last_soft_flush_ms = now_ms;
    }
    ash_mutex_unlock(&svc->mu);

    if (shard_bufs != NULL) {
        free_shard_bufs(shard_bufs, &man_buf, &glob_buf);
        free(shard_bufs);
    } else {
        if (man_buf.data != NULL) {
            ash_secure_zero(man_buf.data, man_buf.cap);
            free(man_buf.data);
        }
        if (glob_buf.data != NULL) {
            ash_secure_zero(glob_buf.data, glob_buf.cap);
            free(glob_buf.data);
        }
    }
    ash_mutex_unlock(&svc->persist_mu);
    return ok;
}

/* ---------------- Rate limits & OTP / ticket tables ---------------- */

static ash_acc_ip_rl_t *get_ip_rl(ash_account_svc_t *svc, const char *client_ip, uint64_t now_ms) {
    uint64_t tag = ip_tag(svc, client_ip);
    if (tag == 0ULL) return NULL;
    ash_acc_ip_rl_t *empty = NULL;
    ash_acc_ip_rl_t *oldest = &svc->ip_rl[0];
    for (uint32_t i = 0u; i < ACC_IP_RL_CAP; ++i) {
        ash_acc_ip_rl_t *e = &svc->ip_rl[i];
        if (e->used) {
            if (e->tag == tag) {
                e->last_used_ms = now_ms;
                return e;
            }
            if (e->last_used_ms < oldest->last_used_ms) oldest = e;
        } else if (empty == NULL) {
            empty = e;
        }
    }
    ash_acc_ip_rl_t *slot = (empty != NULL) ? empty : oldest;
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->tag = tag;
    slot->last_used_ms = now_ms;
    return slot;
}

static ash_acc_email_rl_t *get_email_rl(ash_account_svc_t *svc, uint64_t email_hash, uint64_t now_ms) {
    ash_acc_email_rl_t *empty = NULL;
    ash_acc_email_rl_t *oldest = &svc->email_rl[0];
    ash_acc_email_rl_t *oldest_unlocked = NULL;
    for (uint32_t i = 0u; i < ACC_EMAIL_RL_CAP; ++i) {
        ash_acc_email_rl_t *e = &svc->email_rl[i];
        if (e->used) {
            if (e->email_hash == email_hash) {
                e->last_used_ms = now_ms;
                return e;
            }
            if (e->last_used_ms < oldest->last_used_ms) oldest = e;
            if ((now_ms >= e->backoff_until_ms) &&
                ((oldest_unlocked == NULL) || (e->last_used_ms < oldest_unlocked->last_used_ms))) {
                oldest_unlocked = e;
            }
        } else if (empty == NULL) {
            empty = e;
        }
    }
    /* An active login backoff is only evicted when every slot holds one; otherwise flooding the table with distinct
     * emails would wash a victim's lockout away */
    ash_acc_email_rl_t *slot = (empty != NULL) ? empty : ((oldest_unlocked != NULL) ? oldest_unlocked : oldest);
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->email_hash = email_hash;
    slot->last_used_ms = now_ms;
    return slot;
}

static uint32_t ceil_wait_sec(uint64_t until_ms, uint64_t now_ms) {
    if (until_ms <= now_ms) return 1u;
    uint64_t diff = until_ms - now_ms;
    uint64_t s = (diff + 999ULL) / 1000ULL;
    if (s == 0ULL) s = 1ULL;
    if (s > 86400ULL) s = 86400ULL;
    return (uint32_t)s;
}

static bool check_auth_ip_limit_locked(ash_account_svc_t *svc,
                                       const char *client_ip,
                                       uint64_t now_ms,
                                       uint32_t *out_retry_sec) {
    ash_acc_ip_rl_t *rl = get_ip_rl(svc, client_ip, now_ms);
    if (rl == NULL) return true;
    if ((rl->auth_win_start_ms == 0ULL) || (now_ms < rl->auth_win_start_ms) ||
        ((now_ms - rl->auth_win_start_ms) >= ACC_AUTH_IP_WIN_MS)) {
        rl->auth_win_start_ms = now_ms;
        rl->auth_count = 0u;
    }
    if (rl->auth_count >= ACC_AUTH_IP_MAX) {
        if (out_retry_sec != NULL) {
            *out_retry_sec = ceil_wait_sec(rl->auth_win_start_ms + ACC_AUTH_IP_WIN_MS, now_ms);
        }
        ash_atomic_inc(&svc->rate_limited_total);
        return false;
    }
    rl->auth_count++;
    return true;
}

static void record_auth_failure_locked(ash_account_svc_t *svc, uint64_t email_hash, uint64_t now_ms) {
    ash_atomic_inc(&svc->auth_failures_total);
    ash_acc_email_rl_t *er = get_email_rl(svc, email_hash, now_ms);
    if (er == NULL) return;
    er->fail_streak++;
    if (er->fail_streak >= 5u) {
        uint64_t delay_ms = 5000ULL;
        if (er->fail_streak == 6u) delay_ms = 15000ULL;
        else if (er->fail_streak == 7u) delay_ms = 60000ULL;
        else if (er->fail_streak >= 8u) delay_ms = 300000ULL;
        er->backoff_until_ms = now_ms + delay_ms;
    }
}

static void reset_auth_failure_locked(ash_account_svc_t *svc, uint64_t email_hash, uint64_t now_ms) {
    ash_acc_email_rl_t *er = get_email_rl(svc, email_hash, now_ms);
    if (er != NULL) {
        er->fail_streak = 0u;
        er->backoff_until_ms = 0ULL;
    }
}

static void compute_otp_hmac(const ash_account_svc_t *svc,
                             uint64_t email_hash,
                             ash_acc_otp_purpose_t purpose,
                             const char *code6,
                             uint8_t out_mac[ASH_SHA256_BYTES]) {
    uint8_t msg[32];
    ash_put_be64(msg, email_hash);
    ash_put_be32(msg + 8u, (uint32_t)purpose);
    memcpy(msg + 12u, code6, ASH_ACC_OTP_LEN);
    ash_hmac_sha256(svc->otp_secret, sizeof(svc->otp_secret), msg, 18u, out_mac);
    ash_secure_zero(msg, sizeof(msg));
}

static ash_acc_otp_t *alloc_otp_slot_locked(ash_account_svc_t *svc,
                                            uint64_t email_hash,
                                            ash_acc_otp_purpose_t purpose,
                                            uint64_t now_ms) {
    ash_acc_otp_t *empty = NULL;
    ash_acc_otp_t *oldest = &svc->otps[0];
    for (uint32_t i = 0u; i < ACC_OTP_CAP; ++i) {
        ash_acc_otp_t *o = &svc->otps[i];
        if (o->active) {
            if ((o->email_hash == email_hash) && (o->purpose == purpose)) {
                return o;
            }
            if (now_ms >= o->expire_ms) {
                o->active = false;
                if (empty == NULL) empty = o;
            } else if (o->created_ms < oldest->created_ms) {
                oldest = o;
            }
        } else if (empty == NULL) {
            empty = o;
        }
    }
    return (empty != NULL) ? empty : oldest;
}

static ash_acc_err_t verify_otp_locked(ash_account_svc_t *svc,
                                       uint64_t email_hash,
                                       ash_acc_otp_purpose_t purpose,
                                       const char *code6,
                                       uint64_t now_ms,
                                       bool consume_on_match,
                                       ash_acc_err_detail_t *detail) {
    if ((code6 == NULL) || (strlen(code6) != ASH_ACC_OTP_LEN)) {
        set_detail(detail, ASH_ACC_ERR_OTP_INVALID, -1, 0u);
        return ASH_ACC_ERR_OTP_INVALID;
    }
    for (size_t i = 0u; i < ASH_ACC_OTP_LEN; ++i) {
        if ((code6[i] < '0') || (code6[i] > '9')) {
            set_detail(detail, ASH_ACC_ERR_OTP_INVALID, -1, 0u);
            return ASH_ACC_ERR_OTP_INVALID;
        }
    }

    ash_acc_otp_t *found = NULL;
    for (uint32_t i = 0u; i < ACC_OTP_CAP; ++i) {
        ash_acc_otp_t *o = &svc->otps[i];
        if (o->active && (o->email_hash == email_hash) && (o->purpose == purpose)) {
            found = o;
            break;
        }
    }

    if ((found == NULL) || (now_ms >= found->expire_ms) || (found->attempts_left == 0u)) {
        if (found != NULL) found->active = false;
        ash_atomic_inc(&svc->auth_failures_total);
        set_detail(detail, ASH_ACC_ERR_OTP_EXPIRED, 0, 0u);
        return ASH_ACC_ERR_OTP_EXPIRED;
    }

    uint8_t cand_mac[ASH_SHA256_BYTES];
    compute_otp_hmac(svc, email_hash, purpose, code6, cand_mac);
    bool mac_eq = ash_ct_equal(cand_mac, found->otp_hmac, ASH_SHA256_BYTES);
    ash_secure_zero(cand_mac, sizeof(cand_mac));

    if (!found->is_decoy && mac_eq) {
        if (consume_on_match) {
            found->active = false;
            ash_secure_zero(found->otp_hmac, sizeof(found->otp_hmac));
        }
        set_detail(detail, ASH_ACC_OK, -1, 0u);
        return ASH_ACC_OK;
    }

    ash_atomic_inc(&svc->auth_failures_total);
    if (found->attempts_left > 0u) {
        found->attempts_left--;
    }
    if (found->attempts_left == 0u) {
        found->active = false;
        ash_secure_zero(found->otp_hmac, sizeof(found->otp_hmac));
        set_detail(detail, ASH_ACC_ERR_OTP_EXPIRED, 0, 0u);
        return ASH_ACC_ERR_OTP_EXPIRED;
    }

    set_detail(detail, ASH_ACC_ERR_OTP_INVALID, (int32_t)found->attempts_left, 0u);
    return ASH_ACC_ERR_OTP_INVALID;
}

static bool validate_device_input(const ash_acc_device_input_t *dev) {
    if (dev == NULL) return false;
    if ((dev->device_id[0] == '\0') || has_ctl_chars(dev->device_id, ASH_ACC_DEV_ID_MAX)) return false;
    if ((dev->device_name[0] == '\0') || has_ctl_chars(dev->device_name, ASH_ACC_DEV_NAME_MAX)) return false;
    if (has_ctl_chars(dev->device_code, ASH_ACC_DEV_CODE_MAX)) return false;
    if (has_ctl_chars(dev->platform, ASH_ACC_PLATFORM_MAX)) return false;
    return true;
}

static bool upsert_device_slot_locked(const ash_account_svc_t *svc,
                                      ash_acc_t *acc,
                                      const ash_acc_device_input_t *dev,
                                      bool keep_signed_in,
                                      uint64_t now_ms,
                                      char out_access[ASH_ACC_TOKEN_STR_MAX],
                                      char out_refresh[ASH_ACC_TOKEN_STR_MAX],
                                      char out_session_id[ASH_ACC_ID_STR_MAX]) {
    int32_t target_idx = -1;
    for (uint32_t i = 0u; i < acc->device_count; ++i) {
        if (acc->devices[i].used && (strcmp(acc->devices[i].device_id, dev->device_id) == 0)) {
            target_idx = (int32_t)i;
            break;
        }
    }

    if (target_idx < 0) {
        for (uint32_t i = 0u; i < acc->device_count; ++i) {
            if (!acc->devices[i].used) {
                target_idx = (int32_t)i;
                break;
            }
        }
    }

    uint32_t max_devs = svc->cfg.max_devices_per_account;
    if ((target_idx < 0) && ((max_devs == 0u) || (acc->device_count < max_devs))) {
        if (acc->device_count >= acc->device_cap) {
            uint32_t ncap = (acc->device_cap == 0u) ? 4u : (acc->device_cap * 2u);
            if (ncap < acc->device_cap) return false;
            if ((max_devs > 0u) && (ncap > max_devs)) ncap = max_devs;
            ash_acc_device_t *nd = (ash_acc_device_t *)realloc(acc->devices, (size_t)ncap * sizeof(ash_acc_device_t));
            if (nd == NULL) return false;
            memset(nd + acc->device_cap, 0, (size_t)(ncap - acc->device_cap) * sizeof(ash_acc_device_t));
            acc->devices    = nd;
            acc->device_cap = ncap;
        }
        target_idx = (int32_t)acc->device_count++;
    }

    if (target_idx < 0) {
        uint64_t oldest_rev_ms = UINT64_MAX;
        for (uint32_t i = 0u; i < acc->device_count; ++i) {
            if (acc->devices[i].used && acc->devices[i].revoked &&
                (acc->devices[i].last_seen_ms < oldest_rev_ms)) {
                oldest_rev_ms = acc->devices[i].last_seen_ms;
                target_idx = (int32_t)i;
            }
        }
    }

    if (target_idx < 0) {
        uint64_t oldest_idle_ms = UINT64_MAX;
        for (uint32_t i = 0u; i < acc->device_count; ++i) {
            ash_acc_device_t *d = &acc->devices[i];
            if (d->used && !d->revoked && (now_ms > d->last_seen_ms) &&
                ((now_ms - d->last_seen_ms) > ASH_ACC_DEV_IDLE_EVICT_MS) &&
                (d->last_seen_ms < oldest_idle_ms)) {
                oldest_idle_ms = d->last_seen_ms;
                target_idx = (int32_t)i;
            }
        }
    }

    if (target_idx < 0) return false;

    uint8_t acc_raw[ASH_ACC_TOKEN_RAW_LEN];
    uint8_t ref_raw[ASH_ACC_TOKEN_RAW_LEN];
    uint8_t sess_raw[ASH_ACC_ID_BYTES];
    if (!ash_csprng(acc_raw, sizeof(acc_raw)) ||
        !ash_csprng(ref_raw, sizeof(ref_raw)) ||
        !ash_csprng(sess_raw, sizeof(sess_raw))) {
        ash_secure_zero(acc_raw, sizeof(acc_raw));
        ash_secure_zero(ref_raw, sizeof(ref_raw));
        return false;
    }

    ash_acc_device_t *slot = &acc->devices[target_idx];
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->revoked = false;
    slot->revoke_reason = ASH_ACC_REVOKE_NONE;
    slot->keep_signed_in = keep_signed_in;
    snprintf(slot->device_id, sizeof(slot->device_id), "%s", dev->device_id);
    snprintf(slot->device_name, sizeof(slot->device_name), "%s", dev->device_name);
    snprintf(slot->device_code, sizeof(slot->device_code), "%s", dev->device_code);
    snprintf(slot->platform, sizeof(slot->platform), "%s", dev->platform);

    sess_raw[6] = (uint8_t)((sess_raw[6] & 0x0Fu) | 0x40u);
    sess_raw[8] = (uint8_t)((sess_raw[8] & 0x3Fu) | 0x80u);
    ash_account_format_uuid(sess_raw, slot->session_id);

    ash_sha256(acc_raw, sizeof(acc_raw), slot->access_hash);
    ash_sha256(ref_raw, sizeof(ref_raw), slot->refresh_hash);
    slot->access_exp_ms = now_ms + ASH_ACC_ACCESS_TTL_MS;
    slot->refresh_exp_ms = now_ms + (keep_signed_in ? ASH_ACC_REFRESH_KEEP_TTL_MS : ASH_ACC_REFRESH_SHORT_TTL_MS);
    slot->last_seen_ms = now_ms;

    ash_hex_encode(acc_raw, sizeof(acc_raw), out_access);
    ash_hex_encode(ref_raw, sizeof(ref_raw), out_refresh);
    snprintf(out_session_id, ASH_ACC_ID_STR_MAX, "%s", slot->session_id);

    ash_secure_zero(acc_raw, sizeof(acc_raw));
    ash_secure_zero(ref_raw, sizeof(ref_raw));
    return true;
}

static void fill_auth_result(const ash_acc_t *acc,
                             const char access_tok[ASH_ACC_TOKEN_STR_MAX],
                             const char refresh_tok[ASH_ACC_TOKEN_STR_MAX],
                             const char sess_id[ASH_ACC_ID_STR_MAX],
                             ash_acc_auth_result_t *out) {
    memset(out, 0, sizeof(*out));
    ash_account_format_uuid(acc->account_id, out->account_id);
    snprintf(out->email, sizeof(out->email), "%s", acc->email);
    out->cfg_key_epoch = acc->cfg_key_epoch;
    out->cfg_env_len = acc->cfg_env_len;
    if ((acc->cfg_env_len > 0u) && (acc->cfg_env != NULL)) {
        memcpy(out->cfg_env, acc->cfg_env, acc->cfg_env_len);
    }
    snprintf(out->access_token, sizeof(out->access_token), "%s", access_tok);
    snprintf(out->refresh_token, sizeof(out->refresh_token), "%s", refresh_tok);
    snprintf(out->session_id, sizeof(out->session_id), "%s", sess_id);
}

static ash_acc_err_t lookup_token_locked(ash_account_svc_t *svc,
                                         const char *token_hex,
                                         bool is_refresh,
                                         uint64_t now_ms,
                                         ash_acc_t **out_acc,
                                         uint32_t *out_dev_idx) {
    uint8_t raw[ASH_ACC_TOKEN_RAW_LEN];
    if ((token_hex == NULL) || (strlen(token_hex) != ((size_t)ASH_ACC_TOKEN_RAW_LEN * 2u)) ||
        !ash_hex_decode(token_hex, raw, sizeof(raw))) {
        return ASH_ACC_ERR_UNAUTHORIZED;
    }
    uint8_t hash[ASH_SHA256_BYTES];
    ash_sha256(raw, sizeof(raw), hash);
    ash_secure_zero(raw, sizeof(raw));

    ash_acc_t *matched_acc = NULL;
    uint32_t matched_idx = 0u;
    for (uint32_t i = 0u; i < svc->account_count; ++i) {
        ash_acc_t *a = svc->accounts[i];
        for (uint32_t j = 0u; j < a->device_count; ++j) {
            const ash_acc_device_t *d = &a->devices[j];
            if (!d->used) continue;
            const uint8_t *cand = is_refresh ? d->refresh_hash : d->access_hash;
            if (ash_ct_equal(cand, hash, sizeof(hash))) {
                matched_acc = a;
                matched_idx = j;
                break;
            }
        }
        if (matched_acc != NULL) break;
    }
    ash_secure_zero(hash, sizeof(hash));

    if (matched_acc == NULL) return ASH_ACC_ERR_UNAUTHORIZED;

    ash_acc_device_t *d = &matched_acc->devices[matched_idx];
    if (d->revoked) {
        return (d->revoke_reason == ASH_ACC_REVOKE_DEVICE)
                   ? ASH_ACC_ERR_DEVICE_REVOKED
                   : ASH_ACC_ERR_SESSION_REVOKED;
    }

    uint64_t exp = is_refresh ? d->refresh_exp_ms : d->access_exp_ms;
    if (now_ms >= exp) {
        return ASH_ACC_ERR_TOKEN_EXPIRED;
    }

    if (out_acc != NULL) *out_acc = matched_acc;
    if (out_dev_idx != NULL) *out_dev_idx = matched_idx;
    return ASH_ACC_OK;
}

/* ---------------- Public lifecycle & helpers ---------------- */

/* Delivery runs off the request path so the send-code reply never depends on the SMTP round trip or its outcome. */
static void mail_worker(void *arg) {
    ash_account_svc_t *svc = (ash_account_svc_t *)arg;
    ash_mutex_lock(&svc->mail_mu);
    for (;;) {
        while ((svc->mail_count == 0u) && !svc->mail_stop) {
            ash_cond_wait(&svc->mail_cond, &svc->mail_mu);
        }
        if (svc->mail_stop) break;

        ash_acc_mail_job_t *slot = &svc->mail_q[svc->mail_head];
        ash_acc_mail_job_t  job  = *slot;
        ash_secure_zero(slot, sizeof(*slot));
        svc->mail_head = (svc->mail_head + 1u) % ACC_MAIL_QUEUE_CAP;
        svc->mail_count--;
        ash_mutex_unlock(&svc->mail_mu);

        if (!svc->cfg.send_otp_fn(job.email, job.purpose, job.code6, svc->cfg.user_ctx)) {
            ash_atomic_inc(&svc->mail_failed_total);
        }
        ash_secure_zero(&job, sizeof(job));
        ash_mutex_lock(&svc->mail_mu);
    }
    ash_mutex_unlock(&svc->mail_mu);
}

void ash_account_cfg_defaults(ash_account_cfg_t *cfg) {
    if (cfg == NULL) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->pbkdf2_iters = ASH_ACC_PBKDF2_ITERS_DEF;
}

ash_account_svc_t *ash_account_create(const ash_account_cfg_t *cfg) {
    ash_account_cfg_t def;
    if (cfg == NULL) {
        ash_account_cfg_defaults(&def);
        cfg = &def;
    }

    ash_account_svc_t *svc = (ash_account_svc_t *)calloc(1u, sizeof(ash_account_svc_t));
    if (svc == NULL) return NULL;

    svc->cfg = *cfg;
    svc->pbkdf2_iters = (cfg->pbkdf2_iters != 0u) ? cfg->pbkdf2_iters : ASH_ACC_PBKDF2_ITERS_DEF;
    if ((cfg->db_path != NULL) && (cfg->db_path[0] != '\0')) {
        if (strlen(cfg->db_path) >= sizeof(svc->db_path)) {
            free(svc);
            return NULL;
        }
        snprintf(svc->db_path, sizeof(svc->db_path), "%s", cfg->db_path);
        snprintf(svc->shards_dir, sizeof(svc->shards_dir), "%s.shards", svc->db_path);
    }
    svc->dirty_manifest = true;
    svc->dirty_global   = true;

    if (!ash_csprng(svc->sip_key, sizeof(svc->sip_key)) ||
        !ash_csprng(svc->prelogin_secret, sizeof(svc->prelogin_secret)) ||
        !ash_csprng(svc->otp_secret, sizeof(svc->otp_secret))) {
        free(svc);
        return NULL;
    }

    svc->otps     = (ash_acc_otp_t *)calloc(ACC_OTP_CAP, sizeof(ash_acc_otp_t));
    svc->tickets  = (ash_acc_ticket_t *)calloc(ACC_TICKET_CAP, sizeof(ash_acc_ticket_t));
    svc->ip_rl    = (ash_acc_ip_rl_t *)calloc(ACC_IP_RL_CAP, sizeof(ash_acc_ip_rl_t));
    svc->email_rl = (ash_acc_email_rl_t *)calloc(ACC_EMAIL_RL_CAP, sizeof(ash_acc_email_rl_t));
    if ((svc->otps == NULL) || (svc->tickets == NULL) ||
        (svc->ip_rl == NULL) || (svc->email_rl == NULL)) {
        free(svc->otps);
        free(svc->tickets);
        free(svc->ip_rl);
        free(svc->email_rl);
        free(svc);
        return NULL;
    }

    ash_mutex_init(&svc->persist_mu);
    ash_mutex_init(&svc->mu);
    ash_mutex_init(&svc->mail_mu);
    ash_cond_init(&svc->mail_cond);
    svc->last_soft_flush_ms = svc_now_ms(svc);

    if (!load_existing_db(svc)) {
        ash_account_destroy(svc);
        return NULL;
    }

    if (cfg->send_otp_fn != NULL) {
        if (!ash_thread_start(&svc->mail_thread, mail_worker, svc, -1)) {
            ash_account_destroy(svc);
            return NULL;
        }
        svc->mail_started = true;
    }

    return svc;
}

void ash_account_destroy(ash_account_svc_t *svc) {
    if (svc == NULL) return;

    /* Queued but undelivered codes are dropped; the in-flight delivery is awaited. */
    if (svc->mail_started) {
        ash_mutex_lock(&svc->mail_mu);
        svc->mail_stop = true;
        ash_cond_signal(&svc->mail_cond);
        ash_mutex_unlock(&svc->mail_mu);
        ash_thread_join(&svc->mail_thread);
    }
    ash_secure_zero(svc->mail_q, sizeof(svc->mail_q));
    ash_cond_destroy(&svc->mail_cond);
    ash_mutex_destroy(&svc->mail_mu);

    bool need_flush = false;
    ash_mutex_lock(&svc->mu);
    need_flush = svc->sync_dirty || svc->soft_dirty;
    ash_mutex_unlock(&svc->mu);
    if (need_flush && (svc->db_path[0] != '\0')) {
        (void)persist_snapshot(svc, true);
    }

    ash_mutex_destroy(&svc->mu);
    ash_mutex_destroy(&svc->persist_mu);

    for (uint32_t i = 0u; i < svc->account_count; ++i) {
        free_account(svc->accounts[i]);
    }
    free(svc->accounts);
    free(svc->email_buckets);

    if (svc->otps != NULL) {
        ash_secure_zero(svc->otps, ACC_OTP_CAP * sizeof(ash_acc_otp_t));
        free(svc->otps);
    }
    if (svc->tickets != NULL) {
        ash_secure_zero(svc->tickets, ACC_TICKET_CAP * sizeof(ash_acc_ticket_t));
        free(svc->tickets);
    }
    free(svc->ip_rl);
    free(svc->email_rl);
    ash_secure_zero(svc->sip_key, sizeof(svc->sip_key));
    ash_secure_zero(svc->prelogin_secret, sizeof(svc->prelogin_secret));
    ash_secure_zero(svc->otp_secret, sizeof(svc->otp_secret));
    free(svc);
}

bool ash_account_flush(ash_account_svc_t *svc) {
    return persist_snapshot(svc, true);
}

void ash_account_tick(ash_account_svc_t *svc) {
    if ((svc == NULL) || (svc->db_path[0] == '\0')) return;
    uint64_t now_ms = svc_now_ms(svc);
    bool do_flush = false;

    ash_mutex_lock(&svc->mu);
    if ((svc->sync_dirty && (now_ms >= svc->sync_dirty_since_ms) &&
         ((now_ms - svc->sync_dirty_since_ms) >= ASH_ACC_SYNC_FLUSH_MS)) ||
        (svc->soft_dirty && (now_ms >= svc->last_soft_flush_ms) &&
         ((now_ms - svc->last_soft_flush_ms) >= ASH_ACC_SOFT_FLUSH_MS))) {
        do_flush = true;
    }
    ash_mutex_unlock(&svc->mu);

    if (do_flush) {
        (void)persist_snapshot(svc, true);
    }
}

bool ash_account_validate_kdf(const ash_acc_kdf_t *kdf) {
    if (kdf == NULL) return false;
    if (kdf->alg != ASH_ACC_KDF_ALG_ARGON2ID) return false;
    if ((kdf->m_kib < ASH_ACC_KDF_MEM_MIN_KIB) || (kdf->m_kib > ASH_ACC_KDF_MEM_MAX_KIB)) return false;
    if ((kdf->t < ASH_ACC_KDF_ITER_MIN) || (kdf->t > ASH_ACC_KDF_ITER_MAX)) return false;
    if ((kdf->p < ASH_ACC_KDF_PAR_MIN) || (kdf->p > ASH_ACC_KDF_PAR_MAX)) return false;
    return true;
}

bool ash_account_normalize_email(const char *raw, char out[ASH_ACC_EMAIL_MAX]) {
    if ((raw == NULL) || (out == NULL)) return false;
    size_t raw_len = strlen(raw);
    if ((raw_len == 0u) || (raw_len > 512u)) return false;

    /* Reject CR/LF/control chars anywhere BEFORE trimming to prevent header injection */
    for (size_t i = 0u; i < raw_len; ++i) {
        uint8_t c = (uint8_t)raw[i];
        if ((c < 0x20u) || (c == 0x7Fu)) return false;
    }

    size_t start = 0u;
    size_t end = raw_len;
    while ((start < end) && (raw[start] == ' ')) ++start;
    while ((end > start) && (raw[end - 1u] == ' ')) --end;

    size_t n = end - start;
    if ((n < 3u) || (n > 254u) || (n >= ASH_ACC_EMAIL_MAX)) return false;

    size_t at_pos = 0u;
    size_t at_count = 0u;
    for (size_t i = 0u; i < n; ++i) {
        uint8_t c = (uint8_t)raw[start + i];
        if ((c <= 0x20u) || (c >= 0x7Fu)) return false;
        if ((c >= 'A') && (c <= 'Z')) c = (uint8_t)(c + ('a' - 'A'));
        if (c == '@') {
            at_pos = i;
            at_count++;
        }
        out[i] = (char)c;
    }
    out[n] = '\0';

    if ((at_count != 1u) || (at_pos == 0u) || (at_pos > 64u)) return false;
    size_t dom_len = n - at_pos - 1u;
    if ((dom_len < 3u) || (dom_len > 253u)) return false;
    const char *dom = out + at_pos + 1u;
    if ((dom[0] == '.') || (dom[dom_len - 1u] == '.')) return false;
    bool has_dot = false;
    for (size_t i = 0u; i < dom_len; ++i) {
        if (dom[i] == '.') {
            has_dot = true;
            if ((i + 1u < dom_len) && (dom[i + 1u] == '.')) return false;
        }
    }
    return has_dot;
}

void ash_account_mask_email(const char *email, char *out, size_t cap) {
    if ((out == NULL) || (cap == 0u)) return;
    if (email == NULL) {
        snprintf(out, cap, "***");
        return;
    }
    const char *at = strchr(email, '@');
    if (at == NULL) {
        snprintf(out, cap, "***");
        return;
    }
    size_t local_len = (size_t)(at - email);
    size_t keep = (local_len >= 2u) ? 2u : local_len;
    if (keep == 0u) {
        snprintf(out, cap, "***%s", at);
    } else if (keep == 1u) {
        snprintf(out, cap, "%c***%s", email[0], at);
    } else {
        snprintf(out, cap, "%c%c***%s", email[0], email[1], at);
    }
}

void ash_account_format_uuid(const uint8_t id[ASH_ACC_ID_BYTES], char out[ASH_ACC_ID_STR_MAX]) {
    if ((id == NULL) || (out == NULL)) return;
    static const char k_hex[] = "0123456789abcdef";
    size_t p = 0u;
    for (size_t i = 0u; i < 16u; ++i) {
        if ((i == 4u) || (i == 6u) || (i == 8u) || (i == 10u)) {
            out[p++] = '-';
        }
        out[p++] = k_hex[(id[i] >> 4u) & 0x0Fu];
        out[p++] = k_hex[id[i] & 0x0Fu];
    }
    out[p] = '\0';
}

bool ash_account_parse_uuid(const char *str, uint8_t out[ASH_ACC_ID_BYTES]) {
    if ((str == NULL) || (out == NULL)) return false;
    size_t len = strlen(str);
    if (len == 32u) return ash_hex_decode(str, out, 16u);
    if (len != 36u) return false;
    char compact[33];
    size_t j = 0u;
    for (size_t i = 0u; i < 36u; ++i) {
        if ((i == 8u) || (i == 13u) || (i == 18u) || (i == 23u)) {
            if (str[i] != '-') return false;
        } else {
            compact[j++] = str[i];
        }
    }
    compact[32] = '\0';
    return ash_hex_decode(compact, out, 16u);
}

/* ---------------- Account API operations ---------------- */

ash_acc_err_t ash_account_send_code(ash_account_svc_t *svc,
                                    const char *client_ip,
                                    const char *email,
                                    ash_acc_otp_purpose_t purpose,
                                    uint32_t *out_cooldown_sec,
                                    uint32_t *out_ttl_sec,
                                    ash_acc_err_detail_t *detail) {
    if (svc == NULL) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    if ((purpose != ASH_ACC_PURPOSE_REGISTER) && (purpose != ASH_ACC_PURPOSE_RESET_PASSWORD)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    char norm[ASH_ACC_EMAIL_MAX];
    if (!ash_account_normalize_email(email, norm)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_EMAIL, -1, 0u);
        return ASH_ACC_ERR_INVALID_EMAIL;
    }

    if ((svc->cfg.send_otp_fn == NULL) && !svc->cfg.allow_otp_without_smtp) {
        set_detail(detail, ASH_ACC_ERR_MAIL_UNAVAILABLE, -1, 0u);
        return ASH_ACC_ERR_MAIL_UNAVAILABLE;
    }

    uint8_t rand_bytes[4];
    if (!ash_csprng(rand_bytes, sizeof(rand_bytes))) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    uint32_t code_num = ash_get_be32(rand_bytes) % 1000000u;
    char code6[8];
    snprintf(code6, sizeof(code6), "%06u", (unsigned)code_num);

    uint64_t now_ms = svc_now_ms(svc);
    bool should_send_mail = false;

    ash_mutex_lock(&svc->mu);
    uint64_t eh = email_siphash(svc, norm);

    ash_acc_ip_rl_t *ip_rl = get_ip_rl(svc, client_ip, now_ms);
    if (ip_rl != NULL) {
        if ((ip_rl->send_win_start_ms == 0ULL) || (now_ms < ip_rl->send_win_start_ms) ||
            ((now_ms - ip_rl->send_win_start_ms) >= ACC_SEND_IP_WIN_MS)) {
            ip_rl->send_win_start_ms = now_ms;
            ip_rl->send_count = 0u;
        }
        if (ip_rl->send_count >= ACC_SEND_IP_MAX) {
            uint32_t wait_s = ceil_wait_sec(ip_rl->send_win_start_ms + ACC_SEND_IP_WIN_MS, now_ms);
            ash_mutex_unlock(&svc->mu);
            ash_atomic_inc(&svc->rate_limited_total);
            ash_secure_zero(code6, sizeof(code6));
            set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, wait_s);
            return ASH_ACC_ERR_RATE_LIMITED;
        }
    }

    ash_acc_email_rl_t *em_rl = get_email_rl(svc, eh, now_ms);
    if (em_rl != NULL) {
        if ((em_rl->last_send_ms != 0ULL) && (now_ms >= em_rl->last_send_ms) &&
            ((now_ms - em_rl->last_send_ms) < ASH_ACC_OTP_COOLDOWN_MS)) {
            uint32_t wait_s = ceil_wait_sec(em_rl->last_send_ms + ASH_ACC_OTP_COOLDOWN_MS, now_ms);
            ash_mutex_unlock(&svc->mu);
            ash_atomic_inc(&svc->rate_limited_total);
            ash_secure_zero(code6, sizeof(code6));
            set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, wait_s);
            return ASH_ACC_ERR_RATE_LIMITED;
        }
        if ((em_rl->day_win_start_ms == 0ULL) || (now_ms < em_rl->day_win_start_ms) ||
            ((now_ms - em_rl->day_win_start_ms) >= ACC_SEND_DAY_WIN_MS)) {
            em_rl->day_win_start_ms = now_ms;
            em_rl->day_send_count = 0u;
        }
        if (em_rl->day_send_count >= ACC_SEND_DAY_MAX) {
            uint32_t wait_s = ceil_wait_sec(em_rl->day_win_start_ms + ACC_SEND_DAY_WIN_MS, now_ms);
            ash_mutex_unlock(&svc->mu);
            ash_atomic_inc(&svc->rate_limited_total);
            ash_secure_zero(code6, sizeof(code6));
            set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, wait_s);
            return ASH_ACC_ERR_RATE_LIMITED;
        }
    }

    bool exists = (find_account_by_email_hash(svc, eh, norm, NULL) != NULL);
    bool is_decoy = (purpose == ASH_ACC_PURPOSE_REGISTER) ? exists : !exists;
    should_send_mail = !is_decoy;

    if (ip_rl != NULL) ip_rl->send_count++;
    if (em_rl != NULL) {
        em_rl->last_send_ms = now_ms;
        em_rl->day_send_count++;
    }

    ash_acc_otp_t *otp = alloc_otp_slot_locked(svc, eh, purpose, now_ms);
    memset(otp, 0, sizeof(*otp));
    otp->active = true;
    otp->is_decoy = is_decoy;
    otp->email_hash = eh;
    otp->purpose = purpose;
    otp->created_ms = now_ms;
    otp->expire_ms = now_ms + ASH_ACC_OTP_TTL_MS;
    otp->attempts_left = ASH_ACC_OTP_MAX_ATTEMPTS;
    if (is_decoy) {
        if (!ash_csprng(otp->otp_hmac, sizeof(otp->otp_hmac))) {
            memset(otp->otp_hmac, 0xA5, sizeof(otp->otp_hmac));
        }
    } else {
        compute_otp_hmac(svc, eh, purpose, code6, otp->otp_hmac);
    }
    ash_mutex_unlock(&svc->mu);

    /* Only real targets are delivered, so neither the delivery outcome nor its latency may reach the caller or
     * the rate-limit state (no 503, no cooldown rollback): either would reveal whether the mailbox is registered. */
    if (should_send_mail && (svc->cfg.send_otp_fn != NULL)) {
        ash_mutex_lock(&svc->mail_mu);
        if (svc->mail_count < ACC_MAIL_QUEUE_CAP) {
            ash_acc_mail_job_t *job = &svc->mail_q[(svc->mail_head + svc->mail_count) % ACC_MAIL_QUEUE_CAP];
            snprintf(job->email, sizeof(job->email), "%s", norm);
            job->purpose = purpose;
            memcpy(job->code6, code6, sizeof(job->code6));
            svc->mail_count++;
            ash_cond_signal(&svc->mail_cond);
        } else {
            ash_atomic_inc(&svc->mail_failed_total);
        }
        ash_mutex_unlock(&svc->mail_mu);
    }

    if (should_send_mail && (svc->cfg.on_otp_issued != NULL)) {
        svc->cfg.on_otp_issued(norm, purpose, code6, svc->cfg.user_ctx);
    }
    ash_secure_zero(code6, sizeof(code6));

    if (out_cooldown_sec != NULL) *out_cooldown_sec = (uint32_t)(ASH_ACC_OTP_COOLDOWN_MS / 1000ULL);
    if (out_ttl_sec != NULL) *out_ttl_sec = (uint32_t)(ASH_ACC_OTP_TTL_MS / 1000ULL);
    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_prelogin(ash_account_svc_t *svc,
                                   const char *email,
                                   ash_acc_kdf_t *out_kdf,
                                   ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_kdf == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    char norm[ASH_ACC_EMAIL_MAX];
    if (!ash_account_normalize_email(email, norm)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_EMAIL, -1, 0u);
        return ASH_ACC_ERR_INVALID_EMAIL;
    }

    ash_mutex_lock(&svc->mu);
    uint64_t eh = email_siphash(svc, norm);
    const ash_acc_t *acc = find_account_by_email_hash(svc, eh, norm, NULL);
    if (acc != NULL) {
        *out_kdf = acc->kdf;
    } else {
        char msg[9u + ASH_ACC_EMAIL_MAX + 1u];
        int mlen = snprintf(msg, sizeof(msg), "prelogin:%s", norm);
        uint8_t mac[ASH_SHA256_BYTES];
        ash_hmac_sha256(svc->prelogin_secret, sizeof(svc->prelogin_secret), (const uint8_t *)msg,
                        (mlen > 0) ? (size_t)mlen : 0u, mac);
        out_kdf->alg = ASH_ACC_KDF_ALG_ARGON2ID;
        memcpy(out_kdf->salt, mac, ASH_ACC_KDF_SALT_LEN);
        out_kdf->m_kib = ASH_ACC_KDF_MEM_DEF_KIB;
        out_kdf->t = ASH_ACC_KDF_ITER_DEF;
        out_kdf->p = ASH_ACC_KDF_PAR_DEF;
        ash_secure_zero(mac, sizeof(mac));
    }
    ash_mutex_unlock(&svc->mu);

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_register(ash_account_svc_t *svc,
                                   const char *client_ip,
                                   const char *email,
                                   const char *code6,
                                   const ash_acc_kdf_t *kdf,
                                   const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                   const uint8_t *cfg_env,
                                   uint16_t cfg_env_len,
                                   uint32_t cfg_key_epoch,
                                   const ash_acc_device_input_t *dev,
                                   bool keep_signed_in,
                                   ash_acc_auth_result_t *out_auth,
                                   ash_acc_err_detail_t *detail) {
    (void)client_ip;
    if ((svc == NULL) || (auth_verifier == NULL) || (cfg_env == NULL) ||
        (cfg_env_len == 0u) || (cfg_env_len > ASH_ACC_ENV_MAX) ||
        (cfg_key_epoch == 0u) || !validate_device_input(dev) || (out_auth == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    if (!ash_account_validate_kdf(kdf)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_KDF, -1, 0u);
        return ASH_ACC_ERR_INVALID_KDF;
    }

    char norm[ASH_ACC_EMAIL_MAX];
    if (!ash_account_normalize_email(email, norm)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_EMAIL, -1, 0u);
        return ASH_ACC_ERR_INVALID_EMAIL;
    }

    uint64_t now_ms = svc_now_ms(svc);

    ash_mutex_lock(&svc->mu);
    uint64_t eh = email_siphash(svc, norm);
    ash_acc_err_t otp_err = verify_otp_locked(svc, eh, ASH_ACC_PURPOSE_REGISTER, code6, now_ms, false, detail);
    if (otp_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        return otp_err;
    }
    if (find_account_by_email_hash(svc, eh, norm, NULL) != NULL) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_EMAIL_EXISTS, -1, 0u);
        return ASH_ACC_ERR_EMAIL_EXISTS;
    }
    ash_mutex_unlock(&svc->mu);

    /* Perform CSPRNG + 100k PBKDF2 completely outside svc->mu */
    uint8_t acc_id[ASH_ACC_ID_BYTES];
    uint8_t srv_salt[ASH_ACC_SRV_SALT_LEN];
    uint8_t srv_hash[ASH_SHA256_BYTES];
    if (!ash_csprng(acc_id, sizeof(acc_id)) || !ash_csprng(srv_salt, sizeof(srv_salt))) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    acc_id[6] = (uint8_t)((acc_id[6] & 0x0Fu) | 0x40u);
    acc_id[8] = (uint8_t)((acc_id[8] & 0x3Fu) | 0x80u);
    ash_pbkdf2_hmac_sha256(auth_verifier, ASH_ACC_VERIFIER_LEN, srv_salt, sizeof(srv_salt),
                           svc->pbkdf2_iters, srv_hash, sizeof(srv_hash));

    ash_acc_t *acc = (ash_acc_t *)calloc(1u, sizeof(ash_acc_t));
    uint8_t *env_copy = (uint8_t *)malloc(cfg_env_len);
    if ((acc == NULL) || (env_copy == NULL)) {
        free(acc);
        free(env_copy);
        ash_secure_zero(srv_hash, sizeof(srv_hash));
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    memcpy(env_copy, cfg_env, cfg_env_len);
    memcpy(acc->account_id, acc_id, sizeof(acc_id));
    acc->email_hash = eh;
    snprintf(acc->email, sizeof(acc->email), "%s", norm);
    acc->shard_id = shard_index_for_email(acc->email);
    acc->created_at_ms = now_ms;
    acc->kdf = *kdf;
    memcpy(acc->srv_salt, srv_salt, sizeof(srv_salt));
    memcpy(acc->srv_verifier_hash, srv_hash, sizeof(srv_hash));
    acc->cfg_key_epoch = cfg_key_epoch;
    acc->cfg_env_len = cfg_env_len;
    acc->cfg_env = env_copy;
    ash_secure_zero(srv_hash, sizeof(srv_hash));

    char access_tok[ASH_ACC_TOKEN_STR_MAX];
    char refresh_tok[ASH_ACC_TOKEN_STR_MAX];
    char sess_id[ASH_ACC_ID_STR_MAX];

    ash_mutex_lock(&svc->mu);
    if (find_account_by_email_hash(svc, eh, norm, NULL) != NULL) {
        ash_mutex_unlock(&svc->mu);
        free_account(acc);
        set_detail(detail, ASH_ACC_ERR_EMAIL_EXISTS, -1, 0u);
        return ASH_ACC_ERR_EMAIL_EXISTS;
    }
    otp_err = verify_otp_locked(svc, eh, ASH_ACC_PURPOSE_REGISTER, code6, now_ms, true, detail);
    if (otp_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        free_account(acc);
        return otp_err;
    }
    if (!upsert_device_slot_locked(svc, acc, dev, keep_signed_in, now_ms, access_tok, refresh_tok, sess_id) ||
        !insert_account(svc, acc)) {
        ash_mutex_unlock(&svc->mu);
        free_account(acc);
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    fill_auth_result(acc, access_tok, refresh_tok, sess_id, out_auth);
    ash_mutex_unlock(&svc->mu);

    ash_secure_zero(access_tok, sizeof(access_tok));
    ash_secure_zero(refresh_tok, sizeof(refresh_tok));

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_login(ash_account_svc_t *svc,
                                const char *client_ip,
                                const char *email,
                                const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                const ash_acc_device_input_t *dev,
                                bool keep_signed_in,
                                ash_acc_auth_result_t *out_auth,
                                ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (auth_verifier == NULL) || !validate_device_input(dev) || (out_auth == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    char norm[ASH_ACC_EMAIL_MAX];
    if (!ash_account_normalize_email(email, norm)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_EMAIL, -1, 0u);
        return ASH_ACC_ERR_INVALID_EMAIL;
    }

    uint64_t now_ms = svc_now_ms(svc);
    uint8_t salt_copy[ASH_ACC_SRV_SALT_LEN];
    uint8_t dummy_hash[ASH_SHA256_BYTES];
    uint32_t retry_s = 0u;

    ash_mutex_lock(&svc->mu);
    if (!check_auth_ip_limit_locked(svc, client_ip, now_ms, &retry_s)) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }
    uint64_t eh = email_siphash(svc, norm);
    ash_acc_email_rl_t *er = get_email_rl(svc, eh, now_ms);
    if ((er != NULL) && (now_ms < er->backoff_until_ms)) {
        retry_s = ceil_wait_sec(er->backoff_until_ms, now_ms);
        ash_mutex_unlock(&svc->mu);
        ash_atomic_inc(&svc->rate_limited_total);
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }

    const ash_acc_t *acc_ro = find_account_by_email_hash(svc, eh, norm, NULL);
    if (acc_ro != NULL) {
        memcpy(salt_copy, acc_ro->srv_salt, sizeof(salt_copy));
    } else {
        ash_hmac_sha256(svc->prelogin_secret, sizeof(svc->prelogin_secret), norm, strlen(norm), dummy_hash);
        memcpy(salt_copy, dummy_hash, sizeof(salt_copy));
    }
    ash_mutex_unlock(&svc->mu);

    /* Timing-constant PBKDF2 work outside svc->mu for both existing and unknown emails */
    uint8_t computed[ASH_SHA256_BYTES];
    ash_pbkdf2_hmac_sha256(auth_verifier, ASH_ACC_VERIFIER_LEN, salt_copy, sizeof(salt_copy),
                           svc->pbkdf2_iters, computed, sizeof(computed));

    char access_tok[ASH_ACC_TOKEN_STR_MAX];
    char refresh_tok[ASH_ACC_TOKEN_STR_MAX];
    char sess_id[ASH_ACC_ID_STR_MAX];

    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = find_account_by_email_hash(svc, eh, norm, NULL);
    if ((acc != NULL) && !ash_ct_equal(acc->srv_salt, salt_copy, sizeof(salt_copy))) {
        /* Concurrent password change raced during PBKDF2; recompute once with updated salt */
        memcpy(salt_copy, acc->srv_salt, sizeof(salt_copy));
        ash_mutex_unlock(&svc->mu);
        ash_pbkdf2_hmac_sha256(auth_verifier, ASH_ACC_VERIFIER_LEN, salt_copy, sizeof(salt_copy),
                               svc->pbkdf2_iters, computed, sizeof(computed));
        ash_mutex_lock(&svc->mu);
        acc = find_account_by_email_hash(svc, eh, norm, NULL);
    }

    bool ok = (acc != NULL) && ash_ct_equal(computed, acc->srv_verifier_hash, sizeof(computed));
    ash_secure_zero(computed, sizeof(computed));
    ash_secure_zero(dummy_hash, sizeof(dummy_hash));

    if (!ok) {
        record_auth_failure_locked(svc, eh, now_ms);
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_INVALID_CREDENTIALS, -1, 0u);
        return ASH_ACC_ERR_INVALID_CREDENTIALS;
    }

    reset_auth_failure_locked(svc, eh, now_ms);
    if (!upsert_device_slot_locked(svc, acc, dev, keep_signed_in, now_ms, access_tok, refresh_tok, sess_id)) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_TOO_MANY_DEVICES, -1, 0u);
        return ASH_ACC_ERR_TOO_MANY_DEVICES;
    }
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    fill_auth_result(acc, access_tok, refresh_tok, sess_id, out_auth);
    ash_mutex_unlock(&svc->mu);

    ash_secure_zero(access_tok, sizeof(access_tok));
    ash_secure_zero(refresh_tok, sizeof(refresh_tok));

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_refresh_token(ash_account_svc_t *svc,
                                        const char *refresh_token,
                                        char out_access_token[ASH_ACC_TOKEN_STR_MAX],
                                        char out_refresh_token[ASH_ACC_TOKEN_STR_MAX],
                                        ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_access_token == NULL) || (out_refresh_token == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint8_t new_acc[ASH_ACC_TOKEN_RAW_LEN];
    uint8_t new_ref[ASH_ACC_TOKEN_RAW_LEN];
    if (!ash_csprng(new_acc, sizeof(new_acc)) || !ash_csprng(new_ref, sizeof(new_ref))) {
        ash_secure_zero(new_acc, sizeof(new_acc));
        ash_secure_zero(new_ref, sizeof(new_ref));
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, refresh_token, true, now_ms, &acc, &dev_idx);
    if (err != ASH_ACC_OK) {
        if (err == ASH_ACC_ERR_UNAUTHORIZED) err = ASH_ACC_ERR_TOKEN_EXPIRED;
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(new_acc, sizeof(new_acc));
        ash_secure_zero(new_ref, sizeof(new_ref));
        set_detail(detail, err, -1, 0u);
        return err;
    }

    ash_acc_device_t *d = &acc->devices[dev_idx];
    ash_sha256(new_acc, sizeof(new_acc), d->access_hash);
    ash_sha256(new_ref, sizeof(new_ref), d->refresh_hash);
    d->access_exp_ms = now_ms + ASH_ACC_ACCESS_TTL_MS;
    d->refresh_exp_ms = now_ms + (d->keep_signed_in ? ASH_ACC_REFRESH_KEEP_TTL_MS : ASH_ACC_REFRESH_SHORT_TTL_MS);
    d->last_seen_ms = now_ms;
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    ash_hex_encode(new_acc, sizeof(new_acc), out_access_token);
    ash_hex_encode(new_ref, sizeof(new_ref), out_refresh_token);
    ash_mutex_unlock(&svc->mu);

    ash_secure_zero(new_acc, sizeof(new_acc));
    ash_secure_zero(new_ref, sizeof(new_ref));

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_logout(ash_account_svc_t *svc,
                                 const char *access_token,
                                 const char *refresh_token,
                                 ash_acc_err_detail_t *detail) {
    if (svc == NULL) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint64_t now_ms = svc_now_ms(svc);
    bool changed = false;

    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    if (((access_token != NULL) && (access_token[0] != '\0') &&
         (lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx) == ASH_ACC_OK)) ||
        ((refresh_token != NULL) && (refresh_token[0] != '\0') &&
         (lookup_token_locked(svc, refresh_token, true, now_ms, &acc, &dev_idx) == ASH_ACC_OK))) {
        memset(&acc->devices[dev_idx], 0, sizeof(acc->devices[dev_idx]));
        svc->mut_gen++;
        mark_shard_dirty_locked(svc, acc->shard_id);
        changed = true;
    }
    ash_mutex_unlock(&svc->mu);

    if (changed && !persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_reset_verify(ash_account_svc_t *svc,
                                       const char *client_ip,
                                       const char *email,
                                       const char *code6,
                                       char out_reset_ticket[ASH_ACC_TOKEN_STR_MAX],
                                       ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_reset_ticket == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    char norm[ASH_ACC_EMAIL_MAX];
    if (!ash_account_normalize_email(email, norm)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_EMAIL, -1, 0u);
        return ASH_ACC_ERR_INVALID_EMAIL;
    }

    uint8_t ticket_raw[ASH_ACC_TOKEN_RAW_LEN];
    if (!ash_csprng(ticket_raw, sizeof(ticket_raw))) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    uint64_t now_ms = svc_now_ms(svc);
    uint32_t retry_s = 0u;

    ash_mutex_lock(&svc->mu);
    if (!check_auth_ip_limit_locked(svc, client_ip, now_ms, &retry_s)) {
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(ticket_raw, sizeof(ticket_raw));
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }

    uint64_t eh = email_siphash(svc, norm);
    ash_acc_err_t err = verify_otp_locked(svc, eh, ASH_ACC_PURPOSE_RESET_PASSWORD, code6, now_ms, true, detail);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(ticket_raw, sizeof(ticket_raw));
        return err;
    }

    ash_acc_ticket_t *empty = NULL;
    ash_acc_ticket_t *oldest = &svc->tickets[0];
    for (uint32_t i = 0u; i < ACC_TICKET_CAP; ++i) {
        ash_acc_ticket_t *t = &svc->tickets[i];
        if (t->active) {
            if (now_ms >= t->expire_ms) {
                t->active = false;
                if (empty == NULL) empty = t;
            } else if (t->created_ms < oldest->created_ms) {
                oldest = t;
            }
        } else if (empty == NULL) {
            empty = t;
        }
    }
    ash_acc_ticket_t *slot = (empty != NULL) ? empty : oldest;
    memset(slot, 0, sizeof(*slot));
    slot->active = true;
    slot->email_hash = eh;
    ash_sha256(ticket_raw, sizeof(ticket_raw), slot->ticket_hash);
    slot->created_ms = now_ms;
    slot->expire_ms = now_ms + ASH_ACC_RESET_TICKET_TTL_MS;
    ash_hex_encode(ticket_raw, sizeof(ticket_raw), out_reset_ticket);
    ash_mutex_unlock(&svc->mu);

    ash_secure_zero(ticket_raw, sizeof(ticket_raw));
    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_reset_commit(ash_account_svc_t *svc,
                                       const char *client_ip,
                                       const char *email,
                                       const char *reset_ticket,
                                       const ash_acc_kdf_t *kdf,
                                       const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                       const uint8_t *cfg_env,
                                       uint16_t cfg_env_len,
                                       bool replaces_cfg_key,
                                       const ash_acc_device_input_t *dev,
                                       bool keep_signed_in,
                                       ash_acc_auth_result_t *out_auth,
                                       ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (reset_ticket == NULL) || (auth_verifier == NULL) ||
        (cfg_env == NULL) || (cfg_env_len == 0u) || (cfg_env_len > ASH_ACC_ENV_MAX) ||
        !validate_device_input(dev) || (out_auth == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    if (!ash_account_validate_kdf(kdf)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_KDF, -1, 0u);
        return ASH_ACC_ERR_INVALID_KDF;
    }

    char norm[ASH_ACC_EMAIL_MAX];
    if (!ash_account_normalize_email(email, norm)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_EMAIL, -1, 0u);
        return ASH_ACC_ERR_INVALID_EMAIL;
    }

    uint8_t ticket_raw[ASH_ACC_TOKEN_RAW_LEN];
    if ((strlen(reset_ticket) != ((size_t)ASH_ACC_TOKEN_RAW_LEN * 2u)) ||
        !ash_hex_decode(reset_ticket, ticket_raw, sizeof(ticket_raw))) {
        set_detail(detail, ASH_ACC_ERR_RESET_TICKET_INVALID, -1, 0u);
        return ASH_ACC_ERR_RESET_TICKET_INVALID;
    }
    uint8_t ticket_hash[ASH_SHA256_BYTES];
    ash_sha256(ticket_raw, sizeof(ticket_raw), ticket_hash);
    ash_secure_zero(ticket_raw, sizeof(ticket_raw));

    uint64_t now_ms = svc_now_ms(svc);
    uint32_t retry_s = 0u;

    /* Pre-check ticket without consuming before PBKDF2 */
    ash_mutex_lock(&svc->mu);
    if (!check_auth_ip_limit_locked(svc, client_ip, now_ms, &retry_s)) {
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(ticket_hash, sizeof(ticket_hash));
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }
    uint64_t eh = email_siphash(svc, norm);
    bool ticket_ok = false;
    for (uint32_t i = 0u; i < ACC_TICKET_CAP; ++i) {
        ash_acc_ticket_t *t = &svc->tickets[i];
        if (t->active && (t->email_hash == eh) && (now_ms < t->expire_ms) &&
            ash_ct_equal(t->ticket_hash, ticket_hash, sizeof(ticket_hash))) {
            ticket_ok = true;
            break;
        }
    }
    ash_acc_t *acc_check = find_account_by_email_hash(svc, eh, norm, NULL);
    ash_mutex_unlock(&svc->mu);

    if (!ticket_ok || (acc_check == NULL)) {
        ash_secure_zero(ticket_hash, sizeof(ticket_hash));
        ash_atomic_inc(&svc->auth_failures_total);
        set_detail(detail, ASH_ACC_ERR_RESET_TICKET_INVALID, -1, 0u);
        return ASH_ACC_ERR_RESET_TICKET_INVALID;
    }

    /* Outside lock: new salt + 100k PBKDF2 */
    uint8_t new_salt[ASH_ACC_SRV_SALT_LEN];
    uint8_t new_hash[ASH_SHA256_BYTES];
    if (!ash_csprng(new_salt, sizeof(new_salt))) {
        ash_secure_zero(ticket_hash, sizeof(ticket_hash));
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    ash_pbkdf2_hmac_sha256(auth_verifier, ASH_ACC_VERIFIER_LEN, new_salt, sizeof(new_salt),
                           svc->pbkdf2_iters, new_hash, sizeof(new_hash));

    uint8_t *env_copy = (uint8_t *)malloc(cfg_env_len);
    if (env_copy == NULL) {
        ash_secure_zero(ticket_hash, sizeof(ticket_hash));
        ash_secure_zero(new_hash, sizeof(new_hash));
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    memcpy(env_copy, cfg_env, cfg_env_len);

    char access_tok[ASH_ACC_TOKEN_STR_MAX];
    char refresh_tok[ASH_ACC_TOKEN_STR_MAX];
    char sess_id[ASH_ACC_ID_STR_MAX];

    ash_mutex_lock(&svc->mu);
    ash_acc_ticket_t *matched_ticket = NULL;
    for (uint32_t i = 0u; i < ACC_TICKET_CAP; ++i) {
        ash_acc_ticket_t *t = &svc->tickets[i];
        if (t->active && (t->email_hash == eh) && (now_ms < t->expire_ms) &&
            ash_ct_equal(t->ticket_hash, ticket_hash, sizeof(ticket_hash))) {
            matched_ticket = t;
            break;
        }
    }
    ash_secure_zero(ticket_hash, sizeof(ticket_hash));
    ash_acc_t *acc = find_account_by_email_hash(svc, eh, norm, NULL);
    if ((matched_ticket == NULL) || (acc == NULL)) {
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(new_hash, sizeof(new_hash));
        ash_secure_zero(env_copy, cfg_env_len);
        free(env_copy);
        set_detail(detail, ASH_ACC_ERR_RESET_TICKET_INVALID, -1, 0u);
        return ASH_ACC_ERR_RESET_TICKET_INVALID;
    }

    /* Consume single-use ticket */
    matched_ticket->active = false;
    ash_secure_zero(matched_ticket->ticket_hash, sizeof(matched_ticket->ticket_hash));

    acc->kdf = *kdf;
    memcpy(acc->srv_salt, new_salt, sizeof(new_salt));
    memcpy(acc->srv_verifier_hash, new_hash, sizeof(new_hash));
    ash_secure_zero(new_hash, sizeof(new_hash));

    if (acc->cfg_env != NULL) {
        ash_secure_zero(acc->cfg_env, acc->cfg_env_len);
        free(acc->cfg_env);
    }
    acc->cfg_env = env_copy;
    acc->cfg_env_len = cfg_env_len;

    /* M4: Blank-device reset bumps cfg_key_epoch and clears K_cfg-encrypted slots ONLY (secrets untouched) */
    if (replaces_cfg_key) {
        acc->cfg_key_epoch += 1u;
        free_dev_slots(acc);
        acc->dev_min_retained_seq = acc->dev_sync_seq + 1ULL;
        free_cfg_slot(&acc->cfg_basic);
        free_cfg_slot(&acc->cfg_advanced);
    }

    /* Revoke ALL existing sessions, keeping token hashes intact so 401 session_revoked triggers until slot reuse */
    for (uint32_t i = 0u; i < acc->device_count; ++i) {
        if (acc->devices[i].used) {
            acc->devices[i].revoked = true;
            acc->devices[i].revoke_reason = ASH_ACC_REVOKE_SESSION;
        }
    }
    if (!upsert_device_slot_locked(svc, acc, dev, keep_signed_in, now_ms, access_tok, refresh_tok, sess_id)) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_TOO_MANY_DEVICES, -1, 0u);
        return ASH_ACC_ERR_TOO_MANY_DEVICES;
    }

    reset_auth_failure_locked(svc, eh, now_ms);
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    fill_auth_result(acc, access_tok, refresh_tok, sess_id, out_auth);
    ash_mutex_unlock(&svc->mu);

    ash_secure_zero(access_tok, sizeof(access_tok));
    ash_secure_zero(refresh_tok, sizeof(refresh_tok));

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_change_password(ash_account_svc_t *svc,
                                          const char *client_ip,
                                          const char *access_token,
                                          const uint8_t auth_verifier_old[ASH_ACC_VERIFIER_LEN],
                                          const ash_acc_kdf_t *kdf_new,
                                          const uint8_t auth_verifier_new[ASH_ACC_VERIFIER_LEN],
                                          const uint8_t *cfg_env_new,
                                          uint16_t cfg_env_new_len,
                                          uint32_t *out_cfg_key_epoch,
                                          ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (auth_verifier_old == NULL) || (auth_verifier_new == NULL) ||
        (cfg_env_new == NULL) || (cfg_env_new_len == 0u) || (cfg_env_new_len > ASH_ACC_ENV_MAX)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    if (!ash_account_validate_kdf(kdf_new)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_KDF, -1, 0u);
        return ASH_ACC_ERR_INVALID_KDF;
    }

    uint64_t now_ms = svc_now_ms(svc);
    uint32_t retry_s = 0u;
    uint8_t cur_salt[ASH_ACC_SRV_SALT_LEN];
    uint64_t eh = 0ULL;

    ash_mutex_lock(&svc->mu);
    if (!check_auth_ip_limit_locked(svc, client_ip, now_ms, &retry_s)) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    eh = acc->email_hash;
    ash_acc_email_rl_t *er = get_email_rl(svc, eh, now_ms);
    if ((er != NULL) && (now_ms < er->backoff_until_ms)) {
        retry_s = ceil_wait_sec(er->backoff_until_ms, now_ms);
        ash_mutex_unlock(&svc->mu);
        ash_atomic_inc(&svc->rate_limited_total);
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }
    memcpy(cur_salt, acc->srv_salt, sizeof(cur_salt));
    ash_mutex_unlock(&svc->mu);

    /* Outside lock: verify auth_verifier_old first, then derive new hash */
    uint8_t old_computed[ASH_SHA256_BYTES];
    ash_pbkdf2_hmac_sha256(auth_verifier_old, ASH_ACC_VERIFIER_LEN, cur_salt, sizeof(cur_salt),
                           svc->pbkdf2_iters, old_computed, sizeof(old_computed));

    uint8_t new_salt[ASH_ACC_SRV_SALT_LEN];
    uint8_t new_hash[ASH_SHA256_BYTES];
    if (!ash_csprng(new_salt, sizeof(new_salt))) {
        ash_secure_zero(old_computed, sizeof(old_computed));
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    ash_pbkdf2_hmac_sha256(auth_verifier_new, ASH_ACC_VERIFIER_LEN, new_salt, sizeof(new_salt),
                           svc->pbkdf2_iters, new_hash, sizeof(new_hash));

    uint8_t *env_copy = (uint8_t *)malloc(cfg_env_new_len);
    if (env_copy == NULL) {
        ash_secure_zero(old_computed, sizeof(old_computed));
        ash_secure_zero(new_hash, sizeof(new_hash));
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    memcpy(env_copy, cfg_env_new, cfg_env_new_len);

    ash_mutex_lock(&svc->mu);
    acc = NULL;
    dev_idx = 0u;
    auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(old_computed, sizeof(old_computed));
        ash_secure_zero(new_hash, sizeof(new_hash));
        ash_secure_zero(env_copy, cfg_env_new_len);
        free(env_copy);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    if (!ash_ct_equal(acc->srv_salt, cur_salt, sizeof(cur_salt))) {
        memcpy(cur_salt, acc->srv_salt, sizeof(cur_salt));
        ash_mutex_unlock(&svc->mu);
        ash_pbkdf2_hmac_sha256(auth_verifier_old, ASH_ACC_VERIFIER_LEN, cur_salt, sizeof(cur_salt),
                               svc->pbkdf2_iters, old_computed, sizeof(old_computed));
        ash_mutex_lock(&svc->mu);
        auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
        if (auth_err != ASH_ACC_OK) {
            ash_mutex_unlock(&svc->mu);
            ash_secure_zero(old_computed, sizeof(old_computed));
            ash_secure_zero(new_hash, sizeof(new_hash));
            ash_secure_zero(env_copy, cfg_env_new_len);
            free(env_copy);
            set_detail(detail, auth_err, -1, 0u);
            return auth_err;
        }
    }

    bool old_ok = ash_ct_equal(old_computed, acc->srv_verifier_hash, sizeof(old_computed));
    ash_secure_zero(old_computed, sizeof(old_computed));
    if (!old_ok) {
        record_auth_failure_locked(svc, acc->email_hash, now_ms);
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(new_hash, sizeof(new_hash));
        ash_secure_zero(env_copy, cfg_env_new_len);
        free(env_copy);
        set_detail(detail, ASH_ACC_ERR_CURRENT_PASSWORD_WRONG, -1, 0u);
        return ASH_ACC_ERR_CURRENT_PASSWORD_WRONG;
    }

    /* M1: auth_verifier_old passed -> keep cfg_key_epoch unchanged, revoke all OTHER sessions */
    acc->kdf = *kdf_new;
    memcpy(acc->srv_salt, new_salt, sizeof(new_salt));
    memcpy(acc->srv_verifier_hash, new_hash, sizeof(new_hash));
    ash_secure_zero(new_hash, sizeof(new_hash));

    if (acc->cfg_env != NULL) {
        ash_secure_zero(acc->cfg_env, acc->cfg_env_len);
        free(acc->cfg_env);
    }
    acc->cfg_env = env_copy;
    acc->cfg_env_len = cfg_env_new_len;

    for (uint32_t i = 0u; i < acc->device_count; ++i) {
        if ((i != dev_idx) && acc->devices[i].used) {
            acc->devices[i].revoked = true;
            acc->devices[i].revoke_reason = ASH_ACC_REVOKE_SESSION;
        }
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    reset_auth_failure_locked(svc, acc->email_hash, now_ms);
    if (out_cfg_key_epoch != NULL) *out_cfg_key_epoch = acc->cfg_key_epoch;
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    ash_mutex_unlock(&svc->mu);

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_authenticate(ash_account_svc_t *svc,
                                       const char *access_token,
                                       uint8_t out_account_id[ASH_ACC_ID_BYTES],
                                       char out_device_id[ASH_ACC_DEV_ID_MAX],
                                       ash_acc_err_detail_t *detail) {
    if (svc == NULL) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err == ASH_ACC_OK) {
        acc->devices[dev_idx].last_seen_ms = now_ms;
        svc->mut_gen++;
        svc->soft_dirty = true;
        svc->soft_dirty_gen = svc->mut_gen;
        mark_shard_dirty_locked(svc, acc->shard_id);
        if (out_account_id != NULL) memcpy(out_account_id, acc->account_id, ASH_ACC_ID_BYTES);
        if (out_device_id != NULL) {
            snprintf(out_device_id, ASH_ACC_DEV_ID_MAX, "%s", acc->devices[dev_idx].device_id);
        }
    }
    ash_mutex_unlock(&svc->mu);

    set_detail(detail, err, -1, 0u);
    return err;
}

ash_acc_err_t ash_account_list_devices(ash_account_svc_t *svc,
                                       const char *access_token,
                                       ash_acc_device_info_t *out_list,
                                       size_t max_list,
                                       size_t *out_count,
                                       ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_count == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t cur_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &cur_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, err, -1, 0u);
        return err;
    }

    acc->devices[cur_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    size_t cnt = 0u;
    for (uint32_t i = 0u; i < acc->device_count; ++i) {
        const ash_acc_device_t *d = &acc->devices[i];
        if (!d->used || d->revoked) continue;
        if ((out_list != NULL) && (cnt < max_list)) {
            ash_acc_device_info_t *dst = &out_list[cnt];
            memset(dst, 0, sizeof(*dst));
            snprintf(dst->device_id, sizeof(dst->device_id), "%s", d->device_id);
            snprintf(dst->device_name, sizeof(dst->device_name), "%s", d->device_name);
            snprintf(dst->device_code, sizeof(dst->device_code), "%s", d->device_code);
            snprintf(dst->platform, sizeof(dst->platform), "%s", d->platform);
            dst->last_seen_ms = d->last_seen_ms;
            dst->is_current = (i == cur_idx);
        }
        cnt++;
    }
    *out_count = cnt;
    ash_mutex_unlock(&svc->mu);

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_remove_device(ash_account_svc_t *svc,
                                        const char *access_token,
                                        const char *target_device_id,
                                        ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (target_device_id == NULL) || (target_device_id[0] == '\0') ||
        has_ctl_chars(target_device_id, ASH_ACC_DEV_ID_MAX)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t cur_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &cur_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, err, -1, 0u);
        return err;
    }

    if (strcmp(acc->devices[cur_idx].device_id, target_device_id) == 0) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_CANNOT_REMOVE_CURRENT_DEVICE, -1, 0u);
        return ASH_ACC_ERR_CANNOT_REMOVE_CURRENT_DEVICE;
    }

    int32_t target_idx = -1;
    for (uint32_t i = 0u; i < acc->device_count; ++i) {
        if (acc->devices[i].used && !acc->devices[i].revoked &&
            (strcmp(acc->devices[i].device_id, target_device_id) == 0)) {
            target_idx = (int32_t)i;
            break;
        }
    }
    if (target_idx < 0) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_DEVICE_NOT_FOUND, -1, 0u);
        return ASH_ACC_ERR_DEVICE_NOT_FOUND;
    }

    acc->devices[target_idx].revoked = true;
    acc->devices[target_idx].revoke_reason = ASH_ACC_REVOKE_DEVICE;
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    ash_mutex_unlock(&svc->mu);

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

void ash_account_get_metrics(ash_account_svc_t *svc,
                             uint64_t *out_users_total,
                             uint64_t *out_auth_failures_total,
                             uint64_t *out_rate_limited_total,
                             uint64_t *out_mail_failed_total,
                             uint64_t *out_db_bytes,
                             uint64_t *out_persist_failures_total) {
    if (svc == NULL) return;
    if (out_users_total != NULL) {
        ash_mutex_lock(&svc->mu);
        *out_users_total = svc->account_count;
        ash_mutex_unlock(&svc->mu);
    }
    if (out_auth_failures_total != NULL) {
        *out_auth_failures_total = ash_atomic_load(&svc->auth_failures_total);
    }
    if (out_rate_limited_total != NULL) {
        *out_rate_limited_total = ash_atomic_load(&svc->rate_limited_total);
    }
    if (out_mail_failed_total != NULL) {
        *out_mail_failed_total = ash_atomic_load(&svc->mail_failed_total);
    }
    if (out_db_bytes != NULL) {
        *out_db_bytes = ash_atomic_load(&svc->db_bytes);
    }
    if (out_persist_failures_total != NULL) {
        *out_persist_failures_total = ash_atomic_load(&svc->persist_failures_total);
    }
}

size_t ash_account_memory_bytes(ash_account_svc_t *svc) {
    if (svc == NULL) return 0u;
    ash_mutex_lock(&svc->mu);
    size_t total = sizeof(*svc);
    total += (size_t)svc->bucket_cap * sizeof(uint32_t);
    total += (size_t)svc->account_cap * sizeof(ash_acc_t *);
    total += (size_t)ACC_OTP_CAP * sizeof(ash_acc_otp_t);
    total += (size_t)ACC_TICKET_CAP * sizeof(ash_acc_ticket_t);
    total += (size_t)ACC_IP_RL_CAP * sizeof(ash_acc_ip_rl_t);
    total += (size_t)ACC_EMAIL_RL_CAP * sizeof(ash_acc_email_rl_t);
    for (uint32_t i = 0u; i < svc->account_count; ++i) {
        const ash_acc_t *a = svc->accounts[i];
        total += sizeof(*a) + a->cfg_env_len + a->sec_pass_env_len + a->sec_rec_env_len;
        total += (size_t)a->device_cap * sizeof(ash_acc_device_t);
        total += (size_t)a->dev_cap * sizeof(ash_sync_dev_slot_t);
        for (uint32_t j = 0u; j < a->dev_count; ++j) {
            total += a->devs[j].ct_len;
        }
        total += a->cfg_basic.ct_len + a->cfg_advanced.ct_len;
        total += (size_t)a->sec_cap * sizeof(ash_sync_sec_slot_t);
        for (uint32_t j = 0u; j < a->sec_count; ++j) {
            total += a->sec_items[j].ct_len;
        }
    }
    ash_mutex_unlock(&svc->mu);
    return total;
}

/* ---------------- Sync slot helpers (variable-length) ---------------- */

static void mark_sync_dirty_locked(ash_account_svc_t *svc, uint8_t shard_id, uint64_t now_ms) {
    svc->mut_gen++;
    if (!svc->sync_dirty) {
        svc->sync_dirty_since_ms = now_ms;
    }
    svc->sync_dirty = true;
    svc->sync_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, shard_id);
}

ash_acc_err_t ash_account_sync_seed_dev(ash_account_svc_t *svc,
                                        const char *access_token,
                                        const uint8_t record_id[ASH_ACC_ID_BYTES],
                                        const uint8_t *ct,
                                        uint16_t ct_len,
                                        uint64_t *out_version,
                                        uint64_t *out_sync_seq) {
    if ((svc == NULL) || (record_id == NULL) || (ct_len > ASH_SYNC_DEV_CT_MAX) ||
        ((ct_len > 0u) && (ct == NULL))) {
        return ASH_ACC_ERR_INVALID_ARG;
    }
    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        return err;
    }

    ash_sync_dev_slot_t *slot = NULL;
    for (uint32_t i = 0u; i < acc->dev_count; ++i) {
        if (memcmp(acc->devs[i].record_id, record_id, ASH_ACC_ID_BYTES) == 0) {
            slot = &acc->devs[i];
            break;
        }
    }
    if (slot == NULL) {
        uint32_t max_dev_items = svc->cfg.max_sync_dev_items;
        if ((max_dev_items > 0u) && (acc->dev_count >= max_dev_items)) {
            ash_mutex_unlock(&svc->mu);
            return ASH_ACC_ERR_QUOTA_EXCEEDED;
        }
        if (acc->dev_count >= acc->dev_cap) {
            uint32_t ncap = (acc->dev_cap == 0u) ? 16u : (acc->dev_cap * 2u);
            if (ncap < acc->dev_cap) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_STORAGE;
            }
            if ((max_dev_items > 0u) && (ncap > max_dev_items)) ncap = max_dev_items;
            ash_sync_dev_slot_t *na = (ash_sync_dev_slot_t *)realloc(acc->devs, (size_t)ncap * sizeof(*na));
            if (na == NULL) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_STORAGE;
            }
            acc->devs = na;
            acc->dev_cap = ncap;
        }
        slot = &acc->devs[acc->dev_count++];
        memset(slot, 0, sizeof(*slot));
        memcpy(slot->record_id, record_id, ASH_ACC_ID_BYTES);
    }

    uint8_t *copy = NULL;
    if (ct_len > 0u) {
        copy = (uint8_t *)malloc(ct_len);
        if (copy == NULL) {
            ash_mutex_unlock(&svc->mu);
            return ASH_ACC_ERR_STORAGE;
        }
        memcpy(copy, ct, ct_len);
    }
    if (slot->ct != NULL) free(slot->ct);
    slot->ct = copy;
    slot->ct_len = ct_len;
    slot->key_epoch = acc->cfg_key_epoch;
    slot->version += 1ULL;
    acc->dev_sync_seq += 1ULL;
    slot->sync_seq = acc->dev_sync_seq;
    slot->deleted = false;
    slot->updated_at_ms = now_ms;
    snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
    if (out_version != NULL) *out_version = slot->version;
    if (out_sync_seq != NULL) *out_sync_seq = slot->sync_seq;
    mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
    ash_mutex_unlock(&svc->mu);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_sync_get_dev(ash_account_svc_t *svc,
                                       const char *access_token,
                                       const uint8_t record_id[ASH_ACC_ID_BYTES],
                                       uint8_t *out_ct,
                                       uint16_t cap,
                                       uint16_t *out_ct_len,
                                       uint32_t *out_epoch) {
    if ((svc == NULL) || (record_id == NULL) || (out_ct_len == NULL)) return ASH_ACC_ERR_INVALID_ARG;
    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        return err;
    }
    for (uint32_t i = 0u; i < acc->dev_count; ++i) {
        const ash_sync_dev_slot_t *s = &acc->devs[i];
        if (memcmp(s->record_id, record_id, ASH_ACC_ID_BYTES) == 0) {
            if (s->deleted) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_NOT_FOUND;
            }
            if ((out_ct != NULL) && (s->ct_len > cap)) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_INVALID_ARG;
            }
            if ((out_ct != NULL) && (s->ct_len > 0u)) memcpy(out_ct, s->ct, s->ct_len);
            *out_ct_len = s->ct_len;
            if (out_epoch != NULL) *out_epoch = s->key_epoch;
            ash_mutex_unlock(&svc->mu);
            return ASH_ACC_OK;
        }
    }
    ash_mutex_unlock(&svc->mu);
    return ASH_ACC_ERR_NOT_FOUND;
}

ash_acc_err_t ash_account_sync_seed_cfg(ash_account_svc_t *svc,
                                        const char *access_token,
                                        bool is_advanced,
                                        const uint8_t *ct,
                                        uint32_t ct_len,
                                        uint64_t *out_version) {
    if ((svc == NULL) || (ct_len > ASH_SYNC_CFG_CT_MAX) || ((ct_len > 0u) && (ct == NULL))) {
        return ASH_ACC_ERR_INVALID_ARG;
    }
    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        return err;
    }
    uint8_t *copy = NULL;
    if (ct_len > 0u) {
        copy = (uint8_t *)malloc(ct_len);
        if (copy == NULL) {
            ash_mutex_unlock(&svc->mu);
            return ASH_ACC_ERR_STORAGE;
        }
        memcpy(copy, ct, ct_len);
    }
    ash_sync_cfg_slot_t *slot = is_advanced ? &acc->cfg_advanced : &acc->cfg_basic;
    if (slot->ct != NULL) free(slot->ct);
    slot->present = true;
    slot->ct = copy;
    slot->ct_len = ct_len;
    slot->key_epoch = acc->cfg_key_epoch;
    slot->version += 1ULL;
    slot->updated_at_ms = now_ms;
    snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
    if (out_version != NULL) *out_version = slot->version;
    mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
    ash_mutex_unlock(&svc->mu);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_sync_get_cfg(ash_account_svc_t *svc,
                                       const char *access_token,
                                       bool is_advanced,
                                       uint8_t *out_ct,
                                       uint32_t cap,
                                       uint32_t *out_ct_len,
                                       uint32_t *out_epoch) {
    if ((svc == NULL) || (out_ct_len == NULL)) return ASH_ACC_ERR_INVALID_ARG;
    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        return err;
    }
    const ash_sync_cfg_slot_t *slot = is_advanced ? &acc->cfg_advanced : &acc->cfg_basic;
    if (!slot->present) {
        ash_mutex_unlock(&svc->mu);
        return ASH_ACC_ERR_NOT_FOUND;
    }
    if ((out_ct != NULL) && (slot->ct_len > cap)) {
        ash_mutex_unlock(&svc->mu);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    if ((out_ct != NULL) && (slot->ct_len > 0u)) memcpy(out_ct, slot->ct, slot->ct_len);
    *out_ct_len = slot->ct_len;
    if (out_epoch != NULL) *out_epoch = slot->key_epoch;
    ash_mutex_unlock(&svc->mu);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_sync_seed_sec(ash_account_svc_t *svc,
                                        const char *access_token,
                                        const uint8_t secret_id[ASH_ACC_ID_BYTES],
                                        const uint8_t *ct,
                                        uint16_t ct_len,
                                        uint64_t *out_version,
                                        uint64_t *out_sync_seq) {
    if ((svc == NULL) || (secret_id == NULL) || (ct_len > ASH_SYNC_SEC_CT_MAX) ||
        ((ct_len > 0u) && (ct == NULL))) {
        return ASH_ACC_ERR_INVALID_ARG;
    }
    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        return err;
    }
    if (acc->sec_key_epoch == 0u) acc->sec_key_epoch = 1u;

    ash_sync_sec_slot_t *slot = NULL;
    for (uint32_t i = 0u; i < acc->sec_count; ++i) {
        if (memcmp(acc->sec_items[i].secret_id, secret_id, ASH_ACC_ID_BYTES) == 0) {
            slot = &acc->sec_items[i];
            break;
        }
    }
    if (slot == NULL) {
        uint32_t max_sec_items = svc->cfg.max_sync_sec_items;
        if ((max_sec_items > 0u) && (acc->sec_count >= max_sec_items)) {
            ash_mutex_unlock(&svc->mu);
            return ASH_ACC_ERR_QUOTA_EXCEEDED;
        }
        if (acc->sec_count >= acc->sec_cap) {
            uint32_t ncap = (acc->sec_cap == 0u) ? 16u : (acc->sec_cap * 2u);
            if (ncap < acc->sec_cap) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_STORAGE;
            }
            if ((max_sec_items > 0u) && (ncap > max_sec_items)) ncap = max_sec_items;
            ash_sync_sec_slot_t *na = (ash_sync_sec_slot_t *)realloc(acc->sec_items, (size_t)ncap * sizeof(*na));
            if (na == NULL) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_STORAGE;
            }
            acc->sec_items = na;
            acc->sec_cap = ncap;
        }
        slot = &acc->sec_items[acc->sec_count++];
        memset(slot, 0, sizeof(*slot));
        memcpy(slot->secret_id, secret_id, ASH_ACC_ID_BYTES);
    }

    uint8_t *copy = NULL;
    if (ct_len > 0u) {
        copy = (uint8_t *)malloc(ct_len);
        if (copy == NULL) {
            ash_mutex_unlock(&svc->mu);
            return ASH_ACC_ERR_STORAGE;
        }
        memcpy(copy, ct, ct_len);
    }
    if (slot->ct != NULL) free(slot->ct);
    slot->ct = copy;
    slot->ct_len = ct_len;
    slot->sec_key_epoch = acc->sec_key_epoch;
    slot->version += 1ULL;
    acc->sec_sync_seq += 1ULL;
    slot->sync_seq = acc->sec_sync_seq;
    slot->deleted = false;
    slot->updated_at_ms = now_ms;
    snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
    if (out_version != NULL) *out_version = slot->version;
    if (out_sync_seq != NULL) *out_sync_seq = slot->sync_seq;
    mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
    ash_mutex_unlock(&svc->mu);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_sync_get_sec(ash_account_svc_t *svc,
                                       const char *access_token,
                                       const uint8_t secret_id[ASH_ACC_ID_BYTES],
                                       uint8_t *out_ct,
                                       uint16_t cap,
                                       uint16_t *out_ct_len,
                                       uint32_t *out_epoch) {
    if ((svc == NULL) || (secret_id == NULL) || (out_ct_len == NULL)) return ASH_ACC_ERR_INVALID_ARG;
    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        return err;
    }
    for (uint32_t i = 0u; i < acc->sec_count; ++i) {
        const ash_sync_sec_slot_t *s = &acc->sec_items[i];
        if (memcmp(s->secret_id, secret_id, ASH_ACC_ID_BYTES) == 0) {
            if (s->deleted) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_NOT_FOUND;
            }
            if ((out_ct != NULL) && (s->ct_len > cap)) {
                ash_mutex_unlock(&svc->mu);
                return ASH_ACC_ERR_INVALID_ARG;
            }
            if ((out_ct != NULL) && (s->ct_len > 0u)) memcpy(out_ct, s->ct, s->ct_len);
            *out_ct_len = s->ct_len;
            if (out_epoch != NULL) *out_epoch = s->sec_key_epoch;
            ash_mutex_unlock(&svc->mu);
            return ASH_ACC_OK;
        }
    }
    ash_mutex_unlock(&svc->mu);
    return ASH_ACC_ERR_NOT_FOUND;
}

/* ---------------- D1-02 Devices Blind-Sync ---------------- */

static void copy_dev_slot_view(const ash_sync_dev_slot_t *s, ash_sync_dev_view_t *v) {
    memset(v, 0, sizeof(*v));
    memcpy(v->record_id, s->record_id, ASH_ACC_ID_BYTES);
    v->key_epoch     = s->key_epoch;
    v->version       = s->version;
    v->sync_seq      = s->sync_seq;
    v->deleted       = s->deleted;
    v->updated_at_ms = s->updated_at_ms;
    snprintf(v->updated_by_device, sizeof(v->updated_by_device), "%s", s->updated_by_device);
    v->ct_len = s->ct_len;
    if ((s->ct_len > 0u) && (s->ct != NULL)) {
        memcpy(v->ct, s->ct, s->ct_len);
    }
}

static int cmp_dev_slot_ptr_seq(const void *pa, const void *pb) {
    const ash_sync_dev_slot_t *const *a = (const ash_sync_dev_slot_t *const *)pa;
    const ash_sync_dev_slot_t *const *b = (const ash_sync_dev_slot_t *const *)pb;
    if ((*a)->sync_seq < (*b)->sync_seq) return -1;
    if ((*a)->sync_seq > (*b)->sync_seq) return 1;
    return 0;
}

ash_acc_err_t ash_account_pull_devices(ash_account_svc_t *svc,
                                       const char *access_token,
                                       uint64_t since_seq,
                                       uint32_t limit,
                                       uint32_t *out_cfg_key_epoch,
                                       uint8_t out_cfg_env[ASH_ACC_ENV_MAX],
                                       uint16_t *out_cfg_env_len,
                                       uint64_t *out_server_seq,
                                       uint64_t *out_min_retained_seq,
                                       bool *out_has_more,
                                       ash_sync_dev_view_t *out_items,
                                       size_t max_items,
                                       size_t *out_count,
                                       ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_count == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    if (out_cfg_key_epoch != NULL) *out_cfg_key_epoch = acc->cfg_key_epoch;
    if (out_cfg_env_len != NULL) *out_cfg_env_len = acc->cfg_env_len;
    if ((out_cfg_env != NULL) && (acc->cfg_env_len > 0u) && (acc->cfg_env != NULL)) {
        memcpy(out_cfg_env, acc->cfg_env, acc->cfg_env_len);
    }
    if (out_server_seq != NULL) *out_server_seq = acc->dev_sync_seq;
    if (out_min_retained_seq != NULL) *out_min_retained_seq = acc->dev_min_retained_seq;

    if ((since_seq > 0ULL) && (since_seq < acc->dev_min_retained_seq)) {
        *out_count = 0u;
        if (out_has_more != NULL) *out_has_more = false;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_GONE, -1, 0u);
        return ASH_ACC_ERR_GONE;
    }

    ash_sync_dev_slot_t *stack_matched[64];
    ash_sync_dev_slot_t **matched = stack_matched;
    if (acc->dev_count > 64u) {
        matched = (ash_sync_dev_slot_t **)malloc((size_t)acc->dev_count * sizeof(ash_sync_dev_slot_t *));
        if (matched == NULL) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
            return ASH_ACC_ERR_STORAGE;
        }
    }
    size_t match_cnt = 0u;
    for (uint32_t i = 0u; i < acc->dev_count; ++i) {
        if (acc->devs[i].sync_seq > since_seq) {
            matched[match_cnt++] = &acc->devs[i];
        }
    }
    if (match_cnt > 1u) {
        qsort(matched, match_cnt, sizeof(void *), cmp_dev_slot_ptr_seq);
    }

    size_t lim = (limit == 0u || limit > 256u) ? 256u : (size_t)limit;
    if ((out_items != NULL) && (lim > max_items)) lim = max_items;
    size_t take = (match_cnt < lim) ? match_cnt : lim;
    if (out_has_more != NULL) *out_has_more = (match_cnt > take);
    if (out_items != NULL) {
        for (size_t i = 0u; i < take; ++i) {
            copy_dev_slot_view(matched[i], &out_items[i]);
        }
    }
    if (matched != stack_matched) free(matched);
    *out_count = take;
    ash_mutex_unlock(&svc->mu);

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_put_device(ash_account_svc_t *svc,
                                     const char *access_token,
                                     const uint8_t record_id[ASH_ACC_ID_BYTES],
                                     uint64_t base_version,
                                     bool has_if_match,
                                     uint64_t if_match_version,
                                     const char *client_mutation_id,
                                     uint32_t key_epoch,
                                     bool deleted,
                                     const uint8_t *ct,
                                     uint16_t ct_len,
                                     ash_sync_dev_put_result_t *out_res,
                                     ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (record_id == NULL) || (out_res == NULL) ||
        (client_mutation_id == NULL) || (client_mutation_id[0] == '\0') ||
        has_ctl_chars(client_mutation_id, ASH_SYNC_CLIENT_MUT_MAX) ||
        (ct == NULL) || (ct_len == 0u) || (ct_len > ASH_SYNC_DEV_CT_MAX)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    memset(out_res, 0, sizeof(*out_res));
    uint64_t now_ms = svc_now_ms(svc);

    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    if (key_epoch != acc->cfg_key_epoch) {
        out_res->conflict_kind     = ASH_SYNC_CONFLICT_EPOCH;
        out_res->current_cfg_epoch = acc->cfg_key_epoch;
        out_res->cfg_env_len       = acc->cfg_env_len;
        if ((acc->cfg_env_len > 0u) && (acc->cfg_env != NULL)) {
            memcpy(out_res->cfg_env, acc->cfg_env, acc->cfg_env_len);
        }
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_CONFLICT, -1, 0u);
        return ASH_ACC_ERR_CONFLICT;
    }

    ash_sync_dev_slot_t *slot = NULL;
    for (uint32_t i = 0u; i < acc->dev_count; ++i) {
        if (memcmp(acc->devs[i].record_id, record_id, ASH_ACC_ID_BYTES) == 0) {
            slot = &acc->devs[i];
            break;
        }
    }

    if (slot == NULL) {
        if ((base_version != 0ULL) || (has_if_match && (if_match_version != 0ULL))) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_INVALID_VERSION, -1, 0u);
            return ASH_ACC_ERR_INVALID_VERSION;
        }

        uint32_t max_dev_items = svc->cfg.max_sync_dev_items;
        if ((max_dev_items > 0u) && (acc->dev_count >= max_dev_items)) {
            /* Evict expired tombstones (>= 90 days deleted) */
            uint32_t keep_idx = 0u;
            uint64_t max_evicted_seq = 0ULL;
            bool evicted_any = false;
            for (uint32_t i = 0u; i < acc->dev_count; ++i) {
                ash_sync_dev_slot_t *cand = &acc->devs[i];
                bool expired_tomb = cand->deleted && (cand->deleted_at_ms != 0ULL) &&
                                    (now_ms >= cand->deleted_at_ms) &&
                                    ((now_ms - cand->deleted_at_ms) >= ASH_ACC_DEV_IDLE_EVICT_MS);
                if (expired_tomb) {
                    if (cand->sync_seq > max_evicted_seq) max_evicted_seq = cand->sync_seq;
                    evicted_any = true;
                    if (cand->ct != NULL) {
                        ash_secure_zero(cand->ct, cand->ct_len);
                        free(cand->ct);
                    }
                } else {
                    if (keep_idx != i) {
                        acc->devs[keep_idx] = acc->devs[i];
                    }
                    keep_idx++;
                }
            }
            acc->dev_count = keep_idx;
            if (evicted_any && ((max_evicted_seq + 1ULL) > acc->dev_min_retained_seq)) {
                acc->dev_min_retained_seq = max_evicted_seq + 1ULL;
            }
            if (acc->dev_count >= max_dev_items) {
                ash_mutex_unlock(&svc->mu);
                set_detail(detail, ASH_ACC_ERR_QUOTA_EXCEEDED, -1, 0u);
                return ASH_ACC_ERR_QUOTA_EXCEEDED;
            }
        }

        if (acc->dev_count >= acc->dev_cap) {
            uint32_t ncap = (acc->dev_cap == 0u) ? 16u : (acc->dev_cap * 2u);
            if (ncap < acc->dev_cap) {
                ash_mutex_unlock(&svc->mu);
                set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
                return ASH_ACC_ERR_STORAGE;
            }
            if ((max_dev_items > 0u) && (ncap > max_dev_items)) ncap = max_dev_items;
            ash_sync_dev_slot_t *na = (ash_sync_dev_slot_t *)realloc(acc->devs, (size_t)ncap * sizeof(*na));
            if (na == NULL) {
                ash_mutex_unlock(&svc->mu);
                set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
                return ASH_ACC_ERR_STORAGE;
            }
            acc->devs = na;
            acc->dev_cap = ncap;
        }

        uint8_t *copy = (uint8_t *)malloc(ct_len);
        if (copy == NULL) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
            return ASH_ACC_ERR_STORAGE;
        }
        memcpy(copy, ct, ct_len);

        slot = &acc->devs[acc->dev_count++];
        memset(slot, 0, sizeof(*slot));
        memcpy(slot->record_id, record_id, ASH_ACC_ID_BYTES);
        slot->key_epoch     = acc->cfg_key_epoch;
        slot->version       = 1ULL;
        acc->dev_sync_seq  += 1ULL;
        slot->sync_seq      = acc->dev_sync_seq;
        slot->deleted       = deleted;
        slot->deleted_at_ms = deleted ? now_ms : 0ULL;
        slot->updated_at_ms = now_ms;
        snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
        snprintf(slot->last_mutation_id, sizeof(slot->last_mutation_id), "%s", client_mutation_id);
        slot->ct_len = ct_len;
        slot->ct     = copy;

        out_res->version  = slot->version;
        out_res->sync_seq = slot->sync_seq;
        mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_OK, -1, 0u);
        return ASH_ACC_OK;
    }

    /* Existing slot: idempotent retry check */
    if ((slot->version == (base_version + 1ULL)) &&
        (strcmp(slot->last_mutation_id, client_mutation_id) == 0)) {
        out_res->version  = slot->version;
        out_res->sync_seq = slot->sync_seq;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_OK, -1, 0u);
        return ASH_ACC_OK;
    }

    /* Double delete convergence */
    if (deleted && slot->deleted) {
        out_res->version  = slot->version;
        out_res->sync_seq = slot->sync_seq;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_OK, -1, 0u);
        return ASH_ACC_OK;
    }

    if (base_version > slot->version) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_INVALID_VERSION, -1, 0u);
        return ASH_ACC_ERR_INVALID_VERSION;
    }

    if ((base_version < slot->version) || (has_if_match && (if_match_version != slot->version))) {
        out_res->conflict_kind     = ASH_SYNC_CONFLICT_VERSION;
        out_res->has_server_record = true;
        copy_dev_slot_view(slot, &out_res->server_record);
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_CONFLICT, -1, 0u);
        return ASH_ACC_ERR_CONFLICT;
    }

    uint8_t *new_ct = (uint8_t *)malloc(ct_len);
    if (new_ct == NULL) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    memcpy(new_ct, ct, ct_len);

    if (slot->ct != NULL) {
        ash_secure_zero(slot->ct, slot->ct_len);
        free(slot->ct);
    }
    slot->ct            = new_ct;
    slot->ct_len        = ct_len;
    slot->key_epoch     = acc->cfg_key_epoch;
    slot->version      += 1ULL;
    acc->dev_sync_seq  += 1ULL;
    slot->sync_seq      = acc->dev_sync_seq;
    slot->deleted       = deleted;
    slot->deleted_at_ms = deleted ? ((slot->deleted_at_ms != 0ULL) ? slot->deleted_at_ms : now_ms) : 0ULL;
    slot->updated_at_ms = now_ms;
    snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
    snprintf(slot->last_mutation_id, sizeof(slot->last_mutation_id), "%s", client_mutation_id);

    out_res->version  = slot->version;
    out_res->sync_seq = slot->sync_seq;
    mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
    ash_mutex_unlock(&svc->mu);
    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

/* ---------------- D1-03 Secrets Blind-Sync ---------------- */

static void copy_sec_slot_view(const ash_sync_sec_slot_t *s, ash_sync_sec_view_t *v) {
    memset(v, 0, sizeof(*v));
    memcpy(v->secret_id, s->secret_id, ASH_ACC_ID_BYTES);
    v->sec_key_epoch = s->sec_key_epoch;
    v->version       = s->version;
    v->sync_seq      = s->sync_seq;
    v->deleted       = s->deleted;
    v->updated_at_ms = s->updated_at_ms;
    snprintf(v->updated_by_device, sizeof(v->updated_by_device), "%s", s->updated_by_device);
    v->ct_len = s->ct_len;
    if ((s->ct_len > 0u) && (s->ct != NULL)) {
        memcpy(v->ct, s->ct, s->ct_len);
    }
}

static int cmp_sec_slot_ptr_seq(const void *pa, const void *pb) {
    const ash_sync_sec_slot_t *const *a = (const ash_sync_sec_slot_t *const *)pa;
    const ash_sync_sec_slot_t *const *b = (const ash_sync_sec_slot_t *const *)pb;
    if ((*a)->sync_seq < (*b)->sync_seq) return -1;
    if ((*a)->sync_seq > (*b)->sync_seq) return 1;
    return 0;
}

ash_acc_err_t ash_account_get_secrets_envelope(ash_account_svc_t *svc,
                                               const char *access_token,
                                               ash_sync_sec_env_view_t *out_env,
                                               ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_env == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    memset(out_env, 0, sizeof(*out_env));
    uint64_t now_ms = svc_now_ms(svc);

    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    out_env->sec_key_epoch = acc->sec_key_epoch;
    if (!acc->sec_configured || (acc->sec_pass_env_len == 0u) || (acc->sec_rec_env_len == 0u)) {
        out_env->configured = false;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_NOT_FOUND, -1, 0u);
        return ASH_ACC_ERR_NOT_FOUND;
    }
    out_env->configured   = true;
    out_env->kdf          = acc->sec_kdf;
    out_env->pass_env_len = acc->sec_pass_env_len;
    memcpy(out_env->pass_env, acc->sec_pass_env, acc->sec_pass_env_len);
    out_env->rec_env_len  = acc->sec_rec_env_len;
    memcpy(out_env->rec_env, acc->sec_rec_env, acc->sec_rec_env_len);
    ash_mutex_unlock(&svc->mu);

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_put_secrets_envelope(ash_account_svc_t *svc,
                                               const char *access_token,
                                               uint32_t new_sec_key_epoch,
                                               bool has_expected_epoch,
                                               uint32_t expected_epoch,
                                               const ash_acc_kdf_t *kdf,
                                               const uint8_t *pass_env,
                                               uint16_t pass_env_len,
                                               const uint8_t *rec_env,
                                               uint16_t rec_env_len,
                                               const uint8_t new_proof_verifier[ASH_ACC_VERIFIER_LEN],
                                               bool has_old_proof,
                                               const uint8_t old_proof_key[ASH_ACC_VERIFIER_LEN],
                                               const uint8_t proof_hmac[ASH_ACC_VERIFIER_LEN],
                                               const ash_sync_sec_rotate_item_t *rotated_items,
                                               size_t rotated_count,
                                               uint32_t *out_sec_epoch,
                                               ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (new_sec_key_epoch == 0u) || !ash_account_validate_kdf(kdf) ||
        (pass_env == NULL) || (pass_env_len == 0u) || (pass_env_len > ASH_ACC_ENV_MAX) ||
        (rec_env == NULL) || (rec_env_len == 0u) || (rec_env_len > ASH_ACC_ENV_MAX) ||
        (new_proof_verifier == NULL) ||
        ((rotated_count > 0u) && (rotated_items == NULL)) ||
        (rotated_count > 1048576u) ||
        ((svc->cfg.max_sync_sec_items > 0u) && (rotated_count > svc->cfg.max_sync_sec_items))) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    for (size_t i = 0u; i < rotated_count; ++i) {
        if ((rotated_items[i].ct == NULL) || (rotated_items[i].ct_len == 0u) ||
            (rotated_items[i].ct_len > ASH_SYNC_SEC_CT_MAX) ||
            (rotated_items[i].key_epoch != new_sec_key_epoch) ||
            (rotated_items[i].base_version == UINT64_MAX)) {
            set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
            return ASH_ACC_ERR_INVALID_ARG;
        }
    }

    uint8_t *pass_copy = (uint8_t *)malloc(pass_env_len);
    uint8_t *rec_copy  = (uint8_t *)malloc(rec_env_len);
    if ((pass_copy == NULL) || (rec_copy == NULL)) {
        free(pass_copy);
        free(rec_copy);
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    memcpy(pass_copy, pass_env, pass_env_len);
    memcpy(rec_copy, rec_env, rec_env_len);

    ash_sync_sec_slot_t *new_slots = NULL;
    if (rotated_count > 0u) {
        new_slots = (ash_sync_sec_slot_t *)calloc(rotated_count, sizeof(ash_sync_sec_slot_t));
        if (new_slots == NULL) {
            ash_secure_zero(pass_copy, pass_env_len);
            ash_secure_zero(rec_copy, rec_env_len);
            free(pass_copy);
            free(rec_copy);
            set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
            return ASH_ACC_ERR_STORAGE;
        }
        for (size_t i = 0u; i < rotated_count; ++i) {
            new_slots[i].ct = (uint8_t *)malloc(rotated_items[i].ct_len);
            if (new_slots[i].ct == NULL) {
                for (size_t j = 0u; j < i; ++j) {
                    ash_secure_zero(new_slots[j].ct, new_slots[j].ct_len);
                    free(new_slots[j].ct);
                }
                free(new_slots);
                ash_secure_zero(pass_copy, pass_env_len);
                ash_secure_zero(rec_copy, rec_env_len);
                free(pass_copy);
                free(rec_copy);
                set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
                return ASH_ACC_ERR_STORAGE;
            }
            memcpy(new_slots[i].ct, rotated_items[i].ct, rotated_items[i].ct_len);
            new_slots[i].ct_len = rotated_items[i].ct_len;
        }
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err == ASH_ACC_OK) {
        acc->devices[dev_idx].last_seen_ms = now_ms;
        /* The proof is a bearer credential that rotates on every accepted PUT, not a challenge-response: the server stores
         * only SHA256(key) and so cannot check an HMAC over a nonce. Changing that is a wire change (F15-5, option A:
         * accepted; replay reproduced by the disabled test in gtest_sync_secrets.cpp). */
        if (acc->sec_configured) {
            if (!has_old_proof || (old_proof_key == NULL) || (proof_hmac == NULL)) {
                err = ASH_ACC_ERR_PROOF_INVALID;
            } else {
                uint8_t key_digest[ASH_SHA256_BYTES];
                ash_sha256(old_proof_key, ASH_ACC_VERIFIER_LEN, key_digest);
                bool key_ok = ash_ct_equal(key_digest, acc->sec_proof_verifier, ASH_SHA256_BYTES);
                ash_secure_zero(key_digest, sizeof(key_digest));

                char mac_msg[48];
                int mn = snprintf(mac_msg, sizeof(mac_msg), "envelope:%u", (unsigned)new_sec_key_epoch);
                uint8_t mac_calc[ASH_SHA256_BYTES];
                bool mac_ok = false;
                if ((mn > 0) && ((size_t)mn < sizeof(mac_msg))) {
                    ash_hmac_sha256(old_proof_key, ASH_ACC_VERIFIER_LEN, mac_msg, (size_t)mn, mac_calc);
                    mac_ok = ash_ct_equal(mac_calc, proof_hmac, ASH_SHA256_BYTES);
                    ash_secure_zero(mac_calc, sizeof(mac_calc));
                }

                if (!key_ok || !mac_ok) {
                    err = ASH_ACC_ERR_PROOF_INVALID;
                } else if (!has_expected_epoch || (expected_epoch != acc->sec_key_epoch) ||
                           (new_sec_key_epoch != (acc->sec_key_epoch + 1u))) {
                    err = ASH_ACC_ERR_CONFLICT;
                    if (out_sec_epoch != NULL) *out_sec_epoch = acc->sec_key_epoch;
                }
            }
        } else {
            if (acc->sec_key_epoch == 0u) {
                if ((has_expected_epoch && (expected_epoch != 0u)) || (new_sec_key_epoch != 1u)) {
                    err = ASH_ACC_ERR_CONFLICT;
                    if (out_sec_epoch != NULL) *out_sec_epoch = acc->sec_key_epoch;
                }
            } else {
                if (!has_expected_epoch || (expected_epoch != acc->sec_key_epoch) ||
                    (new_sec_key_epoch != (acc->sec_key_epoch + 1u))) {
                    err = ASH_ACC_ERR_CONFLICT;
                    if (out_sec_epoch != NULL) *out_sec_epoch = acc->sec_key_epoch;
                }
            }
        }
    }

    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        if (new_slots != NULL) {
            for (size_t i = 0u; i < rotated_count; ++i) {
                if (new_slots[i].ct != NULL) {
                    ash_secure_zero(new_slots[i].ct, new_slots[i].ct_len);
                    free(new_slots[i].ct);
                }
            }
            free(new_slots);
        }
        ash_secure_zero(pass_copy, pass_env_len);
        ash_secure_zero(rec_copy, rec_env_len);
        free(pass_copy);
        free(rec_copy);
        if (err == ASH_ACC_ERR_PROOF_INVALID) ash_atomic_inc(&svc->auth_failures_total);
        set_detail(detail, err, -1, 0u);
        return err;
    }

    /* Commit envelope update & optional rotated ciphertexts atomically under svc->mu */
    if (acc->sec_pass_env != NULL) {
        ash_secure_zero(acc->sec_pass_env, acc->sec_pass_env_len);
        free(acc->sec_pass_env);
    }
    if (acc->sec_rec_env != NULL) {
        ash_secure_zero(acc->sec_rec_env, acc->sec_rec_env_len);
        free(acc->sec_rec_env);
    }
    acc->sec_configured   = true;
    acc->sec_key_epoch    = new_sec_key_epoch;
    acc->sec_kdf          = *kdf;
    memcpy(acc->sec_proof_verifier, new_proof_verifier, ASH_ACC_VERIFIER_LEN);
    acc->sec_pass_env     = pass_copy;
    acc->sec_pass_env_len = pass_env_len;
    acc->sec_rec_env      = rec_copy;
    acc->sec_rec_env_len  = rec_env_len;

    if (rotated_count > 0u) {
        uint64_t prev_max = acc->sec_sync_seq;
        free_sec_slots(acc);
        for (size_t i = 0u; i < rotated_count; ++i) {
            const ash_sync_sec_rotate_item_t *ri = &rotated_items[i];
            ash_sync_sec_slot_t *s = &new_slots[i];
            memcpy(s->secret_id, ri->secret_id, ASH_ACC_ID_BYTES);
            s->sec_key_epoch = new_sec_key_epoch;
            s->version       = ri->base_version + 1ULL;
            acc->sec_sync_seq += 1ULL;
            s->sync_seq      = acc->sec_sync_seq;
            s->deleted       = ri->deleted;
            s->deleted_at_ms = ri->deleted ? now_ms : 0ULL;
            s->updated_at_ms = now_ms;
            snprintf(s->updated_by_device, sizeof(s->updated_by_device), "%s",
                     acc->devices[dev_idx].device_id);
        }
        acc->sec_items = new_slots;
        acc->sec_count = (uint32_t)rotated_count;
        acc->sec_cap   = (uint32_t)rotated_count;
        if ((prev_max + 1ULL) > acc->sec_min_retained_seq) {
            acc->sec_min_retained_seq = prev_max + 1ULL;
        }
    }

    if (out_sec_epoch != NULL) *out_sec_epoch = acc->sec_key_epoch;
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    ash_mutex_unlock(&svc->mu);

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_clear_secrets(ash_account_svc_t *svc,
                                        const char *client_ip,
                                        const char *access_token,
                                        const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                        ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (auth_verifier == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint64_t now_ms = svc_now_ms(svc);
    uint32_t retry_s = 0u;
    uint8_t cur_salt[ASH_ACC_SRV_SALT_LEN];

    ash_mutex_lock(&svc->mu);
    if (!check_auth_ip_limit_locked(svc, client_ip, now_ms, &retry_s)) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    ash_acc_email_rl_t *er = get_email_rl(svc, acc->email_hash, now_ms);
    if ((er != NULL) && (now_ms < er->backoff_until_ms)) {
        retry_s = ceil_wait_sec(er->backoff_until_ms, now_ms);
        ash_mutex_unlock(&svc->mu);
        ash_atomic_inc(&svc->rate_limited_total);
        set_detail(detail, ASH_ACC_ERR_RATE_LIMITED, -1, retry_s);
        return ASH_ACC_ERR_RATE_LIMITED;
    }
    memcpy(cur_salt, acc->srv_salt, sizeof(cur_salt));
    ash_mutex_unlock(&svc->mu);

    uint8_t computed[ASH_SHA256_BYTES];
    ash_pbkdf2_hmac_sha256(auth_verifier, ASH_ACC_VERIFIER_LEN, cur_salt, sizeof(cur_salt),
                           svc->pbkdf2_iters, computed, sizeof(computed));

    ash_mutex_lock(&svc->mu);
    acc = NULL;
    dev_idx = 0u;
    auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        ash_secure_zero(computed, sizeof(computed));
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    if (!ash_ct_equal(acc->srv_salt, cur_salt, sizeof(cur_salt))) {
        memcpy(cur_salt, acc->srv_salt, sizeof(cur_salt));
        ash_mutex_unlock(&svc->mu);
        ash_pbkdf2_hmac_sha256(auth_verifier, ASH_ACC_VERIFIER_LEN, cur_salt, sizeof(cur_salt),
                               svc->pbkdf2_iters, computed, sizeof(computed));
        ash_mutex_lock(&svc->mu);
        auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
        if (auth_err != ASH_ACC_OK) {
            ash_mutex_unlock(&svc->mu);
            ash_secure_zero(computed, sizeof(computed));
            set_detail(detail, auth_err, -1, 0u);
            return auth_err;
        }
    }

    bool pw_ok = ash_ct_equal(computed, acc->srv_verifier_hash, sizeof(computed));
    ash_secure_zero(computed, sizeof(computed));
    if (!pw_ok) {
        record_auth_failure_locked(svc, acc->email_hash, now_ms);
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_WRONG_PASSWORD, -1, 0u);
        return ASH_ACC_ERR_WRONG_PASSWORD;
    }

    reset_auth_failure_locked(svc, acc->email_hash, now_ms);
    if (acc->sec_pass_env != NULL) {
        ash_secure_zero(acc->sec_pass_env, acc->sec_pass_env_len);
        free(acc->sec_pass_env);
        acc->sec_pass_env = NULL;
    }
    if (acc->sec_rec_env != NULL) {
        ash_secure_zero(acc->sec_rec_env, acc->sec_rec_env_len);
        free(acc->sec_rec_env);
        acc->sec_rec_env = NULL;
    }
    acc->sec_pass_env_len = 0u;
    acc->sec_rec_env_len  = 0u;
    acc->sec_configured   = false;
    acc->sec_key_epoch   += 1u;
    ash_secure_zero(acc->sec_proof_verifier, sizeof(acc->sec_proof_verifier));
    ash_secure_zero(&acc->sec_kdf, sizeof(acc->sec_kdf));
    free_sec_slots(acc);
    acc->sec_min_retained_seq = acc->sec_sync_seq + 1ULL;
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    ash_mutex_unlock(&svc->mu);

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_pull_secrets(ash_account_svc_t *svc,
                                       const char *access_token,
                                       uint64_t since_seq,
                                       uint32_t limit,
                                       uint32_t *out_sec_key_epoch,
                                       uint64_t *out_server_seq,
                                       uint64_t *out_min_retained_seq,
                                       bool *out_has_more,
                                       ash_sync_sec_view_t *out_items,
                                       size_t max_items,
                                       size_t *out_count,
                                       ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_count == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    if (out_sec_key_epoch != NULL) *out_sec_key_epoch = acc->sec_key_epoch;
    if (out_server_seq != NULL) *out_server_seq = acc->sec_sync_seq;
    if (out_min_retained_seq != NULL) *out_min_retained_seq = acc->sec_min_retained_seq;

    if ((since_seq > 0ULL) && (since_seq < acc->sec_min_retained_seq)) {
        *out_count = 0u;
        if (out_has_more != NULL) *out_has_more = false;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_GONE, -1, 0u);
        return ASH_ACC_ERR_GONE;
    }

    ash_sync_sec_slot_t *stack_matched[64];
    ash_sync_sec_slot_t **matched = stack_matched;
    if (acc->sec_count > 64u) {
        matched = (ash_sync_sec_slot_t **)malloc((size_t)acc->sec_count * sizeof(ash_sync_sec_slot_t *));
        if (matched == NULL) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
            return ASH_ACC_ERR_STORAGE;
        }
    }
    size_t match_cnt = 0u;
    for (uint32_t i = 0u; i < acc->sec_count; ++i) {
        if (acc->sec_items[i].sync_seq > since_seq) {
            matched[match_cnt++] = &acc->sec_items[i];
        }
    }
    if (match_cnt > 1u) {
        qsort(matched, match_cnt, sizeof(void *), cmp_sec_slot_ptr_seq);
    }

    size_t lim = (limit == 0u || limit > 256u) ? 256u : (size_t)limit;
    if ((out_items != NULL) && (lim > max_items)) lim = max_items;
    size_t take = (match_cnt < lim) ? match_cnt : lim;
    if (out_has_more != NULL) *out_has_more = (match_cnt > take);
    if (out_items != NULL) {
        for (size_t i = 0u; i < take; ++i) {
            copy_sec_slot_view(matched[i], &out_items[i]);
        }
    }
    if (matched != stack_matched) free(matched);
    *out_count = take;
    ash_mutex_unlock(&svc->mu);

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_put_secret(ash_account_svc_t *svc,
                                     const char *access_token,
                                     const uint8_t secret_id[ASH_ACC_ID_BYTES],
                                     uint64_t base_version,
                                     bool has_if_match,
                                     uint64_t if_match_version,
                                     const char *client_mutation_id,
                                     uint32_t key_epoch,
                                     bool deleted,
                                     const uint8_t *ct,
                                     uint16_t ct_len,
                                     ash_sync_sec_put_result_t *out_res,
                                     ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (secret_id == NULL) || (out_res == NULL) ||
        (client_mutation_id == NULL) || (client_mutation_id[0] == '\0') ||
        has_ctl_chars(client_mutation_id, ASH_SYNC_CLIENT_MUT_MAX) ||
        (ct == NULL) || (ct_len == 0u) || (ct_len > ASH_SYNC_SEC_CT_MAX)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    memset(out_res, 0, sizeof(*out_res));
    uint64_t now_ms = svc_now_ms(svc);

    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    if (!acc->sec_configured || (key_epoch != acc->sec_key_epoch)) {
        out_res->conflict_kind     = ASH_SYNC_CONFLICT_EPOCH;
        out_res->current_sec_epoch = acc->sec_key_epoch;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_CONFLICT, -1, 0u);
        return ASH_ACC_ERR_CONFLICT;
    }

    ash_sync_sec_slot_t *slot = NULL;
    for (uint32_t i = 0u; i < acc->sec_count; ++i) {
        if (memcmp(acc->sec_items[i].secret_id, secret_id, ASH_ACC_ID_BYTES) == 0) {
            slot = &acc->sec_items[i];
            break;
        }
    }

    if (slot == NULL) {
        if ((base_version != 0ULL) || (has_if_match && (if_match_version != 0ULL))) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_INVALID_VERSION, -1, 0u);
            return ASH_ACC_ERR_INVALID_VERSION;
        }

        uint32_t max_sec_items = svc->cfg.max_sync_sec_items;
        if ((max_sec_items > 0u) && (acc->sec_count >= max_sec_items)) {
            uint32_t keep_idx = 0u;
            uint64_t max_evicted_seq = 0ULL;
            bool evicted_any = false;
            for (uint32_t i = 0u; i < acc->sec_count; ++i) {
                ash_sync_sec_slot_t *cand = &acc->sec_items[i];
                bool expired_tomb = cand->deleted && (cand->deleted_at_ms != 0ULL) &&
                                    (now_ms >= cand->deleted_at_ms) &&
                                    ((now_ms - cand->deleted_at_ms) >= ASH_ACC_DEV_IDLE_EVICT_MS);
                if (expired_tomb) {
                    if (cand->sync_seq > max_evicted_seq) max_evicted_seq = cand->sync_seq;
                    evicted_any = true;
                    if (cand->ct != NULL) {
                        ash_secure_zero(cand->ct, cand->ct_len);
                        free(cand->ct);
                    }
                } else {
                    if (keep_idx != i) acc->sec_items[keep_idx] = acc->sec_items[i];
                    keep_idx++;
                }
            }
            acc->sec_count = keep_idx;
            if (evicted_any && ((max_evicted_seq + 1ULL) > acc->sec_min_retained_seq)) {
                acc->sec_min_retained_seq = max_evicted_seq + 1ULL;
            }
            if (acc->sec_count >= max_sec_items) {
                ash_mutex_unlock(&svc->mu);
                set_detail(detail, ASH_ACC_ERR_QUOTA_EXCEEDED, -1, 0u);
                return ASH_ACC_ERR_QUOTA_EXCEEDED;
            }
        }

        if (acc->sec_count >= acc->sec_cap) {
            uint32_t ncap = (acc->sec_cap == 0u) ? 16u : (acc->sec_cap * 2u);
            if (ncap < acc->sec_cap) {
                ash_mutex_unlock(&svc->mu);
                set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
                return ASH_ACC_ERR_STORAGE;
            }
            if ((max_sec_items > 0u) && (ncap > max_sec_items)) ncap = max_sec_items;
            ash_sync_sec_slot_t *na = (ash_sync_sec_slot_t *)realloc(acc->sec_items, (size_t)ncap * sizeof(*na));
            if (na == NULL) {
                ash_mutex_unlock(&svc->mu);
                set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
                return ASH_ACC_ERR_STORAGE;
            }
            acc->sec_items = na;
            acc->sec_cap = ncap;
        }

        uint8_t *copy = (uint8_t *)malloc(ct_len);
        if (copy == NULL) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
            return ASH_ACC_ERR_STORAGE;
        }
        memcpy(copy, ct, ct_len);

        slot = &acc->sec_items[acc->sec_count++];
        memset(slot, 0, sizeof(*slot));
        memcpy(slot->secret_id, secret_id, ASH_ACC_ID_BYTES);
        slot->sec_key_epoch = acc->sec_key_epoch;
        slot->version       = 1ULL;
        acc->sec_sync_seq  += 1ULL;
        slot->sync_seq      = acc->sec_sync_seq;
        slot->deleted       = deleted;
        slot->deleted_at_ms = deleted ? now_ms : 0ULL;
        slot->updated_at_ms = now_ms;
        snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
        snprintf(slot->last_mutation_id, sizeof(slot->last_mutation_id), "%s", client_mutation_id);
        slot->ct_len = ct_len;
        slot->ct     = copy;

        out_res->version  = slot->version;
        out_res->sync_seq = slot->sync_seq;
        mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_OK, -1, 0u);
        return ASH_ACC_OK;
    }

    if ((slot->version == (base_version + 1ULL)) &&
        (strcmp(slot->last_mutation_id, client_mutation_id) == 0)) {
        out_res->version  = slot->version;
        out_res->sync_seq = slot->sync_seq;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_OK, -1, 0u);
        return ASH_ACC_OK;
    }

    if (deleted && slot->deleted) {
        out_res->version  = slot->version;
        out_res->sync_seq = slot->sync_seq;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_OK, -1, 0u);
        return ASH_ACC_OK;
    }

    if (base_version > slot->version) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_INVALID_VERSION, -1, 0u);
        return ASH_ACC_ERR_INVALID_VERSION;
    }

    if ((base_version < slot->version) || (has_if_match && (if_match_version != slot->version))) {
        out_res->conflict_kind     = ASH_SYNC_CONFLICT_VERSION;
        out_res->has_server_record = true;
        copy_sec_slot_view(slot, &out_res->server_record);
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_CONFLICT, -1, 0u);
        return ASH_ACC_ERR_CONFLICT;
    }

    uint8_t *new_ct = (uint8_t *)malloc(ct_len);
    if (new_ct == NULL) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    memcpy(new_ct, ct, ct_len);

    if (slot->ct != NULL) {
        ash_secure_zero(slot->ct, slot->ct_len);
        free(slot->ct);
    }
    slot->ct            = new_ct;
    slot->ct_len        = ct_len;
    slot->sec_key_epoch = acc->sec_key_epoch;
    slot->version      += 1ULL;
    acc->sec_sync_seq  += 1ULL;
    slot->sync_seq      = acc->sec_sync_seq;
    slot->deleted       = deleted;
    slot->deleted_at_ms = deleted ? ((slot->deleted_at_ms != 0ULL) ? slot->deleted_at_ms : now_ms) : 0ULL;
    slot->updated_at_ms = now_ms;
    snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
    snprintf(slot->last_mutation_id, sizeof(slot->last_mutation_id), "%s", client_mutation_id);

    out_res->version  = slot->version;
    out_res->sync_seq = slot->sync_seq;
    mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
    ash_mutex_unlock(&svc->mu);
    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

/* ---------------- X-03 Settings Blind-Sync & Atomic Key Rotation ---------------- */

static void resolve_device_name_locked(const ash_acc_t *acc,
                                       const char *device_id,
                                       char out_name[ASH_ACC_DEV_NAME_MAX]) {
    out_name[0] = '\0';
    if ((acc == NULL) || (device_id == NULL) || (device_id[0] == '\0')) return;
    for (uint32_t i = 0u; i < acc->device_count; ++i) {
        if (acc->devices[i].used && (strcmp(acc->devices[i].device_id, device_id) == 0)) {
            snprintf(out_name, ASH_ACC_DEV_NAME_MAX, "%s", acc->devices[i].device_name);
            return;
        }
    }
}

static void copy_cfg_slot_view(const ash_acc_t *acc, const ash_sync_cfg_slot_t *s, ash_sync_cfg_view_t *v) {
    memset(v, 0, sizeof(*v));
    v->cfg_key_epoch = acc->cfg_key_epoch;
    v->cfg_env_len   = acc->cfg_env_len;
    if ((acc->cfg_env_len > 0u) && (acc->cfg_env != NULL)) {
        memcpy(v->cfg_env, acc->cfg_env, acc->cfg_env_len);
    }
    if (!s->present) {
        v->not_found = true;
        return;
    }
    v->not_found      = false;
    v->version        = s->version;
    v->schema_version = (s->schema_version != 0u) ? s->schema_version : (uint16_t)1u;
    v->updated_at_ms  = s->updated_at_ms;
    snprintf(v->updated_by_device, sizeof(v->updated_by_device), "%s", s->updated_by_device);
    resolve_device_name_locked(acc, s->updated_by_device, v->updated_by_device_name);
    v->ct_len = s->ct_len;
    if ((s->ct_len > 0u) && (s->ct != NULL)) {
        memcpy(v->ct, s->ct, s->ct_len);
    }
}

void ash_account_resolve_device_name(ash_account_svc_t *svc,
                                     const uint8_t account_id[ASH_ACC_ID_BYTES],
                                     const char *device_id,
                                     char out_name[ASH_ACC_DEV_NAME_MAX]) {
    if (out_name == NULL) return;
    out_name[0] = '\0';
    if ((svc == NULL) || (account_id == NULL) || (device_id == NULL) || (device_id[0] == '\0')) return;
    ash_mutex_lock(&svc->mu);
    for (uint32_t i = 0u; i < svc->account_count; ++i) {
        if (memcmp(svc->accounts[i]->account_id, account_id, ASH_ACC_ID_BYTES) == 0) {
            resolve_device_name_locked(svc->accounts[i], device_id, out_name);
            break;
        }
    }
    ash_mutex_unlock(&svc->mu);
}

ash_acc_err_t ash_account_get_settings(ash_account_svc_t *svc,
                                       const char *access_token,
                                       bool is_advanced,
                                       ash_sync_cfg_view_t *out_view,
                                       ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_view == NULL)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    memset(out_view, 0, sizeof(*out_view));
    uint64_t now_ms = svc_now_ms(svc);

    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    const ash_sync_cfg_slot_t *slot = is_advanced ? &acc->cfg_advanced : &acc->cfg_basic;
    copy_cfg_slot_view(acc, slot, out_view);
    ash_mutex_unlock(&svc->mu);

    if (out_view->not_found) {
        set_detail(detail, ASH_ACC_ERR_NOT_FOUND, -1, 0u);
        return ASH_ACC_ERR_NOT_FOUND;
    }
    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_put_settings(ash_account_svc_t *svc,
                                       const char *access_token,
                                       bool is_advanced,
                                       uint64_t base_version,
                                       bool has_if_match,
                                       uint64_t if_match_version,
                                       const char *client_mutation_id,
                                       uint32_t cfg_key_epoch,
                                       uint16_t schema_version,
                                       const uint8_t *ct,
                                       uint32_t ct_len,
                                       ash_sync_cfg_put_result_t *out_res,
                                       ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (out_res == NULL) ||
        (client_mutation_id == NULL) || (client_mutation_id[0] == '\0') ||
        has_ctl_chars(client_mutation_id, ASH_SYNC_CLIENT_MUT_MAX) ||
        (ct == NULL) || (ct_len == 0u) || (ct_len > ASH_SYNC_CFG_CT_MAX)) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }
    if (schema_version == 0u) schema_version = 1u;

    memset(out_res, 0, sizeof(*out_res));
    uint64_t now_ms = svc_now_ms(svc);

    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t auth_err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (auth_err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, auth_err, -1, 0u);
        return auth_err;
    }
    acc->devices[dev_idx].last_seen_ms = now_ms;
    svc->mut_gen++;
    svc->soft_dirty = true;
    svc->soft_dirty_gen = svc->mut_gen;
    mark_shard_dirty_locked(svc, acc->shard_id);

    out_res->cfg_key_epoch = acc->cfg_key_epoch;
    out_res->cfg_env_len   = acc->cfg_env_len;
    if ((acc->cfg_env_len > 0u) && (acc->cfg_env != NULL)) {
        memcpy(out_res->cfg_env, acc->cfg_env, acc->cfg_env_len);
    }

    if (cfg_key_epoch != acc->cfg_key_epoch) {
        out_res->conflict_kind = ASH_SYNC_CONFLICT_EPOCH;
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_CONFLICT, -1, 0u);
        return ASH_ACC_ERR_CONFLICT;
    }

    ash_sync_cfg_slot_t *slot = is_advanced ? &acc->cfg_advanced : &acc->cfg_basic;
    if (!slot->present) {
        if ((base_version != 0ULL) || (has_if_match && (if_match_version != 0ULL))) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_INVALID_VERSION, -1, 0u);
            return ASH_ACC_ERR_INVALID_VERSION;
        }
    } else {
        if ((slot->version == (base_version + 1ULL)) &&
            (strcmp(slot->last_mutation_id, client_mutation_id) == 0)) {
            out_res->version = slot->version;
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_OK, -1, 0u);
            return ASH_ACC_OK;
        }
        if (base_version > slot->version) {
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_INVALID_VERSION, -1, 0u);
            return ASH_ACC_ERR_INVALID_VERSION;
        }
        if ((base_version < slot->version) || (has_if_match && (if_match_version != slot->version))) {
            out_res->conflict_kind     = ASH_SYNC_CONFLICT_VERSION;
            out_res->has_server_record = true;
            copy_cfg_slot_view(acc, slot, &out_res->server_record);
            ash_mutex_unlock(&svc->mu);
            set_detail(detail, ASH_ACC_ERR_CONFLICT, -1, 0u);
            return ASH_ACC_ERR_CONFLICT;
        }
    }

    uint8_t *new_ct = (uint8_t *)malloc(ct_len);
    if (new_ct == NULL) {
        ash_mutex_unlock(&svc->mu);
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }
    memcpy(new_ct, ct, ct_len);

    if (slot->ct != NULL) {
        ash_secure_zero(slot->ct, slot->ct_len);
        free(slot->ct);
    }
    slot->present        = true;
    slot->ct             = new_ct;
    slot->ct_len         = ct_len;
    slot->key_epoch      = acc->cfg_key_epoch;
    slot->version       += 1ULL;
    slot->schema_version = schema_version;
    slot->updated_at_ms  = now_ms;
    snprintf(slot->updated_by_device, sizeof(slot->updated_by_device), "%s", acc->devices[dev_idx].device_id);
    snprintf(slot->last_mutation_id, sizeof(slot->last_mutation_id), "%s", client_mutation_id);

    out_res->version = slot->version;
    mark_sync_dirty_locked(svc, acc->shard_id, now_ms);
    ash_mutex_unlock(&svc->mu);
    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}

ash_acc_err_t ash_account_rotate_cfg_key(ash_account_svc_t *svc,
                                         const char *access_token,
                                         uint32_t base_cfg_epoch,
                                         uint64_t base_dev_sync_seq,
                                         uint64_t base_basic_version,
                                         uint64_t base_advanced_version,
                                         const uint8_t *new_cfg_env,
                                         uint16_t new_cfg_env_len,
                                         const uint8_t *basic_ct,
                                         uint32_t basic_ct_len,
                                         const uint8_t *adv_ct,
                                         uint32_t adv_ct_len,
                                         const ash_sync_rotate_dev_item_t *dev_items,
                                         size_t dev_count,
                                         uint32_t *out_new_cfg_epoch,
                                         ash_acc_err_detail_t *detail) {
    if ((svc == NULL) || (new_cfg_env == NULL) || (new_cfg_env_len == 0u) ||
        (new_cfg_env_len > ASH_ACC_ENV_MAX) ||
        (basic_ct_len > ASH_SYNC_CFG_CT_MAX) || ((basic_ct_len > 0u) && (basic_ct == NULL)) ||
        (adv_ct_len > ASH_SYNC_CFG_CT_MAX) || ((adv_ct_len > 0u) && (adv_ct == NULL)) ||
        (dev_count > 1048576u) ||
        ((svc->cfg.max_sync_dev_items > 0u) && (dev_count > svc->cfg.max_sync_dev_items)) ||
        ((dev_count > 0u) && (dev_items == NULL))) {
        set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
        return ASH_ACC_ERR_INVALID_ARG;
    }

    for (size_t i = 0u; i < dev_count; ++i) {
        if ((dev_items[i].ct == NULL) || (dev_items[i].ct_len == 0u) ||
            (dev_items[i].ct_len > ASH_SYNC_DEV_CT_MAX)) {
            set_detail(detail, ASH_ACC_ERR_INVALID_ARG, -1, 0u);
            return ASH_ACC_ERR_INVALID_ARG;
        }
    }

    /* Pre-allocate all replacement buffers outside svc->mu so mutation is strictly atomic */
    uint8_t *env_copy   = (uint8_t *)malloc(new_cfg_env_len);
    uint8_t *basic_copy = (basic_ct_len > 0u) ? (uint8_t *)malloc(basic_ct_len) : NULL;
    uint8_t *adv_copy   = (adv_ct_len > 0u) ? (uint8_t *)malloc(adv_ct_len) : NULL;
    ash_sync_dev_slot_t *new_devs = (dev_count > 0u)
        ? (ash_sync_dev_slot_t *)calloc(dev_count, sizeof(ash_sync_dev_slot_t))
        : NULL;

    bool alloc_ok = (env_copy != NULL) &&
                    ((basic_ct_len == 0u) || (basic_copy != NULL)) &&
                    ((adv_ct_len == 0u) || (adv_copy != NULL)) &&
                    ((dev_count == 0u) || (new_devs != NULL));
    if (alloc_ok) {
        memcpy(env_copy, new_cfg_env, new_cfg_env_len);
        if (basic_ct_len > 0u) memcpy(basic_copy, basic_ct, basic_ct_len);
        if (adv_ct_len > 0u) memcpy(adv_copy, adv_ct, adv_ct_len);
        for (size_t i = 0u; i < dev_count; ++i) {
            new_devs[i].ct = (uint8_t *)malloc(dev_items[i].ct_len);
            if (new_devs[i].ct == NULL) {
                alloc_ok = false;
                break;
            }
            memcpy(new_devs[i].ct, dev_items[i].ct, dev_items[i].ct_len);
            new_devs[i].ct_len = dev_items[i].ct_len;
        }
    }

    if (!alloc_ok) {
        if (new_devs != NULL) {
            for (size_t i = 0u; i < dev_count; ++i) free(new_devs[i].ct);
            free(new_devs);
        }
        free(adv_copy);
        free(basic_copy);
        free(env_copy);
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    uint64_t now_ms = svc_now_ms(svc);
    ash_mutex_lock(&svc->mu);
    ash_acc_t *acc = NULL;
    uint32_t dev_idx = 0u;
    ash_acc_err_t err = lookup_token_locked(svc, access_token, false, now_ms, &acc, &dev_idx);
    if (err == ASH_ACC_OK) {
        acc->devices[dev_idx].last_seen_ms = now_ms;
        uint64_t cur_basic_ver = acc->cfg_basic.present ? acc->cfg_basic.version : 0ULL;
        uint64_t cur_adv_ver   = acc->cfg_advanced.present ? acc->cfg_advanced.version : 0ULL;
        if ((base_cfg_epoch != acc->cfg_key_epoch) ||
            (base_dev_sync_seq != acc->dev_sync_seq) ||
            (base_basic_version != cur_basic_ver) ||
            (base_advanced_version != cur_adv_ver)) {
            err = ASH_ACC_ERR_CONFLICT;
        } else if ((acc->cfg_basic.present && (basic_ct_len == 0u)) ||
                   (acc->cfg_advanced.present && (adv_ct_len == 0u))) {
            err = ASH_ACC_ERR_INVALID_ARG;
        }
    }

    if (err != ASH_ACC_OK) {
        ash_mutex_unlock(&svc->mu);
        if (new_devs != NULL) {
            for (size_t i = 0u; i < dev_count; ++i) {
                if (new_devs[i].ct != NULL) {
                    ash_secure_zero(new_devs[i].ct, new_devs[i].ct_len);
                    free(new_devs[i].ct);
                }
            }
            free(new_devs);
        }
        if (adv_copy != NULL) { ash_secure_zero(adv_copy, adv_ct_len); free(adv_copy); }
        if (basic_copy != NULL) { ash_secure_zero(basic_copy, basic_ct_len); free(basic_copy); }
        ash_secure_zero(env_copy, new_cfg_env_len);
        free(env_copy);
        set_detail(detail, err, -1, 0u);
        return err;
    }

    /* Atomic swap under svc->mu */
    acc->cfg_key_epoch += 1u;
    if (acc->cfg_env != NULL) {
        ash_secure_zero(acc->cfg_env, acc->cfg_env_len);
        free(acc->cfg_env);
    }
    acc->cfg_env     = env_copy;
    acc->cfg_env_len = new_cfg_env_len;

    uint64_t prev_dev_seq = acc->dev_sync_seq;
    free_dev_slots(acc);
    if (dev_count > 0u) {
        for (size_t i = 0u; i < dev_count; ++i) {
            ash_sync_dev_slot_t *s = &new_devs[i];
            memcpy(s->record_id, dev_items[i].record_id, ASH_ACC_ID_BYTES);
            s->key_epoch     = acc->cfg_key_epoch;
            s->version       = 1ULL;
            acc->dev_sync_seq += 1ULL;
            s->sync_seq      = acc->dev_sync_seq;
            s->deleted       = dev_items[i].deleted;
            s->deleted_at_ms = dev_items[i].deleted ? now_ms : 0ULL;
            s->updated_at_ms = now_ms;
            snprintf(s->updated_by_device, sizeof(s->updated_by_device), "%s", acc->devices[dev_idx].device_id);
        }
        acc->devs      = new_devs;
        acc->dev_count = (uint32_t)dev_count;
        acc->dev_cap   = (uint32_t)dev_count;
    }
    if ((prev_dev_seq + 1ULL) > acc->dev_min_retained_seq) {
        acc->dev_min_retained_seq = prev_dev_seq + 1ULL;
    }

    if (basic_copy != NULL) {
        if (acc->cfg_basic.ct != NULL) {
            ash_secure_zero(acc->cfg_basic.ct, acc->cfg_basic.ct_len);
            free(acc->cfg_basic.ct);
        }
        acc->cfg_basic.present             = true;
        acc->cfg_basic.ct                  = basic_copy;
        acc->cfg_basic.ct_len              = basic_ct_len;
        acc->cfg_basic.key_epoch           = acc->cfg_key_epoch;
        acc->cfg_basic.version             = 1ULL;
        if (acc->cfg_basic.schema_version == 0u) acc->cfg_basic.schema_version = 1u;
        acc->cfg_basic.updated_at_ms       = now_ms;
        snprintf(acc->cfg_basic.updated_by_device, sizeof(acc->cfg_basic.updated_by_device),
                 "%s", acc->devices[dev_idx].device_id);
        acc->cfg_basic.last_mutation_id[0] = '\0';
    }

    if (adv_copy != NULL) {
        if (acc->cfg_advanced.ct != NULL) {
            ash_secure_zero(acc->cfg_advanced.ct, acc->cfg_advanced.ct_len);
            free(acc->cfg_advanced.ct);
        }
        acc->cfg_advanced.present             = true;
        acc->cfg_advanced.ct                  = adv_copy;
        acc->cfg_advanced.ct_len              = adv_ct_len;
        acc->cfg_advanced.key_epoch           = acc->cfg_key_epoch;
        acc->cfg_advanced.version             = 1ULL;
        if (acc->cfg_advanced.schema_version == 0u) acc->cfg_advanced.schema_version = 1u;
        acc->cfg_advanced.updated_at_ms       = now_ms;
        snprintf(acc->cfg_advanced.updated_by_device, sizeof(acc->cfg_advanced.updated_by_device),
                 "%s", acc->devices[dev_idx].device_id);
        acc->cfg_advanced.last_mutation_id[0] = '\0';
    }

    if (out_new_cfg_epoch != NULL) *out_new_cfg_epoch = acc->cfg_key_epoch;
    svc->mut_gen++;
    mark_shard_dirty_locked(svc, acc->shard_id);
    ash_mutex_unlock(&svc->mu);

    if (!persist_snapshot(svc, true)) {
        set_detail(detail, ASH_ACC_ERR_STORAGE, -1, 0u);
        return ASH_ACC_ERR_STORAGE;
    }

    set_detail(detail, ASH_ACC_OK, -1, 0u);
    return ASH_ACC_OK;
}
