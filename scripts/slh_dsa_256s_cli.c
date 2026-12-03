/*
 * Zero-dependency C99 reference keygen & signer for FIPS 205 SLH-DSA-256s
 * instantiated with Ethereum-native Keccak-256 (n = 32, 29,792-byte signatures).
 *
 * Matches src/SlhDsaKeccak256sVerifier.sol bit-for-bit.
 * Compile: cc -O3 -std=c99 -Wall -Wextra scripts/slh_dsa_256s_cli.c -o /tmp/slh_dsa_256s_cli
 * Usage:
 *   slh_dsa_256s_cli keygen <seed32>            -> prints pkSeed pkRoot
 *   slh_dsa_256s_cli sign   <seed32> <msg32>    -> prints 29,792-byte sig hex
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- Minimal Keccak-256 (Ethereum / FIPS 202 0x01 padding) ---------------- */

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const unsigned KECCAK_ROT[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};

static const unsigned KECCAK_PILN[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

static inline uint64_t rotl64(uint64_t x, unsigned n) {
    return (x << n) | (x >> (64 - n));
}

static void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = rotl64(t, KECCAK_ROT[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= KECCAK_RC[r];
    }
}

static void keccak256(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    uint64_t st[25];
    memset(st, 0, sizeof(st));
    const size_t rate = 136;
    while (inlen >= rate) {
        for (size_t i = 0; i < rate / 8; i++) {
            uint64_t w = 0;
            for (int b = 0; b < 8; b++) w |= ((uint64_t)in[i * 8 + b]) << (8 * b);
            st[i] ^= w;
        }
        keccak_f1600(st);
        in += rate;
        inlen -= rate;
    }
    uint8_t block[136];
    memset(block, 0, sizeof(block));
    memcpy(block, in, inlen);
    block[inlen] ^= 0x01;
    block[rate - 1] ^= 0x80;
    for (size_t i = 0; i < rate / 8; i++) {
        uint64_t w = 0;
        for (int b = 0; b < 8; b++) w |= ((uint64_t)block[i * 8 + b]) << (8 * b);
        st[i] ^= w;
    }
    keccak_f1600(st);
    for (int i = 0; i < 4; i++) {
        uint64_t w = st[i];
        for (int b = 0; b < 8; b++) out[i * 8 + b] = (uint8_t)(w >> (8 * b));
    }
}

/* ---------------- SLH-DSA-Keccak-256s Parameters ---------------- */

enum {
    N = 32,
    WOTS_LEN1 = 64,
    WOTS_LEN2 = 3,
    WOTS_LEN = 67,
    D_LAYERS = 8,
    SUBTREE_H = 8,
    FORS_K = 22,
    FORS_A = 14,
    FORS_LEAVES = 1 << FORS_A, /* 16384 */
    SIG_SIZE = 29792
};

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v));
}

static void set_prefix(uint8_t buf[64], const uint8_t pk_seed[32],
                       uint32_t layer, uint64_t tree, uint32_t type,
                       uint32_t kp, uint32_t w2, uint32_t w3) {
    memcpy(buf, pk_seed, 32);
    put_be32(buf + 32, layer);
    put_be32(buf + 36, 0);
    put_be64(buf + 40, tree);
    put_be32(buf + 48, type);
    put_be32(buf + 52, kp);
    put_be32(buf + 56, w2);
    put_be32(buf + 60, w3);
}

static void prf_call(const uint8_t pk_seed[32], const uint8_t sk_seed[32],
                     uint32_t layer, uint64_t tree, uint32_t type,
                     uint32_t kp, uint32_t w2, uint32_t w3, uint8_t out[32]) {
    uint8_t buf[96];
    set_prefix(buf, pk_seed, layer, tree, type, kp, w2, w3);
    memcpy(buf + 64, sk_seed, 32);
    keccak256(buf, 96, out);
}

static void chain_walk(const uint8_t pk_seed[32], uint32_t layer, uint64_t tree,
                       uint32_t leaf, uint32_t chain_i, uint32_t start,
                       uint32_t steps, uint8_t val[32]) {
    uint8_t buf[96];
    set_prefix(buf, pk_seed, layer, tree, 0 /* WOTS_HASH */, leaf, chain_i, 0);
    for (uint32_t s = 0; s < steps; s++) {
        put_be32(buf + 60, start + s);
        memcpy(buf + 64, val, 32);
        keccak256(buf, 96, val);
    }
}

static void wots_public_leaf(const uint8_t pk_seed[32], const uint8_t sk_seed[32],
                             uint32_t layer, uint64_t tree, uint32_t leaf,
                             uint8_t out[32]) {
    uint8_t tbuf[64 + WOTS_LEN * N];
    set_prefix(tbuf, pk_seed, layer, tree, 1 /* WOTS_PK */, leaf, 0, 0);
    for (uint32_t i = 0; i < WOTS_LEN; i++) {
        uint8_t val[32];
        prf_call(pk_seed, sk_seed, layer, tree, 5 /* WOTS_PRF */, leaf, i, 0, val);
        chain_walk(pk_seed, layer, tree, leaf, i, 0, 15, val);
        memcpy(tbuf + 64 + i * 32, val, 32);
    }
    keccak256(tbuf, sizeof(tbuf), out);
}

typedef struct {
    uint8_t lvl[SUBTREE_H + 1][1 << SUBTREE_H][32];
} SubTree;

static void build_subtree(const uint8_t pk_seed[32], const uint8_t sk_seed[32],
                          uint32_t layer, uint64_t tree, SubTree *st) {
    for (uint32_t e = 0; e < (1U << SUBTREE_H); e++) {
        wots_public_leaf(pk_seed, sk_seed, layer, tree, e, st->lvl[0][e]);
    }
    uint8_t buf[128];
    set_prefix(buf, pk_seed, layer, tree, 2 /* TREE */, 0, 0, 0);
    for (uint32_t z = 1; z <= SUBTREE_H; z++) {
        uint32_t cnt = (1U << SUBTREE_H) >> z;
        put_be32(buf + 56, z);
        for (uint32_t j = 0; j < cnt; j++) {
            put_be32(buf + 60, j);
            memcpy(buf + 64, st->lvl[z - 1][2 * j], 32);
            memcpy(buf + 96, st->lvl[z - 1][2 * j + 1], 32);
            keccak256(buf, 128, st->lvl[z][j]);
        }
    }
}

static void wots_sign_layer(const uint8_t pk_seed[32], const uint8_t sk_seed[32],
                            uint32_t layer, uint64_t tree, uint32_t leaf,
                            const SubTree *st, const uint8_t msg[32], uint8_t *out) {
    uint8_t digits[WOTS_LEN];
    uint32_t csum = 0;
    for (uint32_t i = 0; i < 32; i++) {
        uint8_t hi = (msg[i] >> 4) & 0xf;
        uint8_t lo = msg[i] & 0xf;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15 - hi) + (15 - lo);
    }
    digits[64] = (uint8_t)((csum >> 8) & 0xf);
    digits[65] = (uint8_t)((csum >> 4) & 0xf);
    digits[66] = (uint8_t)(csum & 0xf);

    for (uint32_t i = 0; i < WOTS_LEN; i++) {
        uint8_t val[32];
        prf_call(pk_seed, sk_seed, layer, tree, 5 /* WOTS_PRF */, leaf, i, 0, val);
        chain_walk(pk_seed, layer, tree, leaf, i, 0, digits[i], val);
        memcpy(out, val, 32);
        out += 32;
    }

    uint32_t pos = leaf;
    for (uint32_t z = 0; z < SUBTREE_H; z++) {
        memcpy(out, st->lvl[z][pos ^ 1], 32);
        out += 32;
        pos >>= 1;
    }
}

static void expand_key(const uint8_t sk_seed[32], uint8_t pk_seed[32], uint8_t sk_prf[32]) {
    uint8_t inp[50];
    memcpy(inp, "SLH-DSA-Keccak256", 17);
    memcpy(inp + 17, sk_seed, 32);
    inp[49] = 0;
    keccak256(inp, 50, pk_seed);
    inp[49] = 1;
    keccak256(inp, 50, sk_prf);
}

static int parse_hex(const char *s, uint8_t *out, size_t nbytes) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    if (strlen(s) != nbytes * 2) return -1;
    for (size_t i = 0; i < nbytes; i++) {
        unsigned v = 0;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void print_hex(const uint8_t *buf, size_t len) {
    printf("0x");
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage:\n  %s keygen <seed32>\n  %s sign <seed32> <msg32>\n", argv[0], argv[0]);
        return 1;
    }

    uint8_t sk_seed[32];
    if (parse_hex(argv[2], sk_seed, 32) != 0) {
        fprintf(stderr, "Invalid 32-byte seed hex\n");
        return 1;
    }

    uint8_t pk_seed[32], sk_prf[32];
    expand_key(sk_seed, pk_seed, sk_prf);

    SubTree *top = (SubTree *)malloc(sizeof(SubTree));
    SubTree *cur = (SubTree *)malloc(sizeof(SubTree));
    if (!top || !cur) return 2;

    build_subtree(pk_seed, sk_seed, D_LAYERS - 1, 0, top);
    uint8_t pk_root[32];
    memcpy(pk_root, top->lvl[SUBTREE_H][0], 32);

    if (strcmp(argv[1], "keygen") == 0) {
        print_hex(pk_seed, 32);
        print_hex(pk_root, 32);
        free(top); free(cur);
        return 0;
    }

    if (strcmp(argv[1], "sign") != 0 || argc < 4) {
        fprintf(stderr, "Expected 'keygen' or 'sign <seed32> <msg32>'\n");
        return 1;
    }

    uint8_t msg[32];
    if (parse_hex(argv[3], msg, 32) != 0) {
        fprintf(stderr, "Invalid 32-byte message hex\n");
        return 1;
    }

    /* Deterministic randomizer R = Keccak256(SK.prf || PK.seed || msg) */
    uint8_t r_in[96], rho[32];
    memcpy(r_in, sk_prf, 32);
    memcpy(r_in + 32, pk_seed, 32);
    memcpy(r_in + 64, msg, 32);
    keccak256(r_in, 96, rho);

    /* H_msg(R, PK.seed, PK.root, msg) -> 47 bytes (1-byte counter, matching 0age/slh-dsa-keccak-256s) */
    uint8_t hmsg_in[129];
    memcpy(hmsg_in, rho, 32);
    memcpy(hmsg_in + 32, pk_seed, 32);
    memcpy(hmsg_in + 64, pk_root, 32);
    memcpy(hmsg_in + 96, msg, 32);
    uint8_t d[64];
    hmsg_in[128] = 0;
    keccak256(hmsg_in, 129, d);
    hmsg_in[128] = 1;
    keccak256(hmsg_in, 129, d + 32);

    uint64_t tree0 = 0;
    for (int i = 0; i < 7; i++) tree0 = (tree0 << 8) | d[39 + i];
    uint32_t leaf0 = d[46];

    uint8_t *sig = (uint8_t *)malloc(SIG_SIZE);
    if (!sig) return 2;
    uint8_t *p = sig;
    memcpy(p, rho, 32);
    p += 32;

    /* FORS signing: 22 trees of height 14 */
    uint8_t (*fors_lvl0)[32] = (uint8_t (*)[32])malloc((size_t)FORS_LEAVES * 32);
    uint8_t (*fors_next)[32] = (uint8_t (*)[32])malloc((size_t)(FORS_LEAVES / 2) * 32);
    if (!fors_lvl0 || !fors_next) return 2;

    uint8_t tk[64 + FORS_K * 32];
    set_prefix(tk, pk_seed, 0, tree0, 4 /* FORS_ROOTS */, leaf0, 0, 0);
    uint8_t fbuf[128];
    set_prefix(fbuf, pk_seed, 0, tree0, 3 /* FORS_TREE */, leaf0, 0, 0);

    for (uint32_t kappa = 0; kappa < FORS_K; kappa++) {
        uint32_t s = 0;
        for (uint32_t b = 0; b < FORS_A; b++) {
            uint32_t bitpos = kappa * FORS_A + b;
            uint32_t bit = (d[bitpos / 8] >> (7 - (bitpos % 8))) & 1U;
            s = (s << 1) | bit;
        }

        /* Compute all 16,384 leaves */
        put_be32(fbuf + 56, 0);
        for (uint32_t j = 0; j < FORS_LEAVES; j++) {
            uint32_t tidx = (kappa << FORS_A) | j;
            uint8_t sec[32];
            prf_call(pk_seed, sk_seed, 0, tree0, 6 /* FORS_PRF */, leaf0, 0, tidx, sec);
            if (j == s) memcpy(p, sec, 32);
            put_be32(fbuf + 60, tidx);
            memcpy(fbuf + 64, sec, 32);
            keccak256(fbuf, 96, fors_lvl0[j]);
        }
        p += 32;

        /* Reduce level-by-level capturing sibling along s */
        uint32_t pos = s;
        uint32_t cnt = FORS_LEAVES;
        uint8_t (*src)[32] = fors_lvl0;
        uint8_t (*dst)[32] = fors_next;
        for (uint32_t z = 1; z <= FORS_A; z++) {
            memcpy(p, src[pos ^ 1], 32);
            p += 32;
            pos >>= 1;
            cnt >>= 1;
            put_be32(fbuf + 56, z);
            for (uint32_t j = 0; j < cnt; j++) {
                put_be32(fbuf + 60, (kappa << (FORS_A - z)) | j);
                memcpy(fbuf + 64, src[2 * j], 32);
                memcpy(fbuf + 96, src[2 * j + 1], 32);
                keccak256(fbuf, 128, dst[j]);
            }
            uint8_t (*tmp)[32] = src;
            src = dst;
            dst = tmp;
        }
        memcpy(tk + 64 + kappa * 32, src[0], 32);
    }

    uint8_t cur_msg[32];
    keccak256(tk, sizeof(tk), cur_msg);

    /* 8 Hypertree layers (h' = 8 each) */
    uint64_t tree = tree0;
    uint32_t leaf = leaf0;
    for (uint32_t layer = 0; layer < D_LAYERS; layer++) {
        SubTree *st = (layer == D_LAYERS - 1) ? top : cur;
        if (layer < D_LAYERS - 1) {
            build_subtree(pk_seed, sk_seed, layer, tree, st);
        }
        wots_sign_layer(pk_seed, sk_seed, layer, tree, leaf, st, cur_msg, p);
        p += (WOTS_LEN + SUBTREE_H) * 32;
        memcpy(cur_msg, st->lvl[SUBTREE_H][0], 32);

        leaf = (uint32_t)(tree & 0xffU);
        tree >>= 8;
    }

    print_hex(sig, SIG_SIZE);

    free(fors_lvl0); free(fors_next); free(sig); free(top); free(cur);
    return 0;
}
