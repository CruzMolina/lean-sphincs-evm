/*
 * Zero-dependency C99 reference keygen & signer for ethereum/EthLib's leanSPHINCS.
 *
 * Matches EthLib/Cryptography/Sphincs/ (commit dce7a2de2) bit-for-bit.
 * Compile: cc -O3 -std=c99 -Wall -Wextra scripts/lean_sphincs_cli.c -o /tmp/lean_sphincs_cli
 * Usage:
 *   lean_sphincs_cli keygen <32-byte-seed-hex>
 *   lean_sphincs_cli sign   <32-byte-seed-hex> <32-byte-msg-hex>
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

/* ---------------- leanSPHINCS Helpers ---------------- */

enum {
    N = 16,
    V = 64,
    TARGET_SUM = 128,
    FORS_TREES = 24,
    FORS_HEIGHT = 10,
    SIG_SIZE = 7740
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

static void set_prefix(uint8_t buf[48], const uint8_t pk_seed[16],
                       uint32_t layer, uint64_t tree, uint32_t type,
                       uint32_t kp, uint32_t w2, uint32_t w3) {
    memcpy(buf, pk_seed, 16);
    put_be32(buf + 16, layer);
    put_be32(buf + 20, 0);
    put_be64(buf + 24, tree);
    put_be32(buf + 32, type);
    put_be32(buf + 36, kp);
    put_be32(buf + 40, w2);
    put_be32(buf + 44, w3);
}

static void th_call(const uint8_t *buf, size_t len, uint8_t out[16]) {
    uint8_t h[32];
    keccak256(buf, len, h);
    memcpy(out, h, 16);
}

static void prf_call(const uint8_t pk_seed[16], const uint8_t sk_seed[32],
                     uint32_t layer, uint64_t tree, uint32_t type,
                     uint32_t kp, uint32_t w2, uint32_t w3, uint8_t out[16]) {
    uint8_t buf[80];
    set_prefix(buf, pk_seed, layer, tree, type, kp, w2, w3);
    memcpy(buf + 48, sk_seed, 32);
    th_call(buf, 80, out);
}

static void chain_walk(const uint8_t pk_seed[16], uint32_t layer, uint64_t tree,
                       uint32_t leaf, uint32_t chain_i, uint32_t start,
                       uint32_t steps, uint8_t val[16]) {
    uint8_t buf[64];
    set_prefix(buf, pk_seed, layer, tree, 0 /* WOTS_HASH */, leaf, chain_i, 0);
    for (uint32_t s = 0; s < steps; s++) {
        put_be32(buf + 44, start + s);
        memcpy(buf + 48, val, 16);
        th_call(buf, 64, val);
    }
}

static void ots_public_leaf(const uint8_t pk_seed[16], const uint8_t sk_seed[32],
                            uint32_t layer, uint64_t tree, uint32_t leaf,
                            uint8_t out[16]) {
    uint8_t tv[48 + V * N];
    set_prefix(tv, pk_seed, layer, tree, 1 /* WOTS_PK */, leaf, 0, 0);
    for (uint32_t i = 0; i < V; i++) {
        uint8_t val[16];
        prf_call(pk_seed, sk_seed, layer, tree, 5 /* WOTS_PRF */, leaf, i, 0, val);
        chain_walk(pk_seed, layer, tree, leaf, i, 0, 3, val);
        memcpy(tv + 48 + i * 16, val, 16);
    }
    th_call(tv, sizeof(tv), out);
}

/* Build full Merkle tree of height h (max 10) into nodes[level][index]. */
typedef struct {
    uint8_t lvl[11][1024][16];
} BuiltTree;

static void build_hypertree(const uint8_t pk_seed[16], const uint8_t sk_seed[32],
                            uint32_t layer, uint64_t tree, uint32_t height,
                            BuiltTree *bt) {
    uint32_t nleaves = 1U << height;
    for (uint32_t e = 0; e < nleaves; e++) {
        ots_public_leaf(pk_seed, sk_seed, layer, tree, e, bt->lvl[0][e]);
    }
    uint8_t buf[80];
    set_prefix(buf, pk_seed, layer, tree, 2 /* TREE */, 0, 0, 0);
    for (uint32_t z = 1; z <= height; z++) {
        uint32_t cnt = nleaves >> z;
        put_be32(buf + 40, z);
        for (uint32_t j = 0; j < cnt; j++) {
            put_be32(buf + 44, j);
            memcpy(buf + 48, bt->lvl[z - 1][2 * j], 16);
            memcpy(buf + 64, bt->lvl[z - 1][2 * j + 1], 16);
            th_call(buf, 80, bt->lvl[z][j]);
        }
    }
}

static void sign_layer(const uint8_t pk_seed[16], const uint8_t sk_seed[32],
                       uint32_t layer, uint64_t tree, uint32_t leaf,
                       uint32_t height, const BuiltTree *bt,
                       const uint8_t msg[16], uint8_t *out) {
    uint8_t buf[68];
    set_prefix(buf, pk_seed, layer, tree, 7 /* WOTS_ENC */, leaf, 0, 0);
    memcpy(buf + 48, msg, 16);

    uint8_t digits[V];
    uint32_t ctr = 0;
    for (;; ctr++) {
        put_be32(buf + 64, ctr);
        uint8_t d[16];
        th_call(buf, 68, d);
        uint32_t sum = 0;
        for (uint32_t i = 0; i < V; i++) {
            uint8_t dig = (d[i / 4] >> (6 - 2 * (i % 4))) & 3;
            digits[i] = dig;
            sum += dig;
        }
        if (sum == TARGET_SUM) break;
    }

    put_be32(out, ctr);
    out += 4;

    for (uint32_t i = 0; i < V; i++) {
        uint8_t val[16];
        prf_call(pk_seed, sk_seed, layer, tree, 5 /* WOTS_PRF */, leaf, i, 0, val);
        chain_walk(pk_seed, layer, tree, leaf, i, 0, digits[i], val);
        memcpy(out, val, 16);
        out += 16;
    }

    uint32_t pos = leaf;
    for (uint32_t z = 0; z < height; z++) {
        memcpy(out, bt->lvl[z][pos ^ 1], 16);
        out += 16;
        pos >>= 1;
    }
}

static void expand_key(const uint8_t sk_seed[32], uint8_t pk_seed[16], uint8_t sk_prf[32]) {
    uint8_t inp[44];
    memcpy(inp, "leanSPHINCS", 11);
    memcpy(inp + 11, sk_seed, 32);
    uint8_t h[32];
    inp[43] = 0;
    keccak256(inp, 44, h);
    memcpy(pk_seed, h, 16);
    inp[43] = 1;
    keccak256(inp, 44, sk_prf);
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

    uint8_t pk_seed[16], sk_prf[32];
    expand_key(sk_seed, pk_seed, sk_prf);

    BuiltTree *top = (BuiltTree *)malloc(sizeof(BuiltTree));
    BuiltTree *mid = (BuiltTree *)malloc(sizeof(BuiltTree));
    BuiltTree *bot = (BuiltTree *)malloc(sizeof(BuiltTree));
    if (!top || !mid || !bot) return 2;

    build_hypertree(pk_seed, sk_seed, 2, 0, 10, top);
    uint8_t pk[32];
    memcpy(pk, pk_seed, 16);
    memcpy(pk + 16, top->lvl[10][0], 16);

    if (strcmp(argv[1], "keygen") == 0) {
        print_hex(pk, 32);
        free(top); free(mid); free(bot);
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

    /* R = Trunc_16(Keccak256(SK.prf || PK.seed || 0x00 || 0x0b || "leanSPHINCS" || msg)) */
    uint8_t prf_in[93];
    memcpy(prf_in, sk_prf, 32);
    memcpy(prf_in + 32, pk_seed, 16);
    prf_in[48] = 0x00;
    prf_in[49] = 0x0b;
    memcpy(prf_in + 50, "leanSPHINCS", 11);
    memcpy(prf_in + 61, msg, 32);
    uint8_t h[32], rho[16];
    keccak256(prf_in, 93, h);
    memcpy(rho, h, 16);

    /* H_msg(R, PK.seed, PK.root, msg) -> 34 bytes */
    uint8_t hmsg_in[84];
    memcpy(hmsg_in, rho, 16);
    memcpy(hmsg_in + 16, pk, 32);
    memcpy(hmsg_in + 48, msg, 32);
    uint8_t d0[32], d1[32], d[34];
    put_be32(hmsg_in + 80, 0);
    keccak256(hmsg_in, 84, d0);
    put_be32(hmsg_in + 80, 1);
    keccak256(hmsg_in, 84, d1);
    memcpy(d, d0, 32);
    d[32] = d1[0];
    d[33] = d1[1];

    uint32_t tree0 = ((((uint32_t)d[30] << 16) | ((uint32_t)d[31] << 8) | d[32]) & 0x3ffffU);
    uint32_t leaf0 = d[33];
    uint32_t idx = (tree0 << 8) | leaf0;

    uint8_t sig[SIG_SIZE];
    uint8_t *p = sig;
    memcpy(p, rho, 16);
    p += 16;

    /* FORS signing: 24 trees of height 10 */
    uint8_t tk[48 + FORS_TREES * N];
    set_prefix(tk, pk_seed, 0, tree0, 4 /* FORS_ROOTS */, leaf0, 0, 0);
    uint8_t fbuf[80];
    set_prefix(fbuf, pk_seed, 0, tree0, 3 /* FORS_TREE */, leaf0, 0, 0);

    for (uint32_t kappa = 0; kappa < FORS_TREES; kappa++) {
        uint32_t s = 0;
        for (uint32_t b = 0; b < FORS_HEIGHT; b++) {
            uint32_t bitpos = kappa * FORS_HEIGHT + b;
            uint32_t bit = (d[bitpos / 8] >> (7 - (bitpos % 8))) & 1U;
            s = (s << 1) | bit;
        }

        /* Build FORS tree kappa (reuse bot->lvl) */
        for (uint32_t j = 0; j < 1024; j++) {
            uint32_t tidx = (kappa << 10) | j;
            uint8_t sec[16];
            prf_call(pk_seed, sk_seed, 0, tree0, 6 /* FORS_PRF */, leaf0, 0, tidx, sec);
            if (j == s) memcpy(p, sec, 16);
            put_be32(fbuf + 40, 0);
            put_be32(fbuf + 44, tidx);
            memcpy(fbuf + 48, sec, 16);
            th_call(fbuf, 64, bot->lvl[0][j]);
        }
        p += 16;
        for (uint32_t z = 1; z <= FORS_HEIGHT; z++) {
            uint32_t cnt = 1024U >> z;
            put_be32(fbuf + 40, z);
            for (uint32_t j = 0; j < cnt; j++) {
                put_be32(fbuf + 44, (kappa << (FORS_HEIGHT - z)) | j);
                memcpy(fbuf + 48, bot->lvl[z - 1][2 * j], 16);
                memcpy(fbuf + 64, bot->lvl[z - 1][2 * j + 1], 16);
                th_call(fbuf, 80, bot->lvl[z][j]);
            }
        }
        uint32_t pos = s;
        for (uint32_t z = 0; z < FORS_HEIGHT; z++) {
            memcpy(p, bot->lvl[z][pos ^ 1], 16);
            p += 16;
            pos >>= 1;
        }
        memcpy(tk + 48 + kappa * 16, bot->lvl[FORS_HEIGHT][0], 16);
    }

    uint8_t fors_pk[16];
    th_call(tk, sizeof(tk), fors_pk);

    /* Layer 0 (bottom, h=8) */
    build_hypertree(pk_seed, sk_seed, 0, idx >> 8, 8, bot);
    sign_layer(pk_seed, sk_seed, 0, idx >> 8, idx & 0xff, 8, bot, fors_pk, p);
    p += 1156;

    /* Layer 1 (middle, h=8) */
    build_hypertree(pk_seed, sk_seed, 1, idx >> 16, 8, mid);
    sign_layer(pk_seed, sk_seed, 1, idx >> 16, (idx >> 8) & 0xff, 8, mid, bot->lvl[8][0], p);
    p += 1156;

    /* Layer 2 (top, h=10) */
    sign_layer(pk_seed, sk_seed, 2, 0, (idx >> 16) & 0x3ff, 10, top, mid->lvl[8][0], p);

    print_hex(sig, SIG_SIZE);

    free(top); free(mid); free(bot);
    return 0;
}
