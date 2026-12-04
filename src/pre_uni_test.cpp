// Standalone correctness/timing test for the pairing-free unidirectional PRE
// (Chow-Weng-Yang-Deng style token-controlled construction with a Schnorr
// proof of knowledge; see Canard-Devigne-Laguillaumie for the strengthened
// analysis). P-256 + SHA-256/SHA-512 + OpenSSL 3.

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>

static EC_GROUP *G = nullptr;
static BIGNUM *Q = nullptr;
static BN_CTX *CTX = nullptr;
static EC_POINT *GEN = nullptr;

static const size_t SK_LEN = 32;
static const size_t PK_LEN = 33;
static const size_t K_LEN = 32;
static const size_t W_LEN = 32;
static const size_t F_LEN = 64;

struct PreKey {
    unsigned char x1[SK_LEN], x2[SK_LEN];
    unsigned char p1[PK_LEN], p2[PK_LEN];
};

struct PreRk {
    unsigned char p1[PK_LEN], p2[PK_LEN], pj2[PK_LEN];
    unsigned char R[SK_LEN];
    unsigned char V[PK_LEN];
    unsigned char W[F_LEN];
};

struct PreCt2 {
    unsigned char E[PK_LEN];
    unsigned char F[F_LEN];
    unsigned char Tp[PK_LEN];
    unsigned char c[SK_LEN];
    unsigned char resp[SK_LEN];
};

struct PreCt1 {
    unsigned char Ep[PK_LEN];
    unsigned char F[F_LEN];
    unsigned char V[PK_LEN];
    unsigned char W[F_LEN];
};

static bool init_group() {
    G = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    if (!G) return false;
    Q = BN_new();
    CTX = BN_CTX_new();
    GEN = EC_POINT_new(G);
    if (!Q || !CTX || !GEN) return false;
    return EC_GROUP_get_order(G, Q, CTX) == 1 &&
           EC_POINT_copy(GEN, EC_GROUP_get0_generator(G)) == 1;
}

static void free_group() {
    EC_POINT_free(GEN);
    BN_free(Q);
    BN_CTX_free(CTX);
    EC_GROUP_free(G);
}

static bool rand_scalar(BIGNUM *k, unsigned char out[SK_LEN]) {
    do {
        if (BN_rand_range(k, Q) != 1) return false;
    } while (BN_is_zero(k));
    return BN_bn2binpad(k, out, SK_LEN) == (int)SK_LEN;
}

static bool scalar_from_bytes(const unsigned char in[SK_LEN], BIGNUM *k) {
    return BN_bin2bn(in, SK_LEN, k) != nullptr;
}

static bool scalar_to_bytes(const BIGNUM *k, unsigned char out[SK_LEN]) {
    return BN_bn2binpad(k, out, SK_LEN) == (int)SK_LEN;
}

static bool point_to_bytes(const EC_POINT *p, unsigned char out[PK_LEN]) {
    return EC_POINT_point2oct(G, p, POINT_CONVERSION_COMPRESSED, out, PK_LEN, CTX) == PK_LEN;
}

static bool point_from_bytes(const unsigned char in[PK_LEN], EC_POINT *p) {
    return EC_POINT_oct2point(G, p, in, PK_LEN, CTX) == 1;
}

static bool base_mul(const BIGNUM *k, EC_POINT *out) {
    return EC_POINT_mul(G, out, k, nullptr, nullptr, CTX) == 1;
}

static bool point_mul(const EC_POINT *p, const BIGNUM *k, EC_POINT *out) {
    return EC_POINT_mul(G, out, nullptr, p, k, CTX) == 1;
}

static bool point_add(const EC_POINT *a, const EC_POINT *b, EC_POINT *out) {
    return EC_POINT_add(G, out, a, b, CTX) == 1;
}

static bool point_eq(const EC_POINT *a, const EC_POINT *b) {
    return EC_POINT_cmp(G, a, b, CTX) == 0;
}

static void hash_parts(
    const EVP_MD *md,
    const char *domain,
    const unsigned char *a, size_t alen,
    const unsigned char *b, size_t blen,
    unsigned char *out, unsigned int *outlen) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, md, nullptr);
    EVP_DigestUpdate(ctx, domain, std::strlen(domain));
    if (a && alen) EVP_DigestUpdate(ctx, a, alen);
    if (b && blen) EVP_DigestUpdate(ctx, b, blen);
    EVP_DigestFinal_ex(ctx, out, outlen);
    EVP_MD_CTX_free(ctx);
}

static bool hash_to_scalar(
    const EVP_MD *md,
    const char *domain,
    const unsigned char *a, size_t alen,
    const unsigned char *b, size_t blen,
    BIGNUM *out) {
    unsigned char h[EVP_MAX_MD_SIZE];
    unsigned int hlen = 0;
    hash_parts(md, domain, a, alen, b, blen, h, &hlen);
    BIGNUM *t = BN_new();
    if (!t) return false;
    bool ok = BN_bin2bn(h, (int)hlen, t) && BN_nnmod(out, t, Q, CTX) == 1;
    BN_free(t);
    return ok && !BN_is_zero(out);
}

static bool h1(const char *domain, const unsigned char a[K_LEN], const unsigned char b[W_LEN], BIGNUM *out) {
    return hash_to_scalar(EVP_sha512(), domain, a, K_LEN, b, W_LEN, out);
}

static bool h2_point(const EC_POINT *p, unsigned char out[F_LEN]) {
    unsigned char enc[PK_LEN];
    unsigned int olen = 0;
    if (!point_to_bytes(p, enc)) return false;
    hash_parts(EVP_sha512(), "PRE-H2", enc, PK_LEN, nullptr, 0, out, &olen);
    return olen == F_LEN;
}

static bool h4_point(const EC_POINT *p, BIGNUM *out) {
    unsigned char enc[PK_LEN];
    if (!point_to_bytes(p, enc)) return false;
    return hash_to_scalar(EVP_sha256(), "PRE-H4", enc, PK_LEN, nullptr, 0, out);
}

static bool h3_proof(
    const unsigned char E[PK_LEN],
    const unsigned char F[F_LEN],
    const unsigned char Tp[PK_LEN],
    BIGNUM *out) {
    unsigned char buf[PK_LEN + F_LEN];
    std::memcpy(buf, E, PK_LEN);
    std::memcpy(buf + PK_LEN, F, F_LEN);
    return hash_to_scalar(EVP_sha256(), "PRE-H3", buf, sizeof(buf), Tp, PK_LEN, out);
}

static bool keygen(PreKey *k) {
    BIGNUM *x1 = BN_new(), *x2 = BN_new();
    EC_POINT *p1 = EC_POINT_new(G), *p2 = EC_POINT_new(G);
    if (!x1 || !x2 || !p1 || !p2) return false;
    bool ok = rand_scalar(x1, k->x1) && rand_scalar(x2, k->x2) &&
              base_mul(x1, p1) && base_mul(x2, p2) &&
              point_to_bytes(p1, k->p1) && point_to_bytes(p2, k->p2);
    BN_free(x1); BN_free(x2);
    EC_POINT_free(p1); EC_POINT_free(p2);
    return ok;
}

// T = H4(pk2) * pk1 + pk2, the encryption base.
static bool encryption_base(const unsigned char p1b[PK_LEN], const unsigned char p2b[PK_LEN], EC_POINT *T) {
    EC_POINT *p1 = EC_POINT_new(G), *p2 = EC_POINT_new(G), *tmp = EC_POINT_new(G);
    BIGNUM *h = BN_new();
    if (!p1 || !p2 || !tmp || !h) return false;
    bool ok = point_from_bytes(p1b, p1) && point_from_bytes(p2b, p2) &&
              h4_point(p2, h) && point_mul(p1, h, tmp) && point_add(tmp, p2, T);
    EC_POINT_free(p1); EC_POINT_free(p2); EC_POINT_free(tmp);
    BN_free(h);
    return ok;
}

// y = x1 * H4(pk2) + x2 mod q.
static bool decryption_exponent(const unsigned char x1b[SK_LEN], const unsigned char x2b[SK_LEN],
                                const unsigned char p2b[PK_LEN], BIGNUM *y) {
    BIGNUM *x1 = BN_new(), *x2 = BN_new(), *h = BN_new(), *t = BN_new();
    EC_POINT *p2 = EC_POINT_new(G);
    if (!x1 || !x2 || !h || !t || !p2) return false;
    bool ok = scalar_from_bytes(x1b, x1) && scalar_from_bytes(x2b, x2) &&
              point_from_bytes(p2b, p2) && h4_point(p2, h) &&
              BN_mod_mul(t, x1, h, Q, CTX) == 1 &&
              BN_mod_add(y, t, x2, Q, CTX) == 1 && !BN_is_zero(y);
    BN_free(x1); BN_free(x2); BN_free(h); BN_free(t);
    EC_POINT_free(p2);
    return ok;
}

static bool encrypt(const PreKey *pk, const unsigned char key[K_LEN], PreCt2 *ct) {
    BIGNUM *r = BN_new(), *k = BN_new(), *c = BN_new(), *resp = BN_new(), *t = BN_new();
    EC_POINT *T = EC_POINT_new(G), *E = EC_POINT_new(G), *gr = EC_POINT_new(G), *Tp = EC_POINT_new(G);
    unsigned char omega[W_LEN], m[F_LEN];
    if (!r || !k || !c || !resp || !t || !T || !E || !gr || !Tp) return false;
    if (RAND_bytes(omega, sizeof(omega)) != 1) return false;
    bool ok = encryption_base(pk->p1, pk->p2, T) && h1("PRE-H1-enc", key, omega, r) &&
              point_mul(T, r, E) && base_mul(r, gr) && h2_point(gr, m);
    if (!ok) goto done;
    {
        unsigned char kow[F_LEN];
        std::memcpy(kow, key, K_LEN);
        std::memcpy(kow + K_LEN, omega, W_LEN);
        for (size_t i = 0; i < F_LEN; i++) ct->F[i] = m[i] ^ kow[i];
    }
    if (!rand_scalar(k, ct->resp)) goto done;  // temporary storage for k
    // Use k bytes as the nonce scalar.
    ok = scalar_from_bytes(ct->resp, k) && point_mul(T, k, Tp) &&
         point_to_bytes(E, ct->E) && point_to_bytes(Tp, ct->Tp) &&
         h3_proof(ct->E, ct->F, ct->Tp, c) &&
         BN_mod_mul(t, c, r, Q, CTX) == 1 &&
         BN_mod_add(resp, k, t, Q, CTX) == 1 &&
         scalar_to_bytes(c, ct->c) && scalar_to_bytes(resp, ct->resp);
done:
    BN_free(r); BN_free(k); BN_free(c); BN_free(resp); BN_free(t);
    EC_POINT_free(T); EC_POINT_free(E); EC_POINT_free(gr); EC_POINT_free(Tp);
    return ok;
}

static bool verify_ct2(const PreKey *pk, const PreCt2 *ct) {
    EC_POINT *T = EC_POINT_new(G), *Tp = EC_POINT_new(G), *E = EC_POINT_new(G),
             *left = EC_POINT_new(G), *right = EC_POINT_new(G), *tmp = EC_POINT_new(G);
    BIGNUM *c = BN_new(), *resp = BN_new();
    if (!T || !Tp || !E || !left || !right || !tmp || !c || !resp) return false;
    bool ok = encryption_base(pk->p1, pk->p2, T) &&
              point_from_bytes(ct->Tp, Tp) && point_from_bytes(ct->E, E) &&
              scalar_from_bytes(ct->c, c) && scalar_from_bytes(ct->resp, resp) &&
              point_mul(T, resp, left) && point_mul(E, c, tmp) &&
              point_add(Tp, tmp, right) && point_eq(left, right);
    EC_POINT_free(T); EC_POINT_free(Tp); EC_POINT_free(E); EC_POINT_free(left); EC_POINT_free(right); EC_POINT_free(tmp);
    BN_free(c); BN_free(resp);
    return ok;
}

static bool decrypt2(const PreKey *sk, const PreCt2 *ct, unsigned char key[K_LEN]) {
    EC_POINT *T = EC_POINT_new(G), *E = EC_POINT_new(G), *gr = EC_POINT_new(G), *check = EC_POINT_new(G);
    BIGNUM *y = BN_new(), *inv = BN_new(), *r = BN_new();
    unsigned char gr_bytes[PK_LEN], m[F_LEN], kow[F_LEN];
    if (!T || !E || !gr || !check || !y || !inv || !r) return false;
    bool ok = decryption_exponent(sk->x1, sk->x2, sk->p2, y) &&
              BN_mod_inverse(inv, y, Q, CTX) != nullptr &&
              point_from_bytes(ct->E, E) && point_mul(E, inv, gr) &&
              point_to_bytes(gr, gr_bytes) && h2_point(gr, m);
    if (ok) {
        for (size_t i = 0; i < F_LEN; i++) kow[i] = ct->F[i] ^ m[i];
        std::memcpy(key, kow, K_LEN);
        ok = h1("PRE-H1-enc", key, kow + K_LEN, r) &&
             encryption_base(sk->p1, sk->p2, T) && point_mul(T, r, check) && point_eq(check, E) &&
             verify_ct2(sk, ct);
    }
    EC_POINT_free(T); EC_POINT_free(E); EC_POINT_free(gr); EC_POINT_free(check);
    BN_free(y); BN_free(inv); BN_free(r);
    return ok;
}

static bool rekeygen(const PreKey *from, const PreKey *to, PreRk *rk) {
    BIGNUM *h = BN_new(), *pi = BN_new(), *v = BN_new(), *y = BN_new(), *inv = BN_new(), *R = BN_new();
    EC_POINT *pj2 = EC_POINT_new(G), *V = EC_POINT_new(G), *gv = EC_POINT_new(G);
    unsigned char hb[SK_LEN], pib[W_LEN], m[F_LEN];
    if (!h || !pi || !v || !y || !inv || !R || !pj2 || !V || !gv) return false;
    bool ok = rand_scalar(h, hb) && rand_scalar(pi, pib) &&
              h1("PRE-H1-token", hb, pib, v) &&
              decryption_exponent(from->x1, from->x2, from->p2, y) &&
              BN_mod_inverse(inv, y, Q, CTX) != nullptr &&
              BN_mod_mul(R, h, inv, Q, CTX) == 1 &&
              point_from_bytes(to->p2, pj2) && point_mul(pj2, v, V) &&
              base_mul(v, gv) && h2_point(gv, m);
    if (ok) {
        unsigned char hp[F_LEN];
        std::memcpy(hp, hb, SK_LEN);
        std::memcpy(hp + SK_LEN, pib, W_LEN);
        std::memcpy(rk->p1, from->p1, PK_LEN);
        std::memcpy(rk->p2, from->p2, PK_LEN);
        std::memcpy(rk->pj2, to->p2, PK_LEN);
        ok = scalar_to_bytes(R, rk->R) && point_to_bytes(V, rk->V);
        if (ok) {
            for (size_t i = 0; i < F_LEN; i++) rk->W[i] = m[i] ^ hp[i];
        }
    }
    BN_free(h); BN_free(pi); BN_free(v); BN_free(y); BN_free(inv); BN_free(R);
    EC_POINT_free(pj2); EC_POINT_free(V); EC_POINT_free(gv);
    return ok;
}

static bool reencrypt(const PreRk *rk, const PreCt2 *ct, PreCt1 *out) {
    PreKey pk;
    std::memcpy(pk.p1, rk->p1, PK_LEN);
    std::memcpy(pk.p2, rk->p2, PK_LEN);
    EC_POINT *E = EC_POINT_new(G), *Ep = EC_POINT_new(G);
    BIGNUM *R = BN_new();
    if (!E || !Ep || !R) return false;
    bool ok = verify_ct2(&pk, ct) && scalar_from_bytes(rk->R, R) &&
              point_from_bytes(ct->E, E) && point_mul(E, R, Ep) &&
              point_to_bytes(Ep, out->Ep) &&
              std::memcpy(out->F, ct->F, F_LEN) &&
              std::memcpy(out->V, rk->V, PK_LEN) &&
              std::memcpy(out->W, rk->W, F_LEN);
    EC_POINT_free(E); EC_POINT_free(Ep); BN_free(R);
    return ok;
}

static bool decrypt1(const PreKey *sk, const PreCt1 *ct, unsigned char key[K_LEN]) {
    EC_POINT *V = EC_POINT_new(G), *pj2 = EC_POINT_new(G), *Vcheck = EC_POINT_new(G),
             *gv = EC_POINT_new(G), *Ep = EC_POINT_new(G), *gr = EC_POINT_new(G),
             *Epcheck = EC_POINT_new(G);
    BIGNUM *x2 = BN_new(), *inv = BN_new(), *h = BN_new(), *v = BN_new();
    unsigned char hb[SK_LEN], pib[W_LEN], m[F_LEN], hp[F_LEN];
    if (!V || !pj2 || !Vcheck || !gv || !Ep || !gr || !Epcheck ||
        !x2 || !inv || !h || !v) return false;
    bool ok = scalar_from_bytes(sk->x2, x2) && BN_mod_inverse(inv, x2, Q, CTX) != nullptr &&
              point_from_bytes(ct->V, V) && point_mul(V, inv, gv) && h2_point(gv, m);
    if (ok) {
        for (size_t i = 0; i < F_LEN; i++) hp[i] = ct->W[i] ^ m[i];
        std::memcpy(hb, hp, SK_LEN);
        std::memcpy(pib, hp + SK_LEN, W_LEN);
        ok = h1("PRE-H1-token", hb, pib, v) &&
             point_from_bytes(sk->p2, pj2) && point_mul(pj2, v, Vcheck) && point_eq(Vcheck, V) &&
             BN_bin2bn(hb, SK_LEN, h) != nullptr && !BN_is_zero(h) &&
             BN_mod_inverse(inv, h, Q, CTX) != nullptr &&
             point_from_bytes(ct->Ep, Ep) && point_mul(Ep, inv, gr) &&
             point_mul(gr, h, Epcheck) && point_eq(Epcheck, Ep) &&
             h2_point(gr, m);
        if (ok) {
            unsigned char kow[F_LEN];
            for (size_t i = 0; i < F_LEN; i++) kow[i] = ct->F[i] ^ m[i];
            std::memcpy(key, kow, K_LEN);
        }
    }
    EC_POINT_free(V); EC_POINT_free(pj2); EC_POINT_free(Vcheck);
    EC_POINT_free(gv); EC_POINT_free(Ep); EC_POINT_free(gr); EC_POINT_free(Epcheck);
    BN_free(x2); BN_free(inv); BN_free(h); BN_free(v);
    return ok;
}

int main() {
    if (!init_group()) { std::fprintf(stderr, "group init failed\n"); return 1; }
    PreKey a, b;
    if (!keygen(&a) || !keygen(&b)) { std::fprintf(stderr, "keygen failed\n"); return 1; }

    int ok_count = 0;
    const int N = 200;
    auto t0 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < N; i++) {
        unsigned char key[K_LEN];
        if (RAND_bytes(key, sizeof(key)) != 1) return 1;
        PreCt2 ct;
        if (!encrypt(&a, key, &ct)) { std::fprintf(stderr, "encrypt failed at %d\n", i); return 1; }
        unsigned char dec2[K_LEN];
        if (!decrypt2(&a, &ct, dec2) || std::memcmp(key, dec2, K_LEN) != 0) {
            std::fprintf(stderr, "owner decrypt mismatch at %d\n", i); return 1;
        }
        PreRk rk;
        if (!rekeygen(&a, &b, &rk)) { std::fprintf(stderr, "rekey failed at %d\n", i); return 1; }
        PreCt1 ct1;
        if (!reencrypt(&rk, &ct, &ct1)) { std::fprintf(stderr, "reencrypt failed at %d\n", i); return 1; }
        unsigned char dec1[K_LEN];
        if (!decrypt1(&b, &ct1, dec1) || std::memcmp(key, dec1, K_LEN) != 0) {
            std::fprintf(stderr, "delegatee decrypt mismatch at %d\n", i); return 1;
        }
        ok_count++;
    }
    auto t1 = std::chrono::high_resolution_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    std::printf("ok %d/%d, avg round %.3f ms\n", ok_count, N, ms / N);
    std::printf("sizes: PreRk=%zu PreCt2=%zu PreCt1=%zu\n", sizeof(PreRk), sizeof(PreCt2), sizeof(PreCt1));
    free_group();
    return 0;
}
