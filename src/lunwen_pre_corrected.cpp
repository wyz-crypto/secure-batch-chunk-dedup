#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <numeric>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

/*
 * 单服务器安全批量块级去重系统 —— 与论文当前方案一致的 C++17 原型
 *
 * 实现论文构造（六个阶段）：
 *   1. Setup：S 初始化分块大小并生成 PKE 密钥对 (pkS^enc, skS^enc)；用户生成
 *      签名密钥对与 PRE 密钥对并注册公钥；用户生成重加密密钥
 *      rk_{u_i→u_k} = PRE.ReKeyGen(...)，用 pkS^enc 加密成 ERK 后发送给 S，
 *      S 解密并保存。
 *   2. Upload：固定大小分块；f_{i,j} = H(B_{i,j})；C_{i,j} = PRE.Enc(B_{i,j})；
 *      R_i = MerkleRoot(f_{i,1},...,f_{i,n})；生成 σ_i = Sign(uid, R_i)，
 *      以及 σ'_{i,j} = Sign(uid, f_{i,j}, C_{i,j}, σ_i)；整批 Q 提交给 S。
 *   3. Signature Verification：S 逐个验证 σ'_{i,j}，验证后删除；失败即停止。
 *   4. Batch Dedup：按候选桶组织指纹，桶内比较完整指纹；重复块仅保留一个
 *      密文副本并更新 OwnerSet，删除重复密文；否则保存新密文。
 *   5. Secure Recovery：S 校验请求者属主身份，为共享的保留密文检索
 *      rk_{原属主→请求者} 并重加密，返回 RecPkg = (Ĉ, RootF)。
 *   6. Recovery Verification：用户解密，重算块指纹与文件级 Merkle 根 R'_i，
 *      以 (uid, R'_i) 和 σ_i 验签，通过才接受恢复结果。
 *
 * PRE 实例化说明：OpenSSL 不提供双线性配对运算，论文所引配对型 PRE 无法直接
 * 调用；原型采用接口一致的椭圆曲线（P-256）ElGamal 型代理重加密（属于
 * Ateniese 等给出的 ElGamal 型 PRE 家族）：
 *     rk_{i→k} = a_i · a_k^{-1} mod q，
 *     ReEnc 为群元素的一次标量乘（主要开销与配对型实例同为一次群运算）。
 * 原型在同一进程内模拟所有参与方，双方密钥均可得，故 rk 可直接生成。
 *
 * 注意事项：
 *   - 块指纹是确定性的，去重系统会泄露块相等关系（论文中已说明泄漏边界）；
 *   - 本程序用于论文性能实验的 proof of concept，不是生产级实现。
 *
 * 编译：
 *   g++ -std=c++17 -O2 -Wall -Wextra -pedantic \
 *       lunwen_pre_corrected.cpp -lcrypto -o lunwen_pre_corrected
 * 运行：
 *   ./lunwen_pre_corrected 文件1 文件2 分块大小KB
 */

#define MAX_BUCKETS 4096
#define MAX_PATH_LEN 512
#define HASH_LEN 32
#define ED25519_PRIVATE_LEN 32
#define ED25519_PUBLIC_LEN 32
#define ED25519_SIG_LEN 64
#define EC_POINT_LEN 33 /* P-256 压缩点 */
#define EC_SCALAR_LEN 32
#define MAX_MERKLE_LEVELS 64
#define MAX_OWNERS 128
#define MAX_REKEYS 16

#define USER1_ID 1
#define USER2_ID 2

#define PRE_KDF_DOMAIN "PRE-KDF-V1"
#define PKE_KDF_DOMAIN "PKE-KDF-V1"

typedef struct {
    int uid;

    /* 仅应保存在客户端侧；本单进程原型把客户端与服务器放在同一程序中模拟。 */
    unsigned char sign_private[ED25519_PRIVATE_LEN];
    unsigned char sign_public[ED25519_PUBLIC_LEN];
    unsigned char pre_secret[EC_SCALAR_LEN];
    unsigned char pre_public[EC_POINT_LEN];
} UserContext;

typedef struct {
    int uid;
    int chunk_index;
    unsigned char *data;
    size_t len;
    unsigned char fp[HASH_LEN];
    unsigned char c1[EC_POINT_LEN];
    unsigned char *c2; /* 与明文等长的密文载荷 */
    unsigned char chunk_sig[ED25519_SIG_LEN];
} Chunk;

/* 客户端侧保存的文件视图：R_i 与 σ_i。 */
typedef struct {
    int uid;
    unsigned char root[HASH_LEN];
    unsigned char file_sig[ED25519_SIG_LEN];
} ClientFileView;

/* PKE 密文（用于封装重加密密钥 ERK）。 */
typedef struct {
    unsigned char c1[EC_POINT_LEN];
    unsigned char c2[EC_SCALAR_LEN];
} WrappedKey;

typedef struct {
    int from_uid;
    int to_uid;
    unsigned char rk[EC_SCALAR_LEN];
} ReKeyEntry;

typedef struct {
    unsigned char fp[HASH_LEN];
    unsigned char c1[EC_POINT_LEN];
    unsigned char *c2;
    size_t len;
    int original_uid; /* 保留密文的原始加密属主（重加密密钥方向） */
    int owners[MAX_OWNERS];
    int owner_count;
} StoredChunk;

typedef struct {
    int *ids;
    int count;
    int cap;
} Bucket;

typedef struct {
    StoredChunk *chunks;
    int count;
    int cap;
    Bucket buckets[MAX_BUCKETS];
} DedupStore;

/* 服务器侧保存的文件级引用表（恢复时按序取块）。 */
typedef struct {
    int uid;
    unsigned char root[HASH_LEN];
    int *chunk_ids;
    int count;
} ServerFileEntry;

/* 恢复包 RecPkg = (Ĉ, RootF)；c2s 直接指向存储密文，不复制。 */
typedef struct {
    unsigned char root[HASH_LEN];
    int count;
    unsigned char *c1s; /* count × EC_POINT_LEN */
    const unsigned char **c2s;
    size_t *lens;
} RecPkg;

typedef struct {
    unsigned char pke_secret[EC_SCALAR_LEN];
    unsigned char pke_public[EC_POINT_LEN];
    ReKeyEntry rekeys[MAX_REKEYS];
    int rekey_count;
    DedupStore store;
} ServerContext;

typedef struct {
    int total_chunks;
    int unique_chunks;
    int duplicate_chunks;
    size_t original_size;
    size_t stored_payload_size;
    size_t metadata_size;
    double upload_time_ms;
    double dedup_time_ms;
    double sigverify_time_ms;
    double restore_time_ms;
} EvalResult;

/* ------------------------------------------------------------------------- */
/* 通用辅助函数                                                              */
/* ------------------------------------------------------------------------- */

static double now_ms(void) {
    using namespace std::chrono;
    return duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
}

static void fatal(const char *msg) {
    std::fprintf(stderr, "%s\n", msg);
    std::exit(1);
}

static void append_u32_be(std::vector<unsigned char> &buf, uint32_t v) {
    buf.push_back((unsigned char)((v >> 24) & 0xff));
    buf.push_back((unsigned char)((v >> 16) & 0xff));
    buf.push_back((unsigned char)((v >> 8) & 0xff));
    buf.push_back((unsigned char)(v & 0xff));
}

static void append_u64_be(std::vector<unsigned char> &buf, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        buf.push_back((unsigned char)((v >> (i * 8)) & 0xff));
    }
}

static void append_bytes(
    std::vector<unsigned char> &buf,
    const unsigned char *data,
    size_t len
) {
    buf.insert(buf.end(), data, data + len);
}

static void append_text(std::vector<unsigned char> &buf, const char *text) {
    const unsigned char *p = reinterpret_cast<const unsigned char *>(text);
    append_bytes(buf, p, std::strlen(text));
}

/* 使用 EVP 接口计算带域分离前缀的 SHA-256。 */
static bool hash256_with_domain(
    const char *domain,
    const unsigned char *data,
    size_t len,
    unsigned char out[HASH_LEN]
) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;

    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, domain, std::strlen(domain)) == 1 &&
              EVP_DigestUpdate(ctx, data, len) == 1 &&
              EVP_DigestFinal_ex(ctx, out, &out_len) == 1 &&
              out_len == HASH_LEN;

    EVP_MD_CTX_free(ctx);
    return ok;
}

/* AES-256-CTR 原地加解密（作为 KEM 派生密钥后的 DEM）。 */
static bool aes256_ctr_xor(
    const unsigned char key[HASH_LEN],
    unsigned char *buf,
    size_t len
) {
    if (len == 0) return true;
    if (len > (size_t)INT_MAX) return false;

    unsigned char iv[16] = {0};
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    int out_len = 0;
    int final_len = 0;
    unsigned char final_buf[16];

    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, key, iv) == 1 &&
              EVP_EncryptUpdate(ctx, buf, &out_len, buf, (int)len) == 1 &&
              EVP_EncryptFinal_ex(ctx, final_buf, &final_len) == 1;

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Ed25519：用户密钥、签名与验证                                              */
/* ------------------------------------------------------------------------- */

static bool ed25519_generate_keypair(
    unsigned char private_key[ED25519_PRIVATE_LEN],
    unsigned char public_key[ED25519_PUBLIC_LEN]
) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!ctx) return false;

    EVP_PKEY *pkey = nullptr;
    bool ok = EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &pkey) == 1;

    if (ok) {
        size_t private_len = ED25519_PRIVATE_LEN;
        size_t public_len = ED25519_PUBLIC_LEN;
        ok = EVP_PKEY_get_raw_private_key(pkey, private_key, &private_len) == 1 &&
             EVP_PKEY_get_raw_public_key(pkey, public_key, &public_len) == 1 &&
             private_len == ED25519_PRIVATE_LEN &&
             public_len == ED25519_PUBLIC_LEN;
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static bool ed25519_sign(
    const unsigned char private_key[ED25519_PRIVATE_LEN],
    const unsigned char *message,
    size_t message_len,
    unsigned char signature[ED25519_SIG_LEN]
) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519,
        nullptr,
        private_key,
        ED25519_PRIVATE_LEN
    );
    if (!pkey) return false;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return false;
    }

    size_t sig_len = ED25519_SIG_LEN;
    bool ok = EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
              EVP_DigestSign(ctx, signature, &sig_len, message, message_len) == 1 &&
              sig_len == ED25519_SIG_LEN;

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

static bool ed25519_verify(
    const unsigned char public_key[ED25519_PUBLIC_LEN],
    const unsigned char *message,
    size_t message_len,
    const unsigned char signature[ED25519_SIG_LEN]
) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519,
        nullptr,
        public_key,
        ED25519_PUBLIC_LEN
    );
    if (!pkey) return false;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return false;
    }

    bool ok = EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
              EVP_DigestVerify(
                  ctx,
                  signature,
                  ED25519_SIG_LEN,
                  message,
                  message_len
              ) == 1;

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* 椭圆曲线（P-256）ElGamal 型代理重加密与服务器 PKE                          */
/* ------------------------------------------------------------------------- */

static EC_GROUP *g_ec_group = nullptr;
static BIGNUM *g_ec_order = nullptr;
static BN_CTX *g_ec_bn_ctx = nullptr;

static bool ec_group_init(void) {
    g_ec_group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    if (!g_ec_group) return false;

    g_ec_order = BN_new();
    g_ec_bn_ctx = BN_CTX_new();
    if (!g_ec_order || !g_ec_bn_ctx) return false;

    return EC_GROUP_get_order(g_ec_group, g_ec_order, g_ec_bn_ctx) == 1;
}

static void ec_group_free(void) {
    EC_GROUP_free(g_ec_group);
    BN_free(g_ec_order);
    BN_CTX_free(g_ec_bn_ctx);
    g_ec_group = nullptr;
    g_ec_order = nullptr;
    g_ec_bn_ctx = nullptr;
}

static bool ec_scalar_from_bytes(const unsigned char in[EC_SCALAR_LEN], BIGNUM *out) {
    return BN_bin2bn(in, EC_SCALAR_LEN, out) != nullptr;
}

static bool ec_base_scale(const BIGNUM *scalar, unsigned char out[EC_POINT_LEN]) {
    EC_POINT *result = EC_POINT_new(g_ec_group);
    if (!result) return false;

    bool ok = EC_POINT_mul(g_ec_group, result, scalar, nullptr, nullptr, g_ec_bn_ctx) == 1 &&
              EC_POINT_point2oct(
                  g_ec_group,
                  result,
                  POINT_CONVERSION_COMPRESSED,
                  out,
                  EC_POINT_LEN,
                  g_ec_bn_ctx
              ) == EC_POINT_LEN;

    EC_POINT_free(result);
    return ok;
}

/* out = point · scalar（群元素标量乘，重加密与解密的公共原语）。 */
static bool ec_point_scale(
    const unsigned char point[EC_POINT_LEN],
    const BIGNUM *scalar,
    unsigned char out[EC_POINT_LEN]
) {
    EC_POINT *p = EC_POINT_new(g_ec_group);
    EC_POINT *result = EC_POINT_new(g_ec_group);
    if (!p || !result) {
        EC_POINT_free(p);
        EC_POINT_free(result);
        return false;
    }

    bool ok = EC_POINT_oct2point(g_ec_group, p, point, EC_POINT_LEN, g_ec_bn_ctx) == 1 &&
              EC_POINT_mul(g_ec_group, result, nullptr, p, scalar, g_ec_bn_ctx) == 1 &&
              EC_POINT_point2oct(
                  g_ec_group,
                  result,
                  POINT_CONVERSION_COMPRESSED,
                  out,
                  EC_POINT_LEN,
                  g_ec_bn_ctx
              ) == EC_POINT_LEN;

    EC_POINT_free(p);
    EC_POINT_free(result);
    return ok;
}

/* PRE/PKE 密钥对：私钥为 Z_q 标量，公钥为压缩点 pk = g^a。 */
static bool pre_keygen(
    unsigned char secret[EC_SCALAR_LEN],
    unsigned char public_key[EC_POINT_LEN]
) {
    BIGNUM *a = BN_new();
    if (!a) return false;

    do {
        if (BN_rand_range(a, g_ec_order) != 1) {
            BN_free(a);
            return false;
        }
    } while (BN_is_zero(a));

    bool ok = BN_bn2binpad(a, secret, EC_SCALAR_LEN) == EC_SCALAR_LEN &&
              ec_base_scale(a, public_key);

    BN_free(a);
    return ok;
}

/* KEM：由共享点派生 DEM 密钥；DEM：AES-256-CTR。 */
static bool ec_derive_key(
    const unsigned char shared_point[EC_POINT_LEN],
    const char *domain,
    unsigned char key[HASH_LEN]
) {
    return hash256_with_domain(domain, shared_point, EC_POINT_LEN, key);
}

/* c2 = data XOR DEM(key(pk^r))；c1 = g^r。 */
static bool ec_elgamal_encrypt(
    const unsigned char pk[EC_POINT_LEN],
    const char *domain,
    const unsigned char *data,
    size_t len,
    unsigned char c1[EC_POINT_LEN],
    unsigned char *c2
) {
    BIGNUM *r = BN_new();
    if (!r) return false;

    bool ok = false;
    do {
        if (BN_rand_range(r, g_ec_order) != 1) break;
    } while (BN_is_zero(r));

    unsigned char shared[EC_POINT_LEN];
    unsigned char key[HASH_LEN];

    ok = !BN_is_zero(r) &&
         ec_base_scale(r, c1) &&
         ec_point_scale(pk, r, shared) &&
         ec_derive_key(shared, domain, key);

    if (ok) {
        std::memcpy(c2, data, len);
        ok = aes256_ctr_xor(key, c2, len);
    }

    OPENSSL_cleanse(shared, sizeof(shared));
    OPENSSL_cleanse(key, sizeof(key));
    BN_free(r);
    return ok;
}

/* data = c2 XOR DEM(key(c1^sk))。 */
static bool ec_elgamal_decrypt(
    const unsigned char sk[EC_SCALAR_LEN],
    const char *domain,
    const unsigned char c1[EC_POINT_LEN],
    const unsigned char *c2,
    size_t len,
    unsigned char *out
) {
    BIGNUM *a = BN_new();
    if (!a) return false;

    unsigned char shared[EC_POINT_LEN];
    unsigned char key[HASH_LEN];

    bool ok = ec_scalar_from_bytes(sk, a) &&
              ec_point_scale(c1, a, shared) &&
              ec_derive_key(shared, domain, key);

    if (ok) {
        std::memcpy(out, c2, len);
        ok = aes256_ctr_xor(key, out, len);
    }

    OPENSSL_cleanse(shared, sizeof(shared));
    OPENSSL_cleanse(key, sizeof(key));
    BN_free(a);
    return ok;
}

/* rk_{i→k} = a_i · a_k^{-1} mod q。 */
static bool pre_rekey_gen(
    const unsigned char sk_i[EC_SCALAR_LEN],
    const unsigned char sk_k[EC_SCALAR_LEN],
    unsigned char rk[EC_SCALAR_LEN]
) {
    BIGNUM *a_i = BN_new();
    BIGNUM *a_k = BN_new();
    BIGNUM *inv = BN_new();
    BIGNUM *value = BN_new();
    if (!a_i || !a_k || !inv || !value) {
        BN_free(a_i);
        BN_free(a_k);
        BN_free(inv);
        BN_free(value);
        return false;
    }

    bool ok = ec_scalar_from_bytes(sk_i, a_i) &&
              ec_scalar_from_bytes(sk_k, a_k) &&
              BN_mod_inverse(inv, a_k, g_ec_order, g_ec_bn_ctx) != nullptr &&
              BN_mod_mul(value, a_i, inv, g_ec_order, g_ec_bn_ctx) == 1 &&
              BN_bn2binpad(value, rk, EC_SCALAR_LEN) == EC_SCALAR_LEN;

    BN_free(a_i);
    BN_free(a_k);
    BN_free(inv);
    BN_free(value);
    return ok;
}

/* ReEnc：c1' = c1^{rk}，c2 不变。 */
static bool pre_reencrypt(
    const unsigned char rk[EC_SCALAR_LEN],
    const unsigned char c1_in[EC_POINT_LEN],
    unsigned char c1_out[EC_POINT_LEN]
) {
    BIGNUM *scalar = BN_new();
    if (!scalar) return false;

    bool ok = ec_scalar_from_bytes(rk, scalar) &&
              ec_point_scale(c1_in, scalar, c1_out);

    BN_free(scalar);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* 用户初始化（签名密钥对 + PRE 密钥对）                                      */
/* ------------------------------------------------------------------------- */

static bool init_user(UserContext *user, int uid) {
    if (!user) return false;
    std::memset(user, 0, sizeof(*user));
    user->uid = uid;

    return ed25519_generate_keypair(user->sign_private, user->sign_public) &&
           pre_keygen(user->pre_secret, user->pre_public);
}

/* ------------------------------------------------------------------------- */
/* 服务器 PKE：封装/解封重加密密钥（ERK）                                     */
/* ------------------------------------------------------------------------- */

static bool pke_init(ServerContext *server) {
    std::memset(server, 0, sizeof(*server));
    return pre_keygen(server->pke_secret, server->pke_public);
}

static bool pke_wrap_rekey(
    const ServerContext *server,
    const unsigned char rk[EC_SCALAR_LEN],
    WrappedKey *out
) {
    return ec_elgamal_encrypt(
        server->pke_public,
        PKE_KDF_DOMAIN,
        rk,
        EC_SCALAR_LEN,
        out->c1,
        out->c2
    );
}

static bool pke_unwrap_rekey(
    const ServerContext *server,
    const WrappedKey *in,
    unsigned char rk[EC_SCALAR_LEN]
) {
    return ec_elgamal_decrypt(
        server->pke_secret,
        PKE_KDF_DOMAIN,
        in->c1,
        in->c2,
        EC_SCALAR_LEN,
        rk
    );
}

/* 原型单进程内完成“用户加密 ERK → 服务器解密并保存”。 */
static bool setup_distribute_rekey(
    ServerContext *server,
    const UserContext *from_user,
    const UserContext *to_user
) {
    if (server->rekey_count >= MAX_REKEYS) return false;

    unsigned char rk[EC_SCALAR_LEN];
    if (!pre_rekey_gen(from_user->pre_secret, to_user->pre_secret, rk)) return false;

    WrappedKey erk;
    if (!pke_wrap_rekey(server, rk, &erk)) return false;

    ReKeyEntry *entry = &server->rekeys[server->rekey_count];
    if (!pke_unwrap_rekey(server, &erk, entry->rk)) return false;

    if (std::memcmp(entry->rk, rk, EC_SCALAR_LEN) != 0) {
        std::fprintf(stderr, "ERK 封装/解封结果不一致\n");
        return false;
    }

    entry->from_uid = from_user->uid;
    entry->to_uid = to_user->uid;
    ++server->rekey_count;

    OPENSSL_cleanse(rk, sizeof(rk));
    return true;
}

static const unsigned char *rekey_lookup(
    const ServerContext *server,
    int from_uid,
    int to_uid
) {
    for (int i = 0; i < server->rekey_count; ++i) {
        if (server->rekeys[i].from_uid == from_uid &&
            server->rekeys[i].to_uid == to_uid) {
            return server->rekeys[i].rk;
        }
    }
    return nullptr;
}

/* ------------------------------------------------------------------------- */
/* 块指纹、上传声明签名与文件级 Merkle Tree                                   */
/* ------------------------------------------------------------------------- */

/* 确定性块指纹：用于精确判重，会泄露块相等关系。 */
static void block_fp(
    const unsigned char *data,
    size_t len,
    unsigned char out[HASH_LEN]
) {
    if (!hash256_with_domain("CHUNK-FP-V1", data, len, out)) {
        fatal("block fingerprint failed");
    }
}

/*
 * 文件声明 stmt_i = (uid_ui, R_i)。
 * 块声明 stmt'_{i,j} = (uid_ui, f_{i,j}, C_{i,j}, σ_i)，
 * 其中 C_{i,j} = c1 || c2，σ_i 为文件签名。
 */
static std::vector<unsigned char> build_file_statement(
    int uid,
    const unsigned char root[HASH_LEN]
) {
    std::vector<unsigned char> statement;
    append_text(statement, "FILE-STMT-V1");
    append_u32_be(statement, (uint32_t)uid);
    append_bytes(statement, root, HASH_LEN);
    return statement;
}

static std::vector<unsigned char> build_chunk_statement(
    int uid,
    const unsigned char fp[HASH_LEN],
    const unsigned char c1[EC_POINT_LEN],
    const unsigned char *c2,
    size_t c2_len,
    const unsigned char file_sig[ED25519_SIG_LEN]
) {
    std::vector<unsigned char> statement;
    append_text(statement, "CHUNK-STMT-V1");
    append_u32_be(statement, (uint32_t)uid);
    append_bytes(statement, fp, HASH_LEN);
    append_u64_be(statement, (uint64_t)EC_POINT_LEN + (uint64_t)c2_len);
    append_bytes(statement, c1, EC_POINT_LEN);
    append_bytes(statement, c2, c2_len);
    append_bytes(statement, file_sig, ED25519_SIG_LEN);
    return statement;
}

static bool sign_file_statement(
    const UserContext *user,
    const unsigned char root[HASH_LEN],
    unsigned char signature[ED25519_SIG_LEN]
) {
    std::vector<unsigned char> statement = build_file_statement(user->uid, root);
    return ed25519_sign(
        user->sign_private,
        statement.data(),
        statement.size(),
        signature
    );
}

static bool verify_file_statement(
    const UserContext *user,
    const unsigned char root[HASH_LEN],
    const unsigned char signature[ED25519_SIG_LEN]
) {
    std::vector<unsigned char> statement = build_file_statement(user->uid, root);
    return ed25519_verify(
        user->sign_public,
        statement.data(),
        statement.size(),
        signature
    );
}

static bool sign_chunk_statement(
    const UserContext *user,
    Chunk *chunk,
    const unsigned char file_sig[ED25519_SIG_LEN]
) {
    if (!user || !chunk || chunk->uid != user->uid) return false;
    std::vector<unsigned char> statement = build_chunk_statement(
        chunk->uid,
        chunk->fp,
        chunk->c1,
        chunk->c2,
        chunk->len,
        file_sig
    );
    return ed25519_sign(
        user->sign_private,
        statement.data(),
        statement.size(),
        chunk->chunk_sig
    );
}

static bool verify_chunk_statement(
    const UserContext *user,
    const Chunk *chunk,
    const unsigned char file_sig[ED25519_SIG_LEN]
) {
    if (!user || !chunk || chunk->uid != user->uid) return false;
    std::vector<unsigned char> statement = build_chunk_statement(
        chunk->uid,
        chunk->fp,
        chunk->c1,
        chunk->c2,
        chunk->len,
        file_sig
    );
    return ed25519_verify(
        user->sign_public,
        statement.data(),
        statement.size(),
        chunk->chunk_sig
    );
}

static void file_leaf_from_fp(
    const unsigned char fp[HASH_LEN],
    unsigned char out[HASH_LEN]
) {
    if (!hash256_with_domain("FILE-LEAF-V1", fp, HASH_LEN, out)) {
        fatal("file leaf hash failed");
    }
}

static void file_node_hash(
    const unsigned char left[HASH_LEN],
    const unsigned char right[HASH_LEN],
    unsigned char out[HASH_LEN]
) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) fatal("file node context allocation failed");

    unsigned int out_len = 0;
    const char *domain = "FILE-NODE-V1";
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, domain, std::strlen(domain)) == 1 &&
              EVP_DigestUpdate(ctx, left, HASH_LEN) == 1 &&
              EVP_DigestUpdate(ctx, right, HASH_LEN) == 1 &&
              EVP_DigestFinal_ex(ctx, out, &out_len) == 1 &&
              out_len == HASH_LEN;

    EVP_MD_CTX_free(ctx);
    if (!ok) fatal("file node hash failed");
}

/* R = MerkleRoot(f_1, ..., f_n)：叶子为块指纹，奇数节点复制最后一个。 */
static void file_root_from_fp_list(
    const std::vector<std::array<unsigned char, HASH_LEN>> &fps,
    unsigned char root_out[HASH_LEN]
) {
    if (fps.empty()) fatal("cannot compute a root for an empty file");

    std::vector<std::array<unsigned char, HASH_LEN>> level(fps.size());
    for (size_t i = 0; i < fps.size(); ++i) {
        file_leaf_from_fp(fps[i].data(), level[i].data());
    }

    while (level.size() > 1) {
        size_t parent_count = (level.size() + 1) / 2;
        std::vector<std::array<unsigned char, HASH_LEN>> parent(parent_count);

        for (size_t i = 0; i < parent_count; ++i) {
            const auto &left = level[i * 2];
            const auto &right = (i * 2 + 1 < level.size()) ? level[i * 2 + 1] : left;
            file_node_hash(left.data(), right.data(), parent[i].data());
        }
        level.swap(parent);
    }

    std::memcpy(root_out, level[0].data(), HASH_LEN);
}

static void file_root_from_chunks(
    const Chunk *chunks,
    int chunk_count,
    unsigned char root_out[HASH_LEN]
) {
    std::vector<std::array<unsigned char, HASH_LEN>> fps((size_t)chunk_count);
    for (int i = 0; i < chunk_count; ++i) {
        std::memcpy(fps[(size_t)i].data(), chunks[i].fp, HASH_LEN);
    }
    file_root_from_fp_list(fps, root_out);
}

/* ------------------------------------------------------------------------- */
/* OwnerSet、候选桶与服务器存储                                               */
/* ------------------------------------------------------------------------- */

static int owner_find(const StoredChunk *stored, int uid) {
    for (int i = 0; i < stored->owner_count; ++i) {
        if (stored->owners[i] == uid) return i;
    }
    return -1;
}

static bool owner_add(StoredChunk *stored, int uid) {
    if (!stored) return false;
    if (owner_find(stored, uid) >= 0) return true;
    if (stored->owner_count >= MAX_OWNERS) return false;

    stored->owners[stored->owner_count++] = uid;
    return true;
}

static int bucket_id(const unsigned char fp[HASH_LEN]) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | fp[i];
    return (int)(value % MAX_BUCKETS);
}

static void bucket_init(Bucket *bucket) {
    bucket->count = 0;
    bucket->cap = 8;
    bucket->ids = (int *)std::malloc(sizeof(int) * (size_t)bucket->cap);
    if (!bucket->ids) fatal("bucket allocation failed");
}

static void bucket_push(Bucket *bucket, int id) {
    if (bucket->count >= bucket->cap) {
        bucket->cap *= 2;
        int *new_ids = (int *)std::realloc(
            bucket->ids,
            sizeof(int) * (size_t)bucket->cap
        );
        if (!new_ids) fatal("bucket reallocation failed");
        bucket->ids = new_ids;
    }
    bucket->ids[bucket->count++] = id;
}

static void store_init(DedupStore *store, int cap) {
    store->count = 0;
    store->cap = cap;
    store->chunks = (StoredChunk *)std::calloc((size_t)cap, sizeof(StoredChunk));
    if (!store->chunks) fatal("store allocation failed");

    for (int i = 0; i < MAX_BUCKETS; ++i) bucket_init(&store->buckets[i]);
}

static void store_free(DedupStore *store) {
    for (int i = 0; i < store->count; ++i) std::free(store->chunks[i].c2);
    std::free(store->chunks);

    for (int i = 0; i < MAX_BUCKETS; ++i) std::free(store->buckets[i].ids);
}

static int find_duplicate_bucket(
    const DedupStore *store,
    const unsigned char fp[HASH_LEN]
) {
    int id = bucket_id(fp);
    const Bucket *bucket = &store->buckets[id];

    for (int i = 0; i < bucket->count; ++i) {
        int stored_id = bucket->ids[i];
        if (std::memcmp(store->chunks[stored_id].fp, fp, HASH_LEN) == 0) {
            return stored_id;
        }
    }
    return -1;
}

/*
 * 新块登记：保存客户端已生成的单副本密文（接管 c2 缓冲区所有权），
 * 记录原始加密属主，并初始化 OwnerSet。
 */
static int store_add(DedupStore *store, Chunk *chunk, int uid) {
    if (store->count >= store->cap) {
        int new_cap = store->cap * 2;
        StoredChunk *grown = (StoredChunk *)std::realloc(
            store->chunks,
            sizeof(StoredChunk) * (size_t)new_cap
        );
        if (!grown) fatal("store reallocation failed");
        store->chunks = grown;
        store->cap = new_cap;
    }

    int id = store->count++;
    StoredChunk *stored = &store->chunks[id];

    std::memcpy(stored->fp, chunk->fp, HASH_LEN);
    std::memcpy(stored->c1, chunk->c1, EC_POINT_LEN);
    stored->c2 = chunk->c2; /* 转移所有权，避免复制 */
    chunk->c2 = nullptr;
    stored->len = chunk->len;
    stored->original_uid = uid;
    stored->owner_count = 0;
    if (!owner_add(stored, uid)) fatal("failed to add the first block owner");

    bucket_push(&store->buckets[bucket_id(stored->fp)], id);
    return id;
}

/* ------------------------------------------------------------------------- */
/* 文件读取、固定大小分块与客户端上传预处理                                   */
/* ------------------------------------------------------------------------- */

static unsigned char *read_file(const char *path, size_t *out_size) {
    FILE *fp = std::fopen(path, "rb");
    if (!fp) {
        std::fprintf(stderr, "cannot open file: %s\n", path);
        return nullptr;
    }

    if (std::fseek(fp, 0, SEEK_END) != 0) {
        std::fclose(fp);
        return nullptr;
    }
    long size = std::ftell(fp);
    if (size <= 0) {
        std::fclose(fp);
        std::fprintf(stderr, "empty or invalid file: %s\n", path);
        return nullptr;
    }
    std::rewind(fp);

    unsigned char *buffer = (unsigned char *)std::malloc((size_t)size);
    if (!buffer) {
        std::fclose(fp);
        return nullptr;
    }

    size_t read_size = std::fread(buffer, 1, (size_t)size, fp);
    std::fclose(fp);

    if (read_size != (size_t)size) {
        std::free(buffer);
        return nullptr;
    }

    *out_size = (size_t)size;
    return buffer;
}

static int split_file_to_chunks(
    const unsigned char *file_data,
    size_t file_size,
    size_t chunk_size,
    const UserContext *user,
    Chunk **out_chunks
) {
    if (!file_data || !user || !out_chunks || chunk_size == 0) return -1;

    int chunk_count = (int)((file_size + chunk_size - 1) / chunk_size);
    Chunk *chunks = (Chunk *)std::calloc((size_t)chunk_count, sizeof(Chunk));
    if (!chunks) fatal("chunk array allocation failed");

    for (int i = 0; i < chunk_count; ++i) {
        size_t offset = (size_t)i * chunk_size;
        size_t remain = file_size - offset;
        size_t len = remain > chunk_size ? chunk_size : remain;

        chunks[i].data = (unsigned char *)std::malloc(len);
        if (!chunks[i].data) fatal("chunk data allocation failed");

        std::memcpy(chunks[i].data, file_data + offset, len);
        chunks[i].uid = user->uid;
        chunks[i].chunk_index = i;
        chunks[i].len = len;
    }

    *out_chunks = chunks;
    return chunk_count;
}

static void free_chunk_data(Chunk *chunks, int count) {
    for (int i = 0; i < count; ++i) {
        if (chunks[i].data) {
            OPENSSL_cleanse(chunks[i].data, chunks[i].len);
            std::free(chunks[i].data);
            chunks[i].data = nullptr;
        }
    }
}

static void free_chunks(Chunk *chunks, int count) {
    if (!chunks) return;
    for (int i = 0; i < count; ++i) {
        if (chunks[i].data) {
            OPENSSL_cleanse(chunks[i].data, chunks[i].len);
            std::free(chunks[i].data);
        }
        if (chunks[i].c2) {
            std::free(chunks[i].c2);
        }
    }
    std::free(chunks);
}

/*
 * 上传阶段：
 *   pass 1：f_{i,j} = H(B)，C_{i,j} = PRE.Enc(B)；
 *   然后 R_i = MerkleRoot(f...)，σ_i = Sign(uid, R_i)；
 *   pass 2：σ'_{i,j} = Sign(uid, f, C, σ_i)。
 */
static bool upload_prepare_file(
    Chunk *chunks,
    int chunk_count,
    const UserContext *user,
    ClientFileView *view,
    EvalResult *result
) {
    if (!chunks || !user || !view || !result) return false;

    double begin = now_ms();

    for (int i = 0; i < chunk_count; ++i) {
        Chunk *chunk = &chunks[i];

        block_fp(chunk->data, chunk->len, chunk->fp);

        chunk->c2 = (unsigned char *)std::malloc(chunk->len);
        if (!chunk->c2) fatal("cipher allocation failed");

        if (!ec_elgamal_encrypt(
                user->pre_public,
                PRE_KDF_DOMAIN,
                chunk->data,
                chunk->len,
                chunk->c1,
                chunk->c2)) {
            std::fprintf(stderr, "PRE 加密失败 (chunk %d)\n", i);
            return false;
        }
    }

    view->uid = user->uid;
    file_root_from_chunks(chunks, chunk_count, view->root);
    if (!sign_file_statement(user, view->root, view->file_sig)) {
        std::fprintf(stderr, "文件声明签名失败\n");
        return false;
    }

    for (int i = 0; i < chunk_count; ++i) {
        if (!sign_chunk_statement(user, &chunks[i], view->file_sig)) {
            std::fprintf(stderr, "块声明签名失败 (chunk %d)\n", i);
            return false;
        }
    }

    result->upload_time_ms += now_ms() - begin;
    result->total_chunks += chunk_count;
    return true;
}

/* ------------------------------------------------------------------------- */
/* 签名验证（阶段 3）                                                         */
/* ------------------------------------------------------------------------- */

static bool verify_batch_signatures(
    const Chunk *chunks,
    int chunk_count,
    const UserContext *user,
    const ClientFileView *view,
    EvalResult *result
) {
    double begin = now_ms();

    for (int i = 0; i < chunk_count; ++i) {
        if (!verify_chunk_statement(user, &chunks[i], view->file_sig)) {
            std::fprintf(stderr, "签名验证失败，停止处理 (chunk %d)\n", i);
            result->sigverify_time_ms += now_ms() - begin;
            return false;
        }
    }

    /* 验证通过后 σ'_{i,j} 即被删除（原型中不保存）。 */
    result->sigverify_time_ms += now_ms() - begin;
    return true;
}

/* ------------------------------------------------------------------------- */
/* 批量判重（阶段 4）                                                         */
/* ------------------------------------------------------------------------- */

static int compare_chunk_fp(const Chunk &a, const Chunk &b) {
    return std::memcmp(a.fp, b.fp, HASH_LEN);
}

/*
 * 对一个上传批次统一排序和分组：
 *   - 先按 bucket_id 分组；
 *   - 再按完整 SHA-256 指纹分组；
 *   - 同时识别历史重复与批次内部重复，并填充服务器侧引用表。
 */
static bool batch_dedup_file(
    DedupStore *store,
    Chunk *chunks,
    int chunk_count,
    int uid,
    ServerFileEntry *entry,
    EvalResult *result
) {
    if (!store || !chunks || !entry || !result) return false;

    std::vector<int> order((size_t)chunk_count);
    std::iota(order.begin(), order.end(), 0);

    std::sort(order.begin(), order.end(), [&](int left, int right) {
        int left_bucket = bucket_id(chunks[left].fp);
        int right_bucket = bucket_id(chunks[right].fp);
        if (left_bucket != right_bucket) return left_bucket < right_bucket;

        int cmp = compare_chunk_fp(chunks[left], chunks[right]);
        if (cmp != 0) return cmp < 0;
        return left < right;
    });

    int pos = 0;
    while (pos < chunk_count) {
        int group_end = pos + 1;
        int first_index = order[(size_t)pos];

        while (group_end < chunk_count) {
            int current_index = order[(size_t)group_end];
            if (bucket_id(chunks[current_index].fp) != bucket_id(chunks[first_index].fp) ||
                std::memcmp(
                    chunks[current_index].fp,
                    chunks[first_index].fp,
                    HASH_LEN
                ) != 0) {
                break;
            }
            ++group_end;
        }

        int stored_id = find_duplicate_bucket(store, chunks[first_index].fp);
        int start_duplicate_pos = pos;

        if (stored_id < 0) {
            /* 当前组没有历史副本：第一个块作为新块单副本保存，其余属于批次内重复。 */
            stored_id = store_add(store, &chunks[first_index], uid);
            entry->chunk_ids[chunks[first_index].chunk_index] = stored_id;
            ++result->unique_chunks;
            start_duplicate_pos = pos + 1;
        }

        for (int p = start_duplicate_pos; p < group_end; ++p) {
            int chunk_index = order[(size_t)p];
            Chunk *chunk = &chunks[chunk_index];
            StoredChunk *stored = &store->chunks[stored_id];

            if (owner_find(stored, uid) < 0) {
                if (!owner_add(stored, uid)) {
                    std::fprintf(stderr, "failed to update OwnerSet at chunk %d\n", chunk_index);
                    return false;
                }
            }

            /* 重复密文被删除。 */
            std::free(chunk->c2);
            chunk->c2 = nullptr;

            ++result->duplicate_chunks;
            entry->chunk_ids[chunk_index] = stored_id;
        }

        pos = group_end;
    }

    return true;
}

/*
 * 服务器处理一次上传：先验证整批签名，再执行批量判重。
 * dedup_time_ms 覆盖两个阶段，其中签名验证时间单独统计。
 */
static bool server_process_upload(
    ServerContext *server,
    Chunk *chunks,
    int chunk_count,
    const UserContext *user,
    const ClientFileView *view,
    ServerFileEntry *entry,
    EvalResult *result
) {
    double begin = now_ms();

    bool ok = verify_batch_signatures(chunks, chunk_count, user, view, result) &&
              batch_dedup_file(&server->store, chunks, chunk_count, user->uid, entry, result);

    result->dedup_time_ms += now_ms() - begin;
    return ok;
}

/* ------------------------------------------------------------------------- */
/* 安全恢复与恢复验证（阶段 5、6）                                            */
/* ------------------------------------------------------------------------- */

/*
 * 服务器侧：校验属主，检索重加密密钥并生成 RecPkg。
 * 保留密文的原始属主与请求者一致时直接返回原密文；否则重加密一次。
 */
static bool server_build_recovery_pkg(
    ServerContext *server,
    const ServerFileEntry *entry,
    int requester_uid,
    RecPkg *pkg
) {
    if (!server || !entry || !pkg) return false;

    std::memset(pkg, 0, sizeof(*pkg));
    pkg->count = entry->count;
    pkg->root[0] = 0;
    std::memcpy(pkg->root, entry->root, HASH_LEN);

    pkg->c1s = (unsigned char *)std::malloc((size_t)entry->count * EC_POINT_LEN);
    pkg->c2s = (const unsigned char **)std::malloc(
        sizeof(unsigned char *) * (size_t)entry->count
    );
    pkg->lens = (size_t *)std::malloc(sizeof(size_t) * (size_t)entry->count);
    if (!pkg->c1s || !pkg->c2s || !pkg->lens) {
        std::fprintf(stderr, "恢复包分配失败\n");
        return false;
    }

    for (int i = 0; i < entry->count; ++i) {
        int id = entry->chunk_ids[i];
        if (id < 0 || id >= server->store.count) {
            std::fprintf(stderr, "无效的块引用 %d\n", i);
            return false;
        }

        const StoredChunk *stored = &server->store.chunks[id];
        if (owner_find(stored, requester_uid) < 0) {
            std::fprintf(
                stderr,
                "用户 %d 对块 %d 无恢复权限\n",
                requester_uid,
                i
            );
            return false;
        }

        unsigned char *c1_slot = pkg->c1s + (size_t)i * EC_POINT_LEN;
        if (stored->original_uid == requester_uid) {
            std::memcpy(c1_slot, stored->c1, EC_POINT_LEN);
        } else {
            const unsigned char *rk = rekey_lookup(
                server,
                stored->original_uid,
                requester_uid
            );
            if (!rk) {
                std::fprintf(stderr, "缺少重加密密钥 %d→%d\n", stored->original_uid, requester_uid);
                return false;
            }
            if (!pre_reencrypt(rk, stored->c1, c1_slot)) {
                std::fprintf(stderr, "重加密失败 at chunk %d\n", i);
                return false;
            }
        }

        pkg->c2s[i] = stored->c2;
        pkg->lens[i] = stored->len;
    }

    return true;
}

static void free_recovery_pkg(RecPkg *pkg) {
    std::free(pkg->c1s);
    std::free(pkg->c2s);
    std::free(pkg->lens);
    pkg->c1s = nullptr;
    pkg->c2s = nullptr;
    pkg->lens = nullptr;
}

/*
 * 用户侧：解密 → 重算块指纹与文件级 Merkle 根 → 用 σ_i 验证 (uid, R'_i)。
 */
static bool user_recover_and_verify(
    const RecPkg *pkg,
    const UserContext *user,
    const ClientFileView *view,
    const char *output_path
) {
    FILE *output = std::fopen(output_path, "wb");
    if (!output) {
        std::fprintf(stderr, "cannot create recovered file: %s\n", output_path);
        return false;
    }

    std::vector<std::array<unsigned char, HASH_LEN>> recovered_fps((size_t)pkg->count);
    bool ok = true;

    for (int i = 0; i < pkg->count && ok; ++i) {
        const unsigned char *c1 = pkg->c1s + (size_t)i * EC_POINT_LEN;
        size_t len = pkg->lens[i];

        unsigned char *plain = (unsigned char *)std::malloc(len);
        if (!plain) fatal("restore buffer allocation failed");

        if (!ec_elgamal_decrypt(
                user->pre_secret,
                PRE_KDF_DOMAIN,
                c1,
                pkg->c2s[i],
                len,
                plain)) {
            std::fprintf(stderr, "PRE 解密失败 at chunk %d\n", i);
            std::free(plain);
            ok = false;
            break;
        }

        block_fp(plain, len, recovered_fps[(size_t)i].data());

        if (std::fwrite(plain, 1, len, output) != len) {
            std::fprintf(stderr, "writing recovered file failed\n");
            ok = false;
        }

        OPENSSL_cleanse(plain, len);
        std::free(plain);
    }

    std::fclose(output);

    if (ok) {
        unsigned char actual_root[HASH_LEN];
        file_root_from_fp_list(recovered_fps, actual_root);

        ok = std::memcmp(actual_root, view->root, HASH_LEN) == 0;
        if (ok) {
            ok = verify_file_statement(user, actual_root, view->file_sig);
        }

        if (!ok) {
            std::fprintf(stderr, "文件级恢复验证失败\n");
        }
    }

    if (!ok) {
        std::remove(output_path);
        return false;
    }

    std::printf("恢复文件已生成并通过验证: %s\n", output_path);
    return true;
}

/* ------------------------------------------------------------------------- */
/* 存储开销统计与输出                                                         */
/* ------------------------------------------------------------------------- */

static size_t estimate_metadata_size(
    const DedupStore *store,
    int file1_chunk_count,
    int file2_chunk_count
) {
    size_t metadata = 0;

    for (int i = 0; i < store->count; ++i) {
        const StoredChunk *stored = &store->chunks[i];

        metadata += HASH_LEN;          /* fp */
        metadata += EC_POINT_LEN;      /* c1 */
        metadata += sizeof(size_t);    /* len */
        metadata += sizeof(int);       /* owner_count */

        metadata += (size_t)stored->owner_count * sizeof(int); /* OwnerSet */
    }

    /* 桶索引中的每个唯一块编号。 */
    metadata += (size_t)store->count * sizeof(int);

    /* 两个文件的有序块引用表。 */
    metadata += (size_t)(file1_chunk_count + file2_chunk_count) * sizeof(int);

    return metadata;
}

static void print_result(const EvalResult *result, size_t chunk_size) {
    double duplicate_ratio = result->total_chunks > 0
        ? (double)result->duplicate_chunks / (double)result->total_chunks
        : 0.0;

    double payload_saving = result->original_size > 0
        ? 1.0 - (double)result->stored_payload_size / (double)result->original_size
        : 0.0;

    size_t total_stored = result->stored_payload_size + result->metadata_size;
    double total_saving = result->original_size > 0
        ? 1.0 - (double)total_stored / (double)result->original_size
        : 0.0;

    std::printf("\n========== 去重实验结果 ==========\n");
    std::printf("分块大小: %zu bytes (%.2f KB)\n", chunk_size, (double)chunk_size / 1024.0);
    std::printf("上传总块数: %d\n", result->total_chunks);
    std::printf("唯一块数量: %d\n", result->unique_chunks);
    std::printf("重复块数量: %d\n", result->duplicate_chunks);
    std::printf("原始总大小: %zu bytes\n", result->original_size);
    std::printf("单副本密文载荷: %zu bytes\n", result->stored_payload_size);
    std::printf("估算元数据大小: %zu bytes\n", result->metadata_size);
    std::printf("估算系统总存储: %zu bytes\n", total_stored);
    std::printf("块重复比例: %.2f%%\n", duplicate_ratio * 100.0);
    std::printf("仅载荷存储节省率: %.2f%%\n", payload_saving * 100.0);
    std::printf("计入元数据后的节省率: %.2f%%\n", total_saving * 100.0);
    std::printf("上传预处理时间(PRE加密+签名): %.3f ms\n", result->upload_time_ms);
    std::printf("批量去重总时间: %.3f ms\n", result->dedup_time_ms);
    std::printf("其中 签名验证时间: %.3f ms\n", result->sigverify_time_ms);
    std::printf("恢复与验证时间: %.3f ms\n", result->restore_time_ms);
    std::printf("==================================\n");
}

/* ------------------------------------------------------------------------- */
/* 主函数                                                                     */
/* ------------------------------------------------------------------------- */

int main(int argc, char *argv[]) {
    char file1[MAX_PATH_LEN] = {0};
    char file2[MAX_PATH_LEN] = {0};
    size_t chunk_kb = 0;

    if (argc >= 4) {
        std::strncpy(file1, argv[1], MAX_PATH_LEN - 1);
        std::strncpy(file2, argv[2], MAX_PATH_LEN - 1);
        chunk_kb = (size_t)std::strtoull(argv[3], nullptr, 10);
    } else {
        std::printf("请输入第一个文件路径: ");
        if (std::scanf("%511s", file1) != 1) return 1;
        std::printf("请输入第二个文件路径: ");
        if (std::scanf("%511s", file2) != 1) return 1;
        std::printf("请输入分块大小（KB），例如 1 / 4 / 8 / 16: ");
        if (std::scanf("%zu", &chunk_kb) != 1) return 1;
    }

    if (chunk_kb == 0 || chunk_kb > SIZE_MAX / 1024) {
        std::fprintf(stderr, "invalid chunk size\n");
        return 1;
    }
    size_t chunk_size = chunk_kb * 1024;

    if (!ec_group_init()) {
        std::fprintf(stderr, "椭圆曲线初始化失败\n");
        return 1;
    }

    /* 阶段 1：Setup。 */
    ServerContext server;
    UserContext user1;
    UserContext user2;
    if (!pke_init(&server) ||
        !init_user(&user1, USER1_ID) ||
        !init_user(&user2, USER2_ID)) {
        std::fprintf(stderr, "系统初始化失败\n");
        return 1;
    }
    store_init(&server.store, 1024);

    /* 用户注册公钥（原型中隐含），并生成、分发重加密密钥。 */
    if (!setup_distribute_rekey(&server, &user1, &user2) ||
        !setup_distribute_rekey(&server, &user2, &user1)) {
        std::fprintf(stderr, "重加密密钥分发失败\n");
        return 1;
    }

    size_t file1_size = 0;
    size_t file2_size = 0;
    unsigned char *file1_data = nullptr;
    unsigned char *file2_data = nullptr;

    EvalResult result;
    std::memset(&result, 0, sizeof(result));

    ServerFileEntry entry1;
    ServerFileEntry entry2;
    std::memset(&entry1, 0, sizeof(entry1));
    std::memset(&entry2, 0, sizeof(entry2));

    ClientFileView view1;
    ClientFileView view2;
    std::memset(&view1, 0, sizeof(view1));
    std::memset(&view2, 0, sizeof(view2));

    Chunk *chunks1 = nullptr;
    Chunk *chunks2 = nullptr;
    int count1 = 0;
    int count2 = 0;

    /* 阶段 2：上传（文件一）。 */
    file1_data = read_file(file1, &file1_size);
    if (!file1_data) return 1;
    std::printf("\n第一个文件: %s\n文件大小: %zu bytes\n", file1, file1_size);

    count1 = split_file_to_chunks(file1_data, file1_size, chunk_size, &user1, &chunks1);
    if (count1 <= 0) {
        std::fprintf(stderr, "file chunking failed\n");
        return 1;
    }
    std::printf("文件一分块数量: %d\n", count1);

    if (!upload_prepare_file(chunks1, count1, &user1, &view1, &result)) {
        std::fprintf(stderr, "file1 upload preparation failed\n");
        return 1;
    }
    free_chunk_data(chunks1, count1);
    OPENSSL_cleanse(file1_data, file1_size);
    std::free(file1_data);
    file1_data = nullptr;

    entry1.uid = user1.uid;
    std::memcpy(entry1.root, view1.root, HASH_LEN);
    entry1.count = count1;
    entry1.chunk_ids = (int *)std::malloc(sizeof(int) * (size_t)count1);
    if (!entry1.chunk_ids) fatal("file entry allocation failed");

    /* 阶段 3、4：签名验证与批量判重（文件一）。 */
    if (!server_process_upload(&server, chunks1, count1, &user1, &view1, &entry1, &result)) {
        std::fprintf(stderr, "file1 batch deduplication failed\n");
        return 1;
    }

    /* 阶段 2：上传（文件二）。 */
    file2_data = read_file(file2, &file2_size);
    if (!file2_data) return 1;
    std::printf("\n第二个文件: %s\n文件大小: %zu bytes\n", file2, file2_size);

    count2 = split_file_to_chunks(file2_data, file2_size, chunk_size, &user2, &chunks2);
    if (count2 <= 0) {
        std::fprintf(stderr, "file chunking failed\n");
        return 1;
    }
    std::printf("文件二分块数量: %d\n", count2);

    if (!upload_prepare_file(chunks2, count2, &user2, &view2, &result)) {
        std::fprintf(stderr, "file2 upload preparation failed\n");
        return 1;
    }
    free_chunk_data(chunks2, count2);
    OPENSSL_cleanse(file2_data, file2_size);
    std::free(file2_data);
    file2_data = nullptr;

    entry2.uid = user2.uid;
    std::memcpy(entry2.root, view2.root, HASH_LEN);
    entry2.count = count2;
    entry2.chunk_ids = (int *)std::malloc(sizeof(int) * (size_t)count2);
    if (!entry2.chunk_ids) fatal("file entry allocation failed");

    result.original_size = file1_size + file2_size;

    if (!server_process_upload(&server, chunks2, count2, &user2, &view2, &entry2, &result)) {
        std::fprintf(stderr, "file2 batch deduplication failed\n");
        return 1;
    }

    for (int i = 0; i < server.store.count; ++i) {
        result.stored_payload_size += server.store.chunks[i].len;
    }
    result.metadata_size = estimate_metadata_size(&server.store, count1, count2);

    /* 阶段 5、6：安全恢复与恢复验证（两个文件）。 */
    double restore_begin = now_ms();
    bool restore_ok = true;

    RecPkg pkg;
    if (!server_build_recovery_pkg(&server, &entry1, user1.uid, &pkg) ||
        !user_recover_and_verify(&pkg, &user1, &view1, "recovered_file1.bin")) {
        restore_ok = false;
    }
    free_recovery_pkg(&pkg);

    if (!server_build_recovery_pkg(&server, &entry2, user2.uid, &pkg) ||
        !user_recover_and_verify(&pkg, &user2, &view2, "recovered_file2.bin")) {
        restore_ok = false;
    }
    free_recovery_pkg(&pkg);

    result.restore_time_ms = now_ms() - restore_begin;

    if (!restore_ok) {
        std::fprintf(stderr, "file recovery or verification failed\n");
    }

    print_result(&result, chunk_size);

    free_chunks(chunks1, count1);
    free_chunks(chunks2, count2);
    std::free(entry1.chunk_ids);
    std::free(entry2.chunk_ids);
    store_free(&server.store);

    OPENSSL_cleanse(&user1, sizeof(user1));
    OPENSSL_cleanse(&user2, sizeof(user2));
    OPENSSL_cleanse(server.pke_secret, sizeof(server.pke_secret));
    OPENSSL_cleanse(server.rekeys, sizeof(server.rekeys));

    ec_group_free();

    return restore_ok ? 0 : 1;
}
