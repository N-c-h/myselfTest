/**
 * @file sha256_pbkdf2.h
 * @brief  SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256（header-only，零依赖）
 *
 * ══════════════════════════════════════════════════════════════════════
 * 这个文件是干什么的
 * ══════════════════════════════════════════════════════════════════════
 * 密码不能明文存，也不能简单哈希一下存。这个文件提供三样东西：
 *
 *   sha256()        标准哈希，把任意长度的输入压成 32 字节
 *   hmacSha256()    带密钥的哈希，用来做「消息认证」
 *   pbkdf2()        ★ 密码存储的正确做法：故意算得很慢
 *
 * ══════════════════════════════════════════════════════════════════════
 * 面试会问的三个问题，答案都在下面
 * ══════════════════════════════════════════════════════════════════════
 *
 * Q1: 为什么密码不能直接存 MD5 / SHA-256？
 * A:  因为它们**太快了**。一块普通显卡每秒能算几十亿次 SHA-256，
 *     拿一个预先算好的「常见密码 → 哈希」大表（彩虹表）去撞，
 *     弱密码几乎瞬间就被还原。哈希算法的「快」在这里是缺点。
 *
 * Q2: 那 PBKDF2 做对了什么？
 * A:  两件事：
 *     ① 加盐（salt）—— 每个用户一个随机盐，就算两个人密码一样，
 *        存出来的哈希也完全不同。这让彩虹表彻底失效
 *        （攻击者必须为每一个盐单独算一张表）。
 *     ② 迭代（iteration）—— 把哈希过程重复上万次。
 *        攻击者的成本被放大了同样倍数，而正常用户登录
 *        只多等几十毫秒。这就是所谓的「慢哈希」。
 *
 * Q3: 既然要慢，为什么不用 bcrypt / scrypt / Argon2？
 * A:  应该用。它们比 PBKDF2 更好，因为 PBKDF2 只吃 CPU，
 *     而 bcrypt/Argon2 还能吃内存，能进一步抬高显卡破解的成本。
 *     选 PBKDF2 的理由是：它足够好、标准明确、实现简单，
 *     而且被 NIST 和 OWASP 认可。真实项目里我会直接上 Argon2id。
 *     —— 「我知道更好的方案是什么，也清楚我为什么选了这个」
 *        比「我用了个最潮的库」更能说明问题。
 *
 * ══════════════════════════════════════════════════════════════════════
 * 关于「不要自己实现密码学」
 * ══════════════════════════════════════════════════════════════════════
 * 这条铁律说的是**不要自己发明算法**，不是「不要实现标准算法」。
 * SHA-256 的规范是公开的、每个比特都确定，照着实现没有「发明」的空间。
 *
 * 但生产环境请直接用 OpenSSL：
 *     PKCS5_PBKDF2_HMAC(pwd, len, salt, slen, iter, EVP_sha256(), dkLen, out);
 * 一行搞定，而且经过了几十年的攻击检验。这里自己写一遍，
 * 一是为了让项目零依赖，二是为了让你真的知道那行函数内部在干什么。
 */

#ifndef MINI_AUTH_SHA256_PBKDF2_H
#define MINI_AUTH_SHA256_PBKDF2_H

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace minicrypto
{

/* ══════════════════════════════════════════════════════════════════════
 * 第一部分：SHA-256
 *
 * 它属于「Merkle–Damgård 结构」的哈希函数，处理流程是：
 *     任意长度的输入 → 填充到 64 字节的整数倍 → 分块
 *     每块经过 64 轮混淆，滚动更新 8 个 32 位状态变量
 *     最后 8 个变量拼起来就是 256 位的摘要
 * ══════════════════════════════════════════════════════════════════════ */

namespace detail
{

// 循环右移。SHA-256 全程只有加法、异或、与、非、循环移位这几种运算
inline uint32_t rotr(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

/*
 * 64 个轮常量，取自「前 64 个质数的立方根的小数部分前 32 位」。
 * 这些数字没有魔数含义，就是标准规定的。不要改动。
 */
const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

// SHA-256 的流式实现：可以分多次 update()，最后 final() 一次拿到结果
class Sha256
{
public:
    Sha256()
    {
        reset();
    }

    void reset()
    {
        // 8 个初始状态，取自「前 8 个质数的平方根的小数部分前 32 位」
        h_[0] = 0x6a09e667u; h_[1] = 0xbb67ae85u;
        h_[2] = 0x3c6ef372u; h_[3] = 0xa54ff53au;
        h_[4] = 0x510e527fu; h_[5] = 0x9b05688cu;
        h_[6] = 0x1f83d9abu; h_[7] = 0x5be0cd19u;
        buflen_ = 0;
        total_  = 0;
    }

    void update(const uint8_t* data, size_t len)
    {
        total_ += len;
        while (len > 0)
        {
            // 先把当前块攒满 64 字节
            size_t n = sizeof(buf_) - buflen_;
            if (n > len)
            {
                n = len;
            }
            std::memcpy(buf_ + buflen_, data, n);
            buflen_ += n;
            data    += n;
            len     -= n;

            if (buflen_ == sizeof(buf_))
            {
                transform(buf_);
                buflen_ = 0;
            }
        }
    }

    void final(uint8_t out[32])
    {
        /*
         * 填充规则（Merkle–Damgård 的标准做法）：
         *   1. 先补一个 0x80
         *   2. 再补若干个 0，直到长度 ≡ 56 (mod 64)
         *   3. 最后 8 字节放「原始消息的比特数」，大端
         * 这样做的目的是把长度也保护进去 —— 否则攻击者可以把
         * 两条不同的消息凑成同样的填充结果（长度扩展攻击）。
         * HMAC 的存在就是为了彻底堵住长度扩展攻击。
         */
        const uint64_t bitLen = total_ * 8;

        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (buflen_ != 56)
        {
            update(&zero, 1);
        }

        uint8_t lenBuf[8];
        for (int i = 0; i < 8; ++i)
        {
            lenBuf[i] = static_cast<uint8_t>(bitLen >> (56 - i * 8));
        }
        update(lenBuf, 8);

        for (int i = 0; i < 8; ++i)
        {
            out[i * 4 + 0] = static_cast<uint8_t>(h_[i] >> 24);
            out[i * 4 + 1] = static_cast<uint8_t>(h_[i] >> 16);
            out[i * 4 + 2] = static_cast<uint8_t>(h_[i] >> 8);
            out[i * 4 + 3] = static_cast<uint8_t>(h_[i]);
        }
    }

private:
    // 把 64 字节的块揉进 8 个状态变量里。这是 SHA-256 唯一真正干活的地方
    void transform(const uint8_t block[64])
    {
        uint32_t w[64];

        // ① 把 64 字节按大端读成 16 个 32 位字
        for (int i = 0; i < 16; ++i)
        {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24)
                 | (static_cast<uint32_t>(block[i * 4 + 1]) << 16)
                 | (static_cast<uint32_t>(block[i * 4 + 2]) << 8)
                 |  static_cast<uint32_t>(block[i * 4 + 3]);
        }
        // ② 消息扩展：把 16 个字膨胀到 64 个
        for (int i = 16; i < 64; ++i)
        {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];

        // ③ 64 轮混淆
        for (int i = 0; i < 64; ++i)
        {
            const uint32_t S1  = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch  = (e & f) ^ (~e & g);
            const uint32_t t1  = h + S1 + ch + K[i] + w[i];

            const uint32_t S0  = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2  = S0 + maj;

            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }

        // ④ 累加回状态变量（注意是「加」，不是赋值）
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }

    uint32_t h_[8];
    uint8_t  buf_[64];
    size_t   buflen_;
    uint64_t total_;   // 累计吃进去的字节数，最后要写进填充里
};

}  // namespace detail

// 一次性算完的便捷接口
inline std::vector<uint8_t> sha256(const uint8_t* data, size_t len)
{
    detail::Sha256 s;
    s.update(data, len);
    std::vector<uint8_t> out(32);
    s.final(out.data());
    return out;
}

inline std::string toHex(const std::vector<uint8_t>& bytes)
{
    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes)
    {
        out.push_back(HEX[b >> 4]);
        out.push_back(HEX[b & 0x0F]);
    }
    return out;
}

inline std::string sha256Hex(const std::string& input)
{
    return toHex(sha256(reinterpret_cast<const uint8_t*>(input.data()), input.size()));
}

/* ══════════════════════════════════════════════════════════════════════
 * 第二部分：HMAC-SHA256
 *
 * Q: 为什么不直接用 sha256(key + message)？
 * A: 因为 SHA-256 是 Merkle–Damgård 结构，存在「长度扩展攻击」：
 *    攻击者知道 sha256(key + m1) 之后，不需要知道 key，
 *    就能算出 sha256(key + m1 + 填充 + m2) 的值。
 *
 *    HMAC 用两层哈希把这个攻击堵死了：
 *        HMAC(K, m) = SHA256( (K ⊕ opad) || SHA256( (K ⊕ ipad) || m ) )
 *    内层和外层用不同的填充常量（0x36 / 0x5c），攻击者没法接上去。
 * ══════════════════════════════════════════════════════════════════════ */

inline std::vector<uint8_t> hmacSha256(const std::vector<uint8_t>& key,
                                       const uint8_t* data, size_t len)
{
    const size_t BLOCK = 64;   // SHA-256 的分块大小

    // 密钥比块还长的话，先哈希一次压到 32 字节
    std::vector<uint8_t> k = key;
    if (k.size() > BLOCK)
    {
        k = sha256(k.data(), k.size());
    }
    k.resize(BLOCK, 0);        // 不够长就右补零

    std::vector<uint8_t> ipad(BLOCK), opad(BLOCK);
    for (size_t i = 0; i < BLOCK; ++i)
    {
        ipad[i] = static_cast<uint8_t>(k[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(k[i] ^ 0x5c);
    }

    uint8_t inner[32];
    {
        detail::Sha256 s;
        s.update(ipad.data(), BLOCK);
        s.update(data, len);
        s.final(inner);
    }

    uint8_t out[32];
    {
        detail::Sha256 s;
        s.update(opad.data(), BLOCK);
        s.update(inner, sizeof(inner));
        s.final(out);
    }

    return std::vector<uint8_t>(out, out + sizeof(out));
}

/* ══════════════════════════════════════════════════════════════════════
 * 第三部分：PBKDF2-HMAC-SHA256
 *
 * 标准定义（RFC 8018）：
 *     DK = T_1 || T_2 || ... || T_n            （拼够 dkLen 字节为止）
 *     T_i = U_1 ⊕ U_2 ⊕ ... ⊕ U_iterations
 *     U_1 = HMAC(P, S || INT_32_BE(i))
 *     U_j = HMAC(P, U_{j-1})
 *
 * 直觉理解：
 *   - 「加盐」体现在 S 里，每个用户的 S 不同
 *   - 「迭代」体现在那个累加了几万次的异或链上。
 *     每一次都要重新算一遍 HMAC，所以时间成本是线性的。
 *     攻击者要暴力破解，就得为每个候选密码付出同样的代价。
 *   - 最后那个异或（⊕）保证任何一轮的结果都影响最终输出，
 *     不会因为「只算最后一轮」而被绕过。
 * ══════════════════════════════════════════════════════════════════════ */

inline std::vector<uint8_t> pbkdf2Sha256(const std::vector<uint8_t>& password,
                                         const std::vector<uint8_t>& salt,
                                         uint32_t iterations,
                                         size_t   dkLen)
{
    std::vector<uint8_t> dk;
    dk.reserve(dkLen + 32);

    uint32_t blockIndex = 1;
    while (dk.size() < dkLen)
    {
        // U_1 = HMAC(password, salt || INT_32_BE(blockIndex))
        std::vector<uint8_t> input = salt;
        input.push_back(static_cast<uint8_t>(blockIndex >> 24));
        input.push_back(static_cast<uint8_t>(blockIndex >> 16));
        input.push_back(static_cast<uint8_t>(blockIndex >> 8));
        input.push_back(static_cast<uint8_t>(blockIndex));

        std::vector<uint8_t> u = hmacSha256(password, input.data(), input.size());
        std::vector<uint8_t> t = u;

        // U_2 .. U_iterations，边算边异或累加
        for (uint32_t j = 1; j < iterations; ++j)
        {
            u = hmacSha256(password, u.data(), u.size());
            for (size_t k = 0; k < t.size(); ++k)
            {
                t[k] = static_cast<uint8_t>(t[k] ^ u[k]);
            }
        }

        dk.insert(dk.end(), t.begin(), t.end());
        ++blockIndex;
    }

    dk.resize(dkLen);
    return dk;
}

inline std::string pbkdf2Sha256Hex(const std::string& password,
                                   const std::string& salt,
                                   uint32_t iterations,
                                   size_t   dkLen = 32)
{
    std::vector<uint8_t> p(password.begin(), password.end());
    std::vector<uint8_t> s(salt.begin(), salt.end());
    return toHex(pbkdf2Sha256(p, s, iterations, dkLen));
}

/* ══════════════════════════════════════════════════════════════════════
 * 第四部分：自检
 *
 * 密码学实现最容易出的问题不是编译错误，而是「算出结果了，
 * 但结果不对」—— 这种 bug 不会报错，只会让所有人的密码都验证失败。
 * 所以必须有测试向量。
 *
 * 下面这些向量来自公开的标准测试集，不是我自己算的 ——
 * 用自己算的结果去验证自己的实现，等于没验证。
 *
 *   SHA-256 向量       NIST FIPS 180-4 / RFC 6234 附录里的经典例子
 *   PBKDF2 向量        RFC 7914 §11（PBKDF2-HMAC-SHA256，与
 *                      RFC 6070 的 SHA-1 版是同一套官方用例的换算法版本）
 *
 *   ⚠️ 注意别记错：RFC 6070 是 PBKDF2-HMAC-**SHA1** 的测试向量，
 *      不是 SHA-256 的。面试里把这两个说混了会显得没真看过。
 *      两组向量的 (密码, 盐, 迭代次数) 完全一样，只有摘要不同 ——
 *      正因为如此，它们特别适合拿来验证「HMAC 里的哈希函数有没有接对」。
 * ══════════════════════════════════════════════════════════════════════ */

namespace test
{

inline int runAll()
{
    int failed = 0;

    struct ShaCase { const char* name; const char* in; const char* expect; };
    const ShaCase cases[] = {
        { "空串", "",
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc", "abc",
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "56字节", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
    };

    for (const ShaCase& c : cases)
    {
        std::string got = sha256Hex(c.in);
        bool ok = (got == c.expect);
        if (!ok)
        {
            ++failed;
        }
        std::printf("  SHA-256(%-8s) %s\n", c.name, ok ? "OK" : "FAIL");
        if (!ok)
        {
            std::printf("      期望 %s\n      实际 %s\n", c.expect, got.c_str());
        }
    }

    /*
     * 100 万个 'a'。这条最能暴露 bug —— 它要走 15625 次分块，
     * 流式 update 的边界处理只要错一点就会露馅。
     * 单独测它，是因为前面三条都太短，压根到不了多块的路径。
     */
    {
        std::string big(1000000, 'a');
        const char* expect =
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        std::string got = sha256Hex(big);
        bool ok = (got == expect);
        if (!ok)
        {
            ++failed;
        }
        std::printf("  SHA-256(100万个a) %s\n", ok ? "OK" : "FAIL");
        if (!ok)
        {
            std::printf("      期望 %s\n      实际 %s\n", expect, got.c_str());
        }
    }

    /*
     * ── HMAC 单独测 ────────────────────────────────────────────────
     *
     * PBKDF2 是架在 HMAC 上面的，如果 HMAC 错了，PBKDF2 必然也错，
     * 但反过来不成立 —— PBKDF2 对不上时你分不清是 HMAC 错了还是
     * 迭代/异或的逻辑错了。所以把 HMAC 拎出来单独验。
     *
     * 用例来自 RFC 4231（HMAC-SHA256 的官方测试向量）。
     */
    {
        // 用例 1：key = 0x0b × 20，data = "Hi There"
        // 测的是「key 比分组长度(64 字节)短 → 补零」这条路径
        std::vector<uint8_t> key1(20, 0x0b);
        std::string data1 = "Hi There";
        std::string got1 = toHex(hmacSha256(key1,
                           reinterpret_cast<const uint8_t*>(data1.data()),
                           data1.size()));
        const char* expect1 =
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        bool ok1 = (got1 == expect1);
        if (!ok1) { ++failed; }
        std::printf("  HMAC(RFC4231 #1 短key) %s\n", ok1 ? "OK" : "FAIL");
        if (!ok1)
        {
            std::printf("      期望 %s\n      实际 %s\n", expect1, got1.c_str());
        }

        // 用例 6：key = 0xaa × 131 字节，比分组长度还长
        // 测的是「key 超过分组长度 → 先哈希一次再用」这条路径。
        // 这条最容易写漏，漏了的话行为和正确实现完全一致地「看起来正常」，
        // 只有在 key 很长时才会静默出错。
        std::vector<uint8_t> key6(131, 0xaa);
        std::string data6 = "Test Using Larger Than Block-Size Key - Hash Key First";
        std::string got6 = toHex(hmacSha256(key6,
                           reinterpret_cast<const uint8_t*>(data6.data()),
                           data6.size()));
        const char* expect6 =
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";
        bool ok6 = (got6 == expect6);
        if (!ok6) { ++failed; }
        std::printf("  HMAC(RFC4231 #6 长key) %s\n", ok6 ? "OK" : "FAIL");
        if (!ok6)
        {
            std::printf("      期望 %s\n      实际 %s\n", expect6, got6.c_str());
        }
    }

    // PBKDF2-HMAC-SHA256 标准测试向量（RFC 7914 §11）
    struct PbkCase { const char* pwd; const char* salt; uint32_t iter; const char* expect; };
    const PbkCase pbk[] = {
        { "password", "salt", 1,
          "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" },
        { "password", "salt", 2,
          "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" },
        { "password", "salt", 4096,
          "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a" },
    };

    for (const PbkCase& c : pbk)
    {
        std::string got = pbkdf2Sha256Hex(c.pwd, c.salt, c.iter);
        bool ok = (got == c.expect);
        if (!ok)
        {
            ++failed;
        }
        std::printf("  PBKDF2(iter=%-5u) %s\n", c.iter, ok ? "OK" : "FAIL");
        if (!ok)
        {
            std::printf("      期望 %s\n      实际 %s\n", c.expect, got.c_str());
        }
    }

    return failed;
}

}  // namespace test

}  // namespace minicrypto

#endif  // MINI_AUTH_SHA256_PBKDF2_H
