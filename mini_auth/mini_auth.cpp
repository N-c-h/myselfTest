/**
 * @file    mini_auth.cpp
 * @brief   一个轻量的用户认证服务（单文件，零第三方依赖）
 *
 * ══════════════════════════════════════════════════════════════════════
 * 这是什么
 * ══════════════════════════════════════════════════════════════════════
 * 一个独立运行的 HTTP 服务，只做三件事：
 *
 *   POST /register   注册一个账号
 *   POST /login      用账号密码换一个 token
 *   GET  /whoami     拿 token 换「我是谁」
 *
 * 它**不依赖任何第三方库**：
 *
 *   不用数据库   → 用户存在内存的 std::map 里
 *   不用 Redis   → token 也存在 map 里
 *   不用 Web 框架 → HTTP 请求自己解析
 *   不用 OpenSSL → SHA-256 / HMAC / PBKDF2 自己实现
 *
 * 整个项目只有两个文件：
 *
 *   mini_auth.cpp       主程序（HTTP 层 + 业务逻辑）
 *   sha256_pbkdf2.h     手写的 SHA-256 / HMAC / PBKDF2
 *
 * 编译运行一行就够：
 *
 *   g++ -std=c++17 -O2 -o mini_auth mini_auth.cpp && ./mini_auth
 *
 * ══════════════════════════════════════════════════════════════════════
 * 为什么做这个
 * ══════════════════════════════════════════════════════════════════════
 * 一句话：想把「用户认证」这件事从头到尾自己实现一遍。
 *
 * 平时写业务，这些事都是框架和库在做 —— 密码交给 bcrypt 库、
 * 会话交给 Redis、HTTP 交给 Web 框架。用起来很方便，但看不见里面。
 * 所以这个项目刻意一个库都不用，把每一层都自己写一遍：
 *
 *   TCP socket → HTTP 报文解析 → JSON 解析 → 输入校验
 *   → 密码哈希 → token 签发与校验
 *
 * 写完之后的收获是：这三件事不再是「调个函数」，而是能讲清楚
 * 每一步在干什么、为什么这么干、以及不这么干会出什么问题。
 *
 * （生产环境当然不该自己写密码学 —— 应该用 OpenSSL 或 libsodium。
 *   自己实现是为了搞懂原理，这一点在 sha256_pbkdf2.h 里也写了。）
 *
 * ══════════════════════════════════════════════════════════════════════
 * 五个设计决定
 * ══════════════════════════════════════════════════════════════════════
 * 下面每一条都是「为什么这么设计」，不是「改了什么」。
 *
 * ① 密码用 PBKDF2-HMAC-SHA256 加盐存，迭代 10000 轮
 *    为什么不用 MD5/SHA-256：它们设计目标就是**快**。一张消费级
 *    显卡每秒能算几百亿次 MD5，而用户密码通常是「人名+生日+几位数字」，
 *    拿字典一撞就出来。PBKDF2 把「猜一次」的成本强行拉高到
 *    10000 轮 HMAC-SHA256，攻击者慢 4~5 个数量级，而正常用户
 *    登录只慢几十毫秒 —— 这个代价换得很值。
 *    → 见 §2.5 密码哈希
 *
 * ② 每个用户一个独立的随机盐，盐明文和哈希存在一起
 *    盐防的是「彩虹表」和「两个用户密码相同→哈希也相同」这两类
 *    批量攻击，而不是防拖库。所以盐**不需要保密**，但必须**每人不同**。
 *    → 见 hashPassword()
 *
 * ③ 哈希串写成 pbkdf2_sha256$轮数$盐$摘要 这种自描述格式
 *    算法名和迭代次数都写在串里，验证时从串里读，而不是读代码里的常量。
 *    这样以后想把轮数从 10000 提到 60000，老用户的哈希照常能用，
 *    用户不用改密码，也不用写数据迁移脚本。
 *    → 见 verifyPassword() 和 login() 里的惰性升级
 *
 * ④ 登录失败时，「用户不存在」和「密码错误」返回完全一样的结果
 *    如果区分开，攻击者拿一份用户名列表挨个试，就能把「哪些账号
 *    真实存在」全部枚举出来。所以对外只回一个笼统的失败，
 *    日志里才可以写清楚（日志是给运维看的，不对外）。
 *    → 见 login()
 *
 * ⑤ 用户名只允许字母、数字、下划线
 *    用户名最终要进入查询语句。与其在拼接时想着「这里该不该转义」，
 *    不如从输入这一层就限死取值范围 —— 白名单比黑名单可靠得多。
 *    → 见 isSafeUserName()
 *
 * ══════════════════════════════════════════════════════════════════════
 * 编译运行
 * ══════════════════════════════════════════════════════════════════════
 * 两个文件放在同一个目录：mini_auth.cpp + sha256_pbkdf2.h
 *
 *   g++ -std=c++17 -O2 -Wall -o mini_auth mini_auth.cpp
 *   ./mini_auth --selftest   验证手写的 SHA-256 / PBKDF2 实现是否正确
 *   ./mini_auth              默认监听 9000
 *   ./mini_auth 9001         也可以指定端口
 *
 * 为什么要加 -O2：PBKDF2 是纯计算，不开优化会慢好几倍。
 *
 * 接口测试（另开一个终端）：
 *
 *   # 注册
 *   curl -s -X POST http://127.0.0.1:9000/register \
 *     -H 'Content-Type: application/json' \
 *     -d '{"userName":"bob","nickName":"小明","firstPwd":"5f4dcc3b5aa765d61d8327deb882cf99"}'
 *
 *   # 登录
 *   curl -s -X POST http://127.0.0.1:9000/login \
 *     -H 'Content-Type: application/json' \
 *     -d '{"user":"bob","pwd":"5f4dcc3b5aa765d61d8327deb882cf99"}'
 *
 *   # 用拿到的 token 查身份（把 <token> 换成上一步返回的值）
 *   curl -s 'http://127.0.0.1:9000/whoami?user=bob&token=<token>'
 */

#include <string>
#include <map>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <ctime>
#include <random>

#include <unistd.h>          // read / write / close
#include <sys/socket.h>      // socket / bind / listen / accept / recv / send
#include <netinet/in.h>      // sockaddr_in
#include <arpa/inet.h>       // htons / htonl

#include "sha256_pbkdf2.h"   // SHA-256 / HMAC / PBKDF2（header-only，同目录）

/* ══════════════════════════════════════════════════════════════════════
 * 0. 全局常量
 *    真实项目里这些是从 conf/cfg.json 读出来的（common/cfg.c）。
 *    这里写死，因为本文件要教的是流程，不是配置管理。
 * ══════════════════════════════════════════════════════════════════════ */

static const int    DEFAULT_PORT   = 9000;
static const size_t MAX_BODY_LEN   = 8 * 1024;   // 请求体上限，见 readRequest()
static const size_t MAX_USER_LEN   = 32;         // user_info.user_name varchar(32)
static const size_t MAX_NICK_LEN   = 32;         // user_info.nick_name varchar(32)
static const size_t MD5_HEX_LEN    = 32;         // 前端传上来的是 MD5(明文)
/*
 * 盐的长度（字节）。16 字节 → 32 位 hex。
 *
 * 原项目用的是 8 字节（16 位 hex），那个长度放在今天的机器上偏短了：
 * 盐要防的是「用一张预先算好的表批量撞库」，表的大小随盐的比特数指数增长。
 * OWASP 的建议是至少 16 字节，这里按建议取。
 *
 * 盐**不需要保密**，就明文存在哈希串里 —— 它防的是彩虹表和
 * 「两个用户密码一样就哈希一样」这类批量攻击，不是防拖库。
 */
static const size_t SALT_BYTES     = 16;

/*
 * PBKDF2 的迭代次数。
 *
 * 这个数字是「安全」和「体验」之间的一个旋钮：
 *   调大 → 攻击者暴力破解更慢，但用户登录也更慢
 *   调小 → 用户登录快，但破解也快
 *
 * 取值的依据是「让一次哈希耗时约 50~100 毫秒」—— 用户感觉不到，
 * 但攻击者要把字典里的每个候选密码都付出同样代价。
 * 硬件每年都在变快，所以这个数字要定期往上调（这正是把迭代次数
 * 存进哈希串里的意义：老用户可以在登录时逐个升级）。
 *
 * OWASP 目前对 PBKDF2-HMAC-SHA256 的建议是 600000 次。这里取 10000
 * 是因为本实现是纯 C++ 手写的，没有 OpenSSL 那套汇编优化，
 * 60 万次要跑上好几秒，做演示太慢了。
 *
 * 生产环境请用 OpenSSL（或 libsodium）的实现，并把次数调到 60 万以上。
 * 注意调大次数不需要改任何代码逻辑 —— 只需要改这一个常量，
 * 老用户在下次登录时会自动升级（见 login() 里的惰性升级）。
 */
static const uint32_t PBKDF2_ITERATIONS = 10000;

/*
 * token 有效期（秒），24 小时。
 * 真实项目里这个值传给 Redis 的 EXPIRE，这里是手工判过期。
 */
static const std::time_t TOKEN_TTL_SEC = 86400;

/*
 * 返回给前端的 code。
 * 数值必须和 include/util_cgi.h 里那套 HTTP_RESP_* 一模一样 ——
 * 前端 picture_bed/src/services/auth.js 认的就是这几个数字。
 *
 * 注意 enum class 的 ": int" 指定的是「底层类型」，
 * 和表示作用域的 "::"（比如 RespCode::Ok）是两回事。
 */
enum class RespCode : int
{
    Ok        = 0,   // HTTP_RESP_OK
    Fail      = 1,   // HTTP_RESP_FAIL
    UserExist = 2,   // HTTP_RESP_USER_EXIST
    TokenErr  = 4,   // HTTP_RESP_TOKEN_ERR
    NickExist = 6,   // HTTP_RESP_NICK_EXIST
};

/* ══════════════════════════════════════════════════════════════════════
 * 1. 日志
 *    对应真实项目的 LOG(模块, 进程, fmt, ...) 宏。
 *    日志是你理解一个程序最重要工具：它把「静态的代码」变成
 *    「动态的执行轨迹」，人脑对轨迹的记忆力远强于对文本。
 * ══════════════════════════════════════════════════════════════════════ */

static void logLine(const std::string& msg)
{
    std::time_t t = std::time(nullptr);
    std::tm tmBuf{};
    // localtime() 返回指向静态缓冲区的指针，多线程会互相覆盖；
    // localtime_r 是自己传缓冲区，可重入。
    localtime_r(&t, &tmBuf);

    char ts[16] = {0};
    std::strftime(ts, sizeof(ts), "%H:%M:%S", &tmBuf);

    /*
     * 这里可以直接用 std::printf。
     *
     * 真实项目里绝对不行 —— 那边 include 了 fcgi_stdio.h，它把 printf
     * 宏定义成了 FCGI_printf，一旦写成 std::printf 就会绕过 FastCGI 的流，
     * 直接写到进程真正的标准输出上，静默失效。
     * 本文件没有 FastCGI，所以 std::printf 就是普通的 printf。
     */
    std::printf("[%s] %s\n", ts, msg.c_str());
}

/* ══════════════════════════════════════════════════════════════════════
 * 2. 随机数
 * ══════════════════════════════════════════════════════════════════════ */

/*
 * 生成 nbytes 字节的随机数，返回 hex 字符串（长度 2*nbytes）。
 *
 * ★ 这里对应我在 login_cgi.cpp 里做的一处安全修复。
 *   原代码是 srand((unsigned int)time(NULL)) 之后取 4 个 rand()%1000，
 *   大约只有 40 bit 熵，而且种子只有「秒」级分辨率 ——
 *   攻击者只要知道你大概在哪个时刻登录，就能把 token 重算出来。
 *
 *   std::random_device 在 Linux 上背后就是 /dev/urandom，是密码学安全的。
 *   真实项目里我用的是 getrandom() 系统调用，效果一样。
 */
static std::string randomHex(size_t nbytes)
{
    std::random_device rd;
    std::uniform_int_distribution<int> dist(0, 255);

    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(nbytes * 2);
    for (size_t i = 0; i < nbytes; ++i)
    {
        unsigned char b = static_cast<unsigned char>(dist(rd));
        out.push_back(HEX[b >> 4]);    // 高 4 位
        out.push_back(HEX[b & 0x0F]);  // 低 4 位
    }
    return out;
}

/* ══════════════════════════════════════════════════════════════════════
 * 2.5 密码哈希
 *
 *    ★ 整个模块的心脏，说到底就两句话：
 *         注册：库里存的 = PBKDF2(明文密码, 随机盐, 10000 次迭代)
 *         登录：把用户输入的密码按同样方式再算一遍，比对结果
 *
 *    ── 存储格式 ──────────────────────────────────────────────────
 *          pbkdf2_sha256$10000$<盐的hex>$<摘要的hex>
 *          └───算法────┘ └迭代┘ └─盐─┘  └──摘要──┘
 *
 *    为什么把算法、迭代次数、盐全塞进同一个字符串，而不是分成几列存？
 *
 *    因为这样以后要升级算法时**可以对老用户逐个升级**：登录时发现某个
 *    用户的哈希串前缀不是当前版本的，就用新参数重算一遍存回去。
 *    用户完全无感，也不用写数据迁移脚本。Django、Passlib 都是这个格式。
 *
 *    （这正好是原项目可以改进的地方：它把 salt 单独存一列，算法和迭代
 *      次数写死在代码里，想升级就得改表结构 + 全量刷一遍数据。）
 *
 *    具体的密码学原理见 sha256_pbkdf2.h 的文件头注释。
 * ══════════════════════════════════════════════════════════════════════ */

// 当前使用的算法标识。改这个字符串就等于宣告「以后新密码用新算法」
static const char* PWD_ALGO = "pbkdf2_sha256";

// 生成可以入库的密码哈希串
static std::string hashPassword(const std::string& password)
{
    std::string salt   = randomHex(SALT_BYTES);
    std::string digest = minicrypto::pbkdf2Sha256Hex(password, salt, PBKDF2_ITERATIONS);

    return std::string(PWD_ALGO) + "$"
         + std::to_string(PBKDF2_ITERATIONS) + "$"
         + salt + "$" + digest;
}

/*
 * 恒定时间比较 —— 防时序攻击（timing attack）。
 *
 * 普通的 `a == b` 一旦发现某个字节不同就立刻返回 false，
 * 于是「比较花了多久」就泄露了「前几个字节猜对了」。
 * 理论上攻击者可以据此逐字节试探出正确的值。
 *
 * 这个版本不管内容如何，永远把所有字节都比一遍，
 * 耗时只跟长度有关，跟内容无关。
 *
 * 实践中通过网络测量时序，噪声极大，靠这个攻击成功非常难。
 * 但这是密码学库的标准做法，写出来也表明你知道这回事。
 */
static bool constantTimeEquals(const std::string& a, const std::string& b)
{
    if (a.size() != b.size())
    {
        return false;
    }
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i)
    {
        diff = static_cast<unsigned char>(
                   diff | (static_cast<unsigned char>(a[i]) ^
                           static_cast<unsigned char>(b[i])));
    }
    return diff == 0;
}

/*
 * 校验密码。
 *
 * 注意这里**不是解密** —— 哈希是不可逆的，根本没有「解密」这回事。
 * 做法是拿用户输入的密码，用存下来的盐和迭代次数重新算一遍，看是否一致。
 */
static bool verifyPassword(const std::string& password, const std::string& stored)
{
    // 按 '$' 切成 4 段：算法 / 迭代次数 / 盐 / 摘要
    std::vector<std::string> parts;
    size_t start = 0;
    while (true)
    {
        size_t pos = stored.find('$', start);
        if (pos == std::string::npos)
        {
            parts.push_back(stored.substr(start));
            break;
        }
        parts.push_back(stored.substr(start, pos - start));
        start = pos + 1;
    }

    if (parts.size() != 4 || parts[0] != PWD_ALGO)
    {
        logLine("verifyPassword: unsupported hash format");
        return false;
    }

    const uint32_t iterations =
        static_cast<uint32_t>(std::strtoul(parts[1].c_str(), nullptr, 10));
    if (iterations == 0)
    {
        return false;
    }

    /*
     * ★ 关键：用**存下来的**迭代次数和盐来算，而不是用当前的常量。
     *   否则老用户的哈希是 5000 次算出来的，你拿 10000 次去比，
     *   永远对不上 —— 这是密码哈希升级时最容易踩的坑。
     */
    const std::string expect = minicrypto::pbkdf2Sha256Hex(password, parts[2], iterations);

    return constantTimeEquals(expect, parts[3]);
}

// 存的哈希是不是当前算法/参数算的？不是就说明该升级了
static bool passwordHashNeedsUpgrade(const std::string& stored)
{
    const std::string prefix = std::string(PWD_ALGO) + "$"
                             + std::to_string(PBKDF2_ITERATIONS) + "$";
    return stored.compare(0, prefix.size(), prefix) != 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * 3. 迷你 JSON
 *    真实项目用 cJSON 库（common/cJSON.c，几千行）。这里 25 行代替它，
 *    是为了让你看清「从 JSON 里取一个字段」这件事本身有多简单。
 * ══════════════════════════════════════════════════════════════════════ */

/*
 * 从 {"key":"value", ...} 里取出 key 对应的字符串值。
 *
 * 取不到、或者值不是字符串（比如 {"userName":123}），一律返回空串。
 *
 * ★ 这里对应我在 reg_cgi.cpp 里修的一个段错误：
 *   原代码只判断了 cJSON_GetObjectItem 返回 NULL（字段不存在），
 *   没判断 item->valuestring 也是 NULL（字段存在但不是字符串）。
 *   发一句 {"userName": 123} 就能让 strcpy(user, NULL) 把服务打成段错误 ——
 *   无需任何凭据的拒绝服务。
 *   这个函数把「字段不存在」和「值不是字符串」两种情况都归成空串，
 *   调用方只要判空串就行，不会漏。
 *
 * 注意：这里不处理 \" 转义和嵌套结构，够用就行。
 */
static std::string jsonGet(const std::string& body, const std::string& key)
{
    std::string pat = "\"" + key + "\"";
    size_t p = body.find(pat);
    if (p == std::string::npos) return std::string();

    p = body.find(':', p + pat.size());
    if (p == std::string::npos) return std::string();

    p = body.find('"', p);
    if (p == std::string::npos) return std::string();   // 值不是字符串

    size_t end = body.find('"', p + 1);
    if (end == std::string::npos) return std::string();

    return body.substr(p + 1, end - p - 1);
}

/* ══════════════════════════════════════════════════════════════════════
 * 4. 输入校验
 * ══════════════════════════════════════════════════════════════════════ */

/*
 * 数一个 UTF-8 字符串有多少个「字符」（不是字节）。
 *
 * 为什么要这个：MySQL 的 varchar(32) 数的是字符数，而
 * std::string::size() 数的是字节数 —— 一个汉字在 UTF-8 里占 3 字节。
 * 「梅西梅西…」11 个汉字，size() 已经是 33 了，拿它跟 32 比会把
 * 正常的中文昵称误判成超长。
 *
 * UTF-8 里续接字节长这样：10xxxxxx（即 c & 0xC0 == 0x80）。
 * 不是续接字节的，就是一个新字符的开头。
 */
static size_t utf8Length(const std::string& s)
{
    size_t n = 0;
    for (unsigned char c : s)
    {
        if ((c & 0xC0) != 0x80) ++n;
    }
    return n;
}

/*
 * 用户名白名单校验 —— 本次重构最重要的一处安全修复。
 *
 * 原代码是这样的：
 *     sprintf(sql_cmd, "select * from user_info where user_name = '%s'", user_name);
 * 用户名直接拼进 SQL。攻击者传
 *     x' OR '1'='1
 * 就能把 where 条件注掉。
 *
 * 这里只允许字母、数字、下划线，把注入口彻底焊死。
 *
 * ⚠️ 注册和登录必须用**同一套**规则！如果注册松、登录紧，
 *    用户就能注册出一个自己登不上去的账号；反过来则会给登录留后门。
 */
static bool isSafeUserName(const std::string& s)
{
    if (s.empty() || utf8Length(s) > MAX_USER_LEN) return false;
    for (char c : s)
    {
        // isalnum 的入参必须是 unsigned char 提升后的值，
        // 直接传 char 在遇到中文等高位字节时是未定义行为
        unsigned char uc = static_cast<unsigned char>(c);
        if (std::isalnum(uc) == 0 && c != '_') return false;
    }
    return true;
}

// 前端传上来的密码是 MD5(明文)，必须正好 32 位 hex
static bool isMd5Hex(const std::string& s)
{
    if (s.size() != MD5_HEX_LEN) return false;
    for (char c : s)
    {
        if (std::isxdigit(static_cast<unsigned char>(c)) == 0) return false;
    }
    return true;
}

/* ══════════════════════════════════════════════════════════════════════
 * 5. 数据结构和存储
 *    真实项目里：
 *      User  → MySQL 的 user_info 表（docker/mysql/init.sql）
 *      Token → Redis 的 key=用户名 / value=token / TTL=86400
 * ══════════════════════════════════════════════════════════════════════ */

struct User
{
    std::string userName;
    std::string nickName;

    /*
     * ★ 这里存的既不是密码明文，也不是一个裸哈希，而是一整个
     *   自描述的字符串：
     *       pbkdf2_sha256$10000$<盐的hex>$<摘要的hex>
     *   盐就在这个串里，所以不需要单独的 salt 字段
     *   （原项目是把 salt 单独存一列的）。
     */
    std::string passwordHash;

    std::string phone;
    std::string email;
};

struct Token
{
    std::string   value;
    std::time_t   expireAt;
};

class AuthStore
{
public:
    /*
     * 注册。返回值直接就是给前端的 code。
     *
     * 参数顺序和前端发来的 JSON 字段对应：
     *   userName → user, nickName → nick, firstPwd → pwd,
     *   phone → tel, email → mail
     */
    RespCode registerUser(const std::string& user, const std::string& nick,
                          const std::string& pwd,  const std::string& tel,
                          const std::string& mail)
    {
        // ── 校验 ──────────────────────────────────────────────
        // 原代码这里一个校验都没有，5 个字段全部直拼进 SQL
        if (!isSafeUserName(user))
        {
            // 这条日志就是 SQL 注入被拦下来的证据
            logLine("register rejected: illegal user_name");
            return RespCode::Fail;
        }
        if (nick.empty() || utf8Length(nick) > MAX_NICK_LEN)
        {
            logLine("register rejected: illegal nick_name");
            return RespCode::Fail;
        }
        if (!isMd5Hex(pwd))
        {
            // 放开这一条等于允许客户端直接往 password 列里塞任意内容，
            // 加盐哈希就形同虚设了
            logLine("register rejected: pwd is not a 32-hex md5");
            return RespCode::Fail;
        }

        /*
         * ⚠️ 一个必须说清楚的事实：这个接口拿到的 pwd 是**前端算好的
         *    MD5(明文密码)**（见 picture_bed/src/pages/Login.js 里的
         *    calculateMD5），不是明文。
         *
         *    所以服务端做 PBKDF2 的对象其实是那 32 位 hex 串。这对
         *    「数据库被拖库」的场景依然有效（攻击者拿到的是 PBKDF2 的
         *    结果，还得再暴力破解），但对「攻击者能窃听/篡改传输」的
         *    场景就是**明摆着的弱点**：那串 MD5 等价于密码本身，
         *    拿到就能直接登录。
         *
         *    正确做法是走 HTTPS，把明文密码（或至少是 TLS 保护下的
         *    内容）传给服务端，由服务端单独做 PBKDF2。
         *    前端做 MD5 在十几年前算是个「安慰剂」，今天应该被 HTTPS
         *    完全取代。面试里主动指出这一点，比装作它没问题强得多。
         */

        // ── 查重 ──────────────────────────────────────────────
        // 真实项目这里对应两条 select ... where user_name= / nick_name=
        if (users_.count(user) > 0)
        {
            logLine("register rejected: user_name already exists");
            return RespCode::UserExist;
        }
        for (const auto& kv : users_)
        {
            if (kv.second.nickName == nick)
            {
                logLine("register rejected: nick_name already exists");
                return RespCode::NickExist;
            }
        }

        User u;
        u.userName = user;
        u.nickName = nick;

        /*
         * ★ 整个模块的核心就是这一行。
         *
         * 旧版本是 hashHex(salt + pwd)，也就是「MD5(盐 + MD5(密码)）」。
         * 现在换成 hashPassword()，它做的是 PBKDF2-HMAC-SHA256(盐, 10000 轮)，
         * 产出一个自描述的字符串。盐、轮数、算法名全在里面。
         *
         * 盐仍然是随机的、每用户独立的：两个用户密码一样，存进去的
         * 哈希也完全不同，彩虹表直接失效。区别在于 PBKDF2 让「一次
         * 尝试」的成本从「一次 MD5」变成「10000 次 SHA-256」。
         */
        u.passwordHash = hashPassword(pwd);
        u.phone        = tel;
        u.email        = mail;

        users_[user] = u;   // 真实项目里这里是一条 insert 语句

        logLine("register ok: " + user);
        return RespCode::Ok;
    }

    /*
     * 登录。成功返回 true 并通过 outToken 带回 token。
     *
     * 注意 pwd 是前端算好的 MD5(明文密码)，不是明文。
     */
    bool login(const std::string& user, const std::string& pwd, std::string& outToken)
    {
        // 真实项目：select password from user_info where user_name='...'
        auto it = users_.find(user);
        if (it == users_.end())
        {
            /*
             * ⚠️ 面试考点：这里**不能**告诉前端「用户不存在」。
             *    如果返回「用户不存在」，攻击者就能拿一份用户名列表
             *    挨个试，把「已注册用户名」全部枚举出来（这叫用户枚举）。
             *    所以无论用户不存在还是密码错，对外都只能回一个笼统的失败。
             *    日志里倒是可以写清楚，那是给运维看的。
             */
            logLine("login failed: no such user");
            return false;
        }

        /*
         * verifyPassword 做的事：
         *   1. 把库里那串 pbkdf2_sha256$10000$盐$摘要 拆开
         *   2. 用**同一个盐、同一个轮数**把用户刚输的密码重新算一遍
         *   3. 常数时间比对两个摘要
         *
         * 注意它是从**存储的字符串里**读轮数的，不是读 PBKDF2_ITERATIONS
         * 常量。这一点很关键：以后我把轮数从 10000 提到 60000，
         * 老用户那串里写的是 10000，仍然能正常登录。
         */
        if (!verifyPassword(pwd, it->second.passwordHash))
        {
            logLine("login failed: wrong password");
            return false;
        }

        /*
         * ★ 惰性升级（lazy rehash）。
         *
         * 用户能登录成功，说明这一刻密码明文就在我们手上 —— 这是唯一
         * 一次能不动声色把老哈希换成新哈希的机会。所以顺手检查一下
         * 存储的哈希是不是当前标准；不是就重算一遍存回去。
         *
         * 真实项目里这段就是「MD5 时代的老库平滑迁移到 PBKDF2」的
         * 标准做法：不用强制所有用户改密码，也不用停机刷库。
         */
        if (passwordHashNeedsUpgrade(it->second.passwordHash))
        {
            it->second.passwordHash = hashPassword(pwd);
            logLine("login: password hash upgraded to current params for " + user);
        }

        // ── 生成 token 并保存 ──────────────────────────────────
        /*
         * 32 字节 = 256 bit 真随机熵。
         * 真实项目里这一步是：
         *     rop_setex_string(redis, user, 86400, token)
         * 也就是「用用户名做 key，把 token 存进 Redis，86400 秒后过期」。
         *
         * ⚠️ 注意 key 是**用户名**，这意味着一个用户同时只有一个有效
         *    token —— 后登录的会把先登录的挤下线（第二个设备登录，
         *    第一个设备的 token 就失效了）。这不是 bug，是原设计的约定，
         *    verify_token() 也是按这个键格式去读的，重构时不能改。
         */
        outToken = randomHex(32);
        tokens_[user] = Token{outToken, std::time(nullptr) + TOKEN_TTL_SEC};

        logLine("login ok: " + user);
        return true;
    }

    /*
     * ★ 对应 common/util_cgi.c 里的 verify_token()
     *
     * 这里有个很重要的观念：token **不是**「加密过的用户信息」，
     * 它就是一串随机数。它的权威性完全来自「服务器把它存下来了」。
     * 所以校验 token 不是「解密」，而是「查表 + 比对」。
     *
     * 真实项目的 verify_token(user, token) 也是这么干的：
     *     rop_get_string(redis_conn, user, tmp_token);   // 用用户名做 key 去查
     *     if (strcmp(token, tmp_token) != 0) ret = -1;   // 比对
     *
     * ⚠️ 也正因为 key 是用户名，调用方必须**同时传来 user 和 token**。
     *    这是这个设计的一个别扭之处（更好的做法是拿 token 本身做 key，
     *    这样服务端就不用信任客户端报上来的用户名）。面试时可以聊这个。
     */
    RespCode whoami(const std::string& user, const std::string& token,
                    std::string& outNick) const
    {
        auto it = tokens_.find(user);
        if (it == tokens_.end())
        {
            return RespCode::TokenErr;
        }

        // Redis 的 EXPIRE 是它自己管的，这里得手工判过期
        if (it->second.expireAt < std::time(nullptr))
        {
            return RespCode::TokenErr;
        }

        /*
         * ★ 用常数时间比较，不用 ==。
         *
         * string::operator!= 发现第一个不同的字节就立刻返回。攻击者
         * 如果能把响应时间测到纳秒级，就能一个字节一个字节地把 token
         * 试出来（先猜第一个字节，猜对了耗时长一丁点，以此类推）。
         *
         * constantTimeEquals 无论如何都要把 64 个字节全部异或完，
         * 耗时只跟长度有关，跟「猜对了几个字节」无关。
         */
        if (!constantTimeEquals(it->second.value, token))
        {
            return RespCode::TokenErr;
        }

        auto u = users_.find(user);
        if (u == users_.end())
        {
            return RespCode::TokenErr;
        }
        outNick = u->second.nickName;
        return RespCode::Ok;
    }

private:
    std::map<std::string, User>  users_;    // 扮演 MySQL 的 user_info 表
    std::map<std::string, Token> tokens_;   // 扮演 Redis
};

/* ══════════════════════════════════════════════════════════════════════
 * 6. HTTP 层
 *    真实项目里这一层是 nginx + spawn-fcgi + libfcgi，
 *    你只需要写业务，网络那一坨是框架干的。
 *    这里手写一遍，是为了让你知道框架到底替你做了什么。
 * ══════════════════════════════════════════════════════════════════════ */

// 从 HTTP 头部里取出 Content-Length（请求体的字节数）
static size_t headerContentLength(const std::string& headers)
{
    size_t pos = headers.find("Content-Length:");
    if (pos == std::string::npos) return 0;

    pos += std::strlen("Content-Length:");

    /*
     * ★ 这里有个真实的坑，我第一次就踩了，而且是最难查的那类 bug。
     *
     * 调用方传进来的是 raw.substr(0, headerEnd)，而 headerEnd 是 "\r\n\r\n"
     * 的**起始**位置 —— 也就是说这个字符串**不包含**最后一个头字段末尾的
     * 那个 \r\n。如果 Content-Length 恰好是最后一个头字段，find("\r\n")
     * 就会失败返回 npos，于是函数返回 0，表现为「请求体永远是空的」。
     *
     * 而 curl 恰好总是把 Content-Length 放在最后一个头字段 —— 所以这个
     * bug 每次都稳定复现。但如果换成浏览器（头字段顺序不一样），它就会
     * 时好时坏，变成那种「在我机器上是好的」的幽灵 bug。
     *
     * 结论：找不到 \r\n 就说明已经到字符串末尾了，不是错误。
     */
    size_t end = headers.find("\r\n", pos);
    if (end == std::string::npos) end = headers.size();

    std::string val = headers.substr(pos, end - pos);
    return static_cast<size_t>(std::strtoul(val.c_str(), nullptr, 10));
}

/*
 * 读一个完整的 HTTP 请求：方法、路径、请求体。
 *
 * 这里要处理「TCP 是字节流，不保证一次 recv 就能拿到完整请求」这件事 ——
 * 所以要循环读，直到「头部收全 且 请求体收够 Content-Length 个字节」。
 */
static bool readRequest(int fd, std::string& method, std::string& path, std::string& body)
{
    std::string raw;
    char buf[4096];
    size_t headerEnd  = std::string::npos;
    size_t contentLen = 0;

    while (true)
    {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;                      // 对端关闭或出错
        raw.append(buf, static_cast<size_t>(n));

        if (headerEnd == std::string::npos)
        {
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd != std::string::npos)
            {
                contentLen = headerContentLength(raw.substr(0, headerEnd));

                /*
                 * ★ 这里对应我在真实项目里修的一个栈溢出。
                 *
                 * 原代码是：
                 *     char buf[4 * 1024];
                 *     len = atoi(getenv("CONTENT_LENGTH"));
                 *     fread(buf, 1, len, stdin);
                 * len 直接来自客户端可控的 CONTENT_LENGTH，发一个大数
                 * 就能把 4KB 的栈写穿。这里在真正读取之前先卡上限。
                 */
                if (contentLen > MAX_BODY_LEN)
                {
                    logLine("request body too large, rejected");
                    return false;
                }
            }
        }

        // 头部收全了，而且请求体也收够了，才算读完
        if (headerEnd != std::string::npos && raw.size() >= headerEnd + 4 + contentLen)
        {
            break;
        }

        // 防呆：光头部就不该有这么长。防止对方一直发一个永远不结束的请求，
        // 把我们读进 raw 的内存撑爆
        if (raw.size() > MAX_BODY_LEN + 8192)
        {
            return false;
        }
    }

    if (headerEnd == std::string::npos) return false;

    // 没读全就别硬着头皮往下处理 —— 半截 JSON 解析出来的结果不可信
    if (raw.size() < headerEnd + 4 + contentLen) return false;

    // 第一行长这样： "POST /login HTTP/1.1"
    std::string firstLine = raw.substr(0, raw.find("\r\n"));
    size_t sp1 = firstLine.find(' ');
    size_t sp2 = firstLine.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) return false;

    method = firstLine.substr(0, sp1);
    path   = firstLine.substr(sp1 + 1, sp2 - sp1 - 1);
    body   = raw.substr(headerEnd + 4, contentLen);
    return true;
}

// 往 socket 写数据。write 可能只写进去一部分，所以要循环
static void sendAll(int fd, const std::string& data)
{
    size_t sent = 0;
    while (sent < data.size())
    {
        ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, 0);
        if (n <= 0) return;
        sent += static_cast<size_t>(n);
    }
}

/*
 * 返回一个 JSON 响应。
 *
 * 对应真实项目 common/util_cgi.c 里的 return_status()，
 * 它内部也是 cJSON_CreateObject + 加一个 "code" 字段 + cJSON_Print。
 * 区别是它返回 malloc 出来的字符串要调用方自己 free()，
 * 这里用 std::string，不用担心泄漏。
 *
 * Content-Length 必须写对，否则 curl 会一直等下去
 * （参考你之前遇到的「curl 退出码 52」，就是服务器没回完整的响应）。
 */
static void sendJson(int fd, const std::string& body)
{
    std::string resp =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" + body;

    sendAll(fd, resp);
}

// 拼一个 {"code":N,"message":"..."} 响应
static void sendCode(int fd, RespCode code, const std::string& message)
{
    std::string body = "{\"code\":" + std::to_string(static_cast<int>(code)) + "}";
    if (!message.empty())
    {
        body = "{\"code\":" + std::to_string(static_cast<int>(code))
             + ",\"message\":\"" + message + "\"}";
    }
    sendJson(fd, body);
}

/*
 * 从 query string 里取一个 key 的值。
 * 例如 query = "user=bob&token=abc"，取 "user" 得到 "bob"。
 *
 * 对应真实项目 common/util_cgi.c 里的 query_parse_key_value()，
 * 逻辑几乎一模一样（strstr 找到 key，往后跳过一个 '='，读到 '&' 或结尾）。
 * 那个函数还要额外处理 '#'（URL 的锚点），这里从简。
 */
static std::string queryGet(const std::string& query, const std::string& key)
{
    std::string pat = key + "=";
    size_t p = query.find(pat);
    if (p == std::string::npos) return std::string();

    p += pat.size();
    size_t end = query.find('&', p);
    if (end == std::string::npos) end = query.size();

    return query.substr(p, end - p);
}

/* ══════════════════════════════════════════════════════════════════════
 * 7. 路由：把 HTTP 请求分派给对应的业务函数
 *    真实项目里没有这一层 —— nginx 按 URL 前缀把请求转发到不同的
 *    spawn-fcgi 端口（/login → 10000，/register → 10001），
 *    每个端口后面是一个独立的进程。所以那边叫「模块间路由」，
 *    这里叫「单进程内路由」。
 * ══════════════════════════════════════════════════════════════════════ */

static void handleRegister(int fd, AuthStore& store, const std::string& body)
{
    /*
     * 注意这 5 个字段名（userName / nickName / firstPwd / phone / email）
     * 必须和前端 picture_bed/src/services/auth.js 里 registerUser()
     * 发出来的 JSON 完全一致。这是前后端的接口契约，改一边必须改另一边。
     */
    std::string user = jsonGet(body, "userName");
    std::string nick = jsonGet(body, "nickName");
    std::string pwd  = jsonGet(body, "firstPwd");
    std::string tel  = jsonGet(body, "phone");
    std::string mail = jsonGet(body, "email");

    logLine("register request: user=" + user + ", nick=" + nick);

    RespCode code = store.registerUser(user, nick, pwd, tel, mail);
    sendCode(fd, code, "");
}

static void handleLogin(int fd, AuthStore& store, const std::string& body)
{
    std::string user = jsonGet(body, "user");
    std::string pwd  = jsonGet(body, "pwd");

    // 注意：日志里绝对不能打密码。原代码这里打印了完整的 pwd
    logLine("login request: user=" + user);

    std::string token;
    if (!store.login(user, pwd, token))
    {
        sendCode(fd, RespCode::Fail, "fail");
        return;
    }

    // 登录成功返回 {"code":0,"token":"..."}
    // 前端拿到 token 后存进 localStorage，之后每个请求都带着它
    sendJson(fd, "{\"code\":0,\"token\":\"" + token + "\"}");
}

static void handleWhoami(int fd, AuthStore& store, const std::string& query)
{
    std::string user  = queryGet(query, "user");
    std::string token = queryGet(query, "token");

    std::string nick;
    RespCode code = store.whoami(user, token, nick);

    if (code != RespCode::Ok)
    {
        sendCode(fd, RespCode::TokenErr, "invalid token");
        return;
    }
    sendJson(fd, "{\"code\":0,\"nickName\":\"" + nick + "\"}");
}

// 处理一个连接：读请求 → 路由 → 回响应
static void handleOne(int fd, AuthStore& store)
{
    std::string method, path, body;
    if (!readRequest(fd, method, path, body))
    {
        /*
         * ★ 注意这里一定要回一个响应再关连接，哪怕请求是坏的。
         *
         * 什么都不发就 close()，客户端收到的是 0 个字节 ——
         * curl 会报 "Empty reply from server"，退出码 52。
         * 这正是真实项目里你遇到的那个问题的症状。
         *
         * HTTP 服务器的铁律：只要连接建立了，就一定要给客户端一个交代，
         * 哪怕这个交代是「你的请求是错的」。静默关闭是最难排查的故障。
         */
        sendCode(fd, RespCode::Fail, "bad request");
        return;
    }

    // 把 "?a=b&c=d" 从路径里切出来
    std::string pathOnly = path;
    std::string query;
    size_t q = path.find('?');
    if (q != std::string::npos)
    {
        pathOnly = path.substr(0, q);
        query    = path.substr(q + 1);
    }

    /*
     * ★ 这里刻意只记 body 的**长度**，不记内容。
     *
     * 因为这个服务的请求体里**必然**包含密码。把 body 原样打进日志，
     * 就等于密码明文落盘 —— 你主项目的原代码就是这么干的。
     * 而日志文件通常权限宽松、会被收集到日志平台、会被运维随手 cat，
     * 泄漏面比数据库还大。
     *
     * 之所以记长度：真出问题时，「body 长度是不是 0」正好是最有用的
     * 一个信号 —— 它一眼就能区分「请求体没收到」和「收到了但解析错了」。
     * 排查能力保住了，密码也没了。安全性和可调试性不一定非要二选一，
     * 换个记录维度往往两边都满足。
     */
    logLine("<<< " + method + " " + pathOnly + "  bodyLen=" + std::to_string(body.size()));

    if (method == "POST" && pathOnly == "/register")
    {
        handleRegister(fd, store, body);
    }
    else if (method == "POST" && pathOnly == "/login")
    {
        handleLogin(fd, store, body);
    }
    else if (method == "GET" && pathOnly == "/whoami")
    {
        handleWhoami(fd, store, query);
    }
    else
    {
        sendCode(fd, RespCode::Fail, "not found");
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * 8. main：监听 + 循环
 *
 *    ★ 这个循环对应真实项目里的 while (FCGI_Accept() >= 0)。
 *      FCGI_Accept() 内部做的事和 accept() 很像：阻塞等待 nginx
 *      （或者你直接 curl）把请求送过来，返回之后就拿到了一个新连接。
 *      区别是 FastCGI 的监听 socket 是被 spawn-fcgi 创建好、
 *      dup2 到文件描述符 0 上的，所以你的代码里看不到 socket/bind/listen。
 * ══════════════════════════════════════════════════════════════════════ */

int main(int argc, char** argv)
{
    /*
     * ★ 强制 stdout 用「行缓冲」，而不是默认的「全缓冲」。
     *
     * C 的 stdio 会根据 stdout 连到哪里自动选缓冲模式：
     *
     *     stdout 是终端   → 行缓冲：每写一个 '\n' 就立刻刷出去，你马上看到
     *     stdout 是文件   → 全缓冲：攒够 4KB 才写一次，你半天看不到东西
     *     stdout 是管道   → 全缓冲（docker logs、systemd、nohup 重定向都属于这类）
     *
     * 所以 `./mini_auth` 直接跑，日志一行行往外冒；
     * 一旦改成 `./mini_auth > server.log 2>&1 &`，日志就"消失"了 ——
     * 不是没写，是卡在内存缓冲区里没刷。
     *
     * 这对一个服务来说是**真 bug**，不只是不好看：
     *   1. 进程被 kill -9 或者崩溃时，缓冲区里"崩溃前最后几行"全部丢失,
     *      而那几行恰恰是排查问题最有价值的信息
     *   2. docker logs / journalctl 里什么都看不到（stdout 是管道）
     *
     * setvbuf 必须在任何 I/O 之前调用，所以放在 main 的第一行。
     * _IOLBF = line buffered（遇到换行就刷）。
     *
     * ⚠️ 这个坑和主项目里那个「curl 退出码 52」是同一类问题：
     *    那边是 FastCGI 的输出没刷出去，nginx 收到的是空响应。
     *    根因一样 —— C 的 stdio 会攒着不写，你以为发出去了，其实还在内存里。
     */
    std::setvbuf(stdout, nullptr, _IOLBF, 0);

    /*
     * 自检模式：./mini_auth --selftest
     *
     * sha256_pbkdf2.h 里带了 SHA-256 和 PBKDF2 的标准测试向量
     * （RFC 6234 / RFC 7914 / RFC 6070）。跑一遍就知道自己实现的
     * 密码学到底对不对 —— 别信「看起来像对的」，要有向量对。
     */
    if (argc > 1 && std::strcmp(argv[1], "--selftest") == 0)
    {
        return minicrypto::test::runAll();
    }

    int port = (argc > 1) ? std::atoi(argv[1]) : DEFAULT_PORT;

    // 1) 建一个 TCP socket
    int listenFd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd < 0)
    {
        std::perror("socket");
        return 1;
    }

    // 让端口能立刻重用，免得重启时报 "Address already in use"
    int on = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    // 2) 绑定到 0.0.0.0:port
    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);   // 0.0.0.0 = 监听所有网卡
    addr.sin_port        = htons(static_cast<uint16_t>(port));

    if (::bind(listenFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        std::perror("bind");
        return 1;
    }

    // 3) 开始监听，backlog=16 表示最多允许 16 个连接排队等着被 accept
    if (::listen(listenFd, 16) < 0)
    {
        std::perror("listen");
        return 1;
    }

    std::printf("================================================================\n");
    std::printf("mini_auth 已启动，监听 http://127.0.0.1:%d\n", port);
    std::printf("\n");
    std::printf("  # 注册\n");
    std::printf("  curl -s -X POST http://127.0.0.1:%d/register \\\n", port);
    std::printf("    -H 'Content-Type: application/json' \\\n");
    std::printf("    -d '{\"userName\":\"bob\",\"nickName\":\"小明\","
                "\"firstPwd\":\"5f4dcc3b5aa765d61d8327deb882cf99\"}'\n");
    std::printf("\n");
    std::printf("  # 登录\n");
    std::printf("  curl -s -X POST http://127.0.0.1:%d/login \\\n", port);
    std::printf("    -H 'Content-Type: application/json' \\\n");
    std::printf("    -d '{\"user\":\"bob\","
                "\"pwd\":\"5f4dcc3b5aa765d61d8327deb882cf99\"}'\n");
    std::printf("\n");
    std::printf("  # 用 token 查身份\n");
    std::printf("  curl -s 'http://127.0.0.1:%d/whoami?user=bob&token=<token>'\n", port);
    std::printf("================================================================\n");

    AuthStore store;

    /*
     * 一次只处理一个连接，处理完就关掉，然后再 accept 下一个。
     *
     * 这是个「迭代式服务器」，同一时刻只能服务一个客户端。
     * 真实项目里 FastCGI 也是这个模型 —— 每个 CGI 进程一次处理一个请求，
     * 并发靠的是 spawn-fcgi 起多个进程 + nginx 做负载均衡。
     * 想支持真并发，要么 fork 子进程，要么上 epoll/线程池，
     * 那就超出本文件的范围了。
     */
    while (true)
    {
        int fd = ::accept(listenFd, nullptr, nullptr);
        if (fd < 0)
        {
            continue;   // 被信号打断之类，继续等下一个
        }

        try
        {
            handleOne(fd, store);
        }
        catch (const std::exception& e)
        {
            /*
             * 每个请求都必须就地 catch。
             * 异常一旦逃出 main，C++ 会调 std::terminate() 直接终止进程 ——
             * 对常驻服务来说，等于一个坏请求就能把整个服务打死（拒绝服务）。
             */
            logLine(std::string("exception: ") + e.what());
        }

        ::close(fd);
    }

    ::close(listenFd);
    return 0;
}
