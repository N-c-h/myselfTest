/**
 * @file login_cgi.cpp
 * @brief   用户登录后台 CGI 程序（C++ 重构版）
 *
 * 由 src_cgi/login_cgi.c 重构而来，改动点：
 *   1. RAII 管理 MySQL / Redis / cJSON 资源，取代原来满地的 goto END 手工清理
 *   2. 用户名白名单校验，堵住 SQL 注入导致的认证绕过
 *   3. 请求体长度上限，修掉 CONTENT_LENGTH 造成的栈溢出
 *   4. 用 CSPRNG(getrandom) 生成 token，取代 srand(time(NULL)) + rand()%1000
 *   5. 不再把密码明文写进日志
 *   6. 配置只在进程启动时读一次（原来每个请求要读 5 次）
 *   7. 每个请求的异常都在循环内就地捕获，避免常驻进程被单个坏请求打死
 */

/* ------------------------------------------------------------------
 * 包含顺序很关键，不要随手调换！
 *
 * fcgi_stdio.h 会把 printf / fread / stdin / stdout / fflush 这些词
 * 直接定义成宏（#define printf FCGI_printf ...）。如果在它之后再
 * include <cstdio> 之类的标准库头文件，那些头文件自己的函数声明
 * 会被这些宏"篡改"，编译时报一堆莫名其妙的错。
 *
 * 所以顺序是：先把 C++ 标准库全部包含完，再 include fcgi_stdio.h。
 * 宏是在使用点展开的，所以后面我们自己写的 printf 照样会变成 FCGI_printf。
 * ------------------------------------------------------------------ */
#include <string>
#include <vector>
#include <memory>
#include <stdexcept>
#include <cstdio>          // 必须放在 fcgi_stdio.h 之前
#include <cstdlib>
#include <cctype>
#include <ctime>
#include <sys/types.h>
#include <sys/random.h>    // getrandom()

#include "fcgi_config.h"
#include "fcgi_stdio.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * 项目里这些 C 头文件都没有 extern "C" 保护，必须自己包起来。
 * 否则 C++ 编译器会按 C++ 规则给它们改名（name mangling），
 * 编译能过，但链接时报 undefined reference to 'xxx'。
 */
extern "C" {
#include "make_log.h"
#include "util_cgi.h"
#include "deal_mysql.h"
#include "redis_op.h"
#include "cfg.h"
#include "cJSON.h"
#include "des.h"
#include "base64.h"
#include "md5.h"
}

#define LOGIN_LOG_MODULE "cgi"
#define LOGIN_LOG_PROC   "login"

// token 在 Redis 中的有效期（秒），与原实现保持一致：24 小时
static const unsigned int TOKEN_TTL_SEC = 86400;

// 登录请求体上限。用户名 + 密码的 JSON 不可能超过这个大小
static const size_t MAX_BODY_LEN = 8 * 1024;

// user_info.user_name / nick_name / salt 在库里都是 varchar(32)
static const size_t MAX_USERNAME_LEN = 32;

// 前端传上来的是 MD5(密码)，32 个 hex 字符；这里放宽到 128 纯属防御
static const size_t MAX_PWD_LEN = 128;

/*
 * 返回给前端的 code，直接沿用 include/util_cgi.h 里的全局定义，
 * 不再自己另起一套（原来是 #define LOGIN_RET_* 定义了一组却根本没用）。
 */
enum class RespCode : int
{
    Ok   = HTTP_RESP_OK,     // 0 登录成功
    Fail = HTTP_RESP_FAIL,   // 1 登录失败
};

/*
 * 项目里的 C 接口大量使用 char*（而不是 const char*）作为入参，
 * 而且它们只读不写。这两个重载把 const 转掉，
 * 比在每个调用点写一坨 const_cast 干净得多。
 */
inline char* cstr(const char* s)
{
    return const_cast<char*>(s);
}

inline char* cstr(const std::string& s)
{
    return const_cast<char*>(s.c_str());
}

/* ------------------------------------------------------------------
 * RAII：把 C 的"资源"绑到对象的生命周期上
 *   - 构造时获取资源
 *   - 析构时释放资源（即使中途 throw 抛出异常，栈展开也一定会调用析构）
 * 这样就不需要 goto END 那一套手工清理了。
 * ------------------------------------------------------------------ */

// MySQL 长连接。进程常驻，连接在第一次用到时才建立
class MySqlConn
{
public:
    MySqlConn(std::string user, std::string pwd, std::string db)
        : user_(std::move(user)), pwd_(std::move(pwd)), db_(std::move(db))
    {
    }

    ~MySqlConn()
    {
        close();
    }

    // 禁止拷贝：如果允许拷贝，两个对象会在析构时各关一次同一个连接（double free）
    MySqlConn(const MySqlConn&) = delete;
    MySqlConn& operator=(const MySqlConn&) = delete;

    MYSQL* get()
    {
        if (conn_ == nullptr)
        {
            open();
        }
        else if (mysql_ping(conn_) != 0)
        {
            // 连接被 MySQL 的 wait_timeout 掐掉后自动重连。
            // 常驻进程必须处理这个，否则空闲一夜之后所有登录都会失败。
            close();
            open();
        }
        return conn_;
    }

private:
    void open()
    {
        conn_ = msql_conn(cstr(user_), cstr(pwd_), cstr(db_));
        if (conn_ == nullptr)
        {
            throw std::runtime_error("mysql connect failed, db=" + db_);
        }
        // 设置数据库编码，主要处理中文编码问题
        mysql_query(conn_, "set names utf8");
    }

    void close()
    {
        if (conn_ != nullptr)
        {
            mysql_close(conn_);
            conn_ = nullptr;
        }
    }

    std::string user_;
    std::string pwd_;
    std::string db_;
    MYSQL* conn_ = nullptr;
};

// Redis 长连接，同样是懒加载
class RedisConn
{
public:
    RedisConn(std::string ip, std::string port)
        : ip_(std::move(ip)), port_(std::move(port))
    {
    }

    ~RedisConn()
    {
        close();
    }

    RedisConn(const RedisConn&) = delete;
    RedisConn& operator=(const RedisConn&) = delete;

    redisContext* get()
    {
        if (ctx_ == nullptr)
        {
            ctx_ = rop_connectdb_nopwd(cstr(ip_), cstr(port_));
            if (ctx_ == nullptr)
            {
                throw std::runtime_error("redis connect failed, " + ip_ + ":" + port_);
            }
        }
        return ctx_;
    }

private:
    void close()
    {
        if (ctx_ != nullptr)
        {
            rop_disconnect(ctx_);
            ctx_ = nullptr;
        }
    }

    std::string ip_;
    std::string port_;
    redisContext* ctx_ = nullptr;
};

/*
 * 自定义删除器。unique_ptr 默认用 delete，但 cJSON 的对象要用 cJSON_Delete 释放、
 * cJSON_Print 的结果要用 free 释放，所以得显式告诉 unique_ptr 怎么释放。
 * 写成函数对象（重载了 operator() 的结构体），因为 unique_ptr 会把删除器
 * 存成成员，无状态的空结构体不占额外空间。
 */
struct CJsonDeleter
{
    void operator()(cJSON* p) const
    {
        if (p != nullptr)
        {
            cJSON_Delete(p);
        }
    }
};

using CJsonPtr = std::unique_ptr<cJSON, CJsonDeleter>;

struct FreeDeleter
{
    void operator()(void* p) const
    {
        free(p);
    }
};

using MallocPtr = std::unique_ptr<char, FreeDeleter>;

// 统一的业务异常类型。继承 std::runtime_error，好处是
// 上层既可以 catch (const CgiError&) 精确处理，也可以
// catch (const std::exception&) 兜底。
class CgiError : public std::runtime_error
{
public:
    explicit CgiError(const std::string& msg)
        : std::runtime_error(msg)
    {
    }
};

/* ------------------------------------------------------------------
 * 配置：进程启动时读一次，常驻内存
 * 原来 get_mysql_info() + 两次 get_cfg_value() 每个请求都要重新
 * fopen + fread + cJSON_Parse 五遍，纯属浪费。
 * ------------------------------------------------------------------ */
struct AppConfig
{
    std::string mysqlUser;
    std::string mysqlPwd;
    std::string mysqlDb;
    std::string redisIp;
    std::string redisPort;
};

static bool readCfgStr(const char* section, const char* key, std::string& out)
{
    char buf[256] = {0};
    if (get_cfg_value(CFG_PATH, cstr(section), cstr(key), buf) != 0)
    {
        /*
         * 配置读不到就让进程启动失败。这里必须把是哪个 section/key 打出来：
         * 否则进程秒退、端口是空的，从外面完全看不出发生了什么
         * （spawn-fcgi 是 fork+exec，子进程立刻退出它不会报错）。
         */
        LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC,
            "config missing: [%s] %s\n", section, key);
        return false;
    }
    out = buf;
    return true;
}

static bool loadConfig(AppConfig& cfg)
{
    // 注意：section/key 必须和 conf/cfg.json 里的字段名逐字一致，
    // 参 common/cfg.c 的 get_mysql_info()：用的是 "password" 和 "database"
    return readCfgStr("mysql", "user",     cfg.mysqlUser)
        && readCfgStr("mysql", "password", cfg.mysqlPwd)
        && readCfgStr("mysql", "database", cfg.mysqlDb)
        && readCfgStr("redis", "ip",       cfg.redisIp)
        && readCfgStr("redis", "port",     cfg.redisPort);
}

/* ------------------------------------------------------------------
 * 工具函数
 * ------------------------------------------------------------------ */

// 计算输入的 MD5，返回 32 位小写 hex 字符串
static std::string md5Hex(const std::string& input)
{
    MD5_CTX ctx;
    unsigned char digest[16];

    MD5Init(&ctx);
    // MD5Update 的入参是 unsigned char*（非 const），但它只读，这样转是安全的
    MD5Update(&ctx,
              reinterpret_cast<unsigned char*>(const_cast<char*>(input.data())),
              static_cast<unsigned int>(input.size()));
    MD5Final(&ctx, digest);

    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (int i = 0; i < 16; ++i)
    {
        out.push_back(HEX[digest[i] >> 4]);    // 高 4 位
        out.push_back(HEX[digest[i] & 0x0F]);  // 低 4 位
    }
    return out;
}

/*
 * 用户名白名单校验 —— 本次重构最重要的一处安全修复。
 *
 * 原实现是：
 *     sprintf(sql_cmd, "select password from user_info where user_name='%s'", username);
 * 用户名直接拼进 SQL，攻击者传
 *     zzz' UNION SELECT '<自己算的hash>' --
 * 就能同时操控"库里的 hash"和"salt"这两个值，伪造出匹配结果，
 * 不需要任何账号直接拿到合法 token。
 *
 * 这里只允许字母、数字、下划线，把注入口彻底焊死。
 */
static bool isSafeUserName(const std::string& s)
{
    if (s.empty() || s.size() > MAX_USERNAME_LEN)
    {
        return false;
    }
    for (char c : s)
    {
        // isalnum 的入参必须是 unsigned char 提升后的值，
        // 直接传 char 在遇到中文等高位字节时是未定义行为
        unsigned char uc = static_cast<unsigned char>(c);
        if (std::isalnum(uc) == 0 && c != '_')
        {
            return false;
        }
    }
    return true;
}

// 生成 nbytes 字节的真随机数，返回 hex 字符串（长度 2*nbytes）
static std::string randomHex(size_t nbytes)
{
    std::vector<unsigned char> buf(nbytes, 0);

    ssize_t got = getrandom(buf.data(), buf.size(), 0);
    if (got != static_cast<ssize_t>(buf.size()))
    {
        // 极老的内核没有 getrandom()，退化成 rand()
        LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "getrandom failed, fallback to rand()\n");
        for (size_t i = 0; i < buf.size(); ++i)
        {
            buf[i] = static_cast<unsigned char>(std::rand() & 0xFF);
        }
    }

    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(nbytes * 2);
    for (unsigned char b : buf)
    {
        out.push_back(HEX[b >> 4]);
        out.push_back(HEX[b & 0x0F]);
    }
    return out;
}

/* ------------------------------------------------------------------
 * 登录业务
 * ------------------------------------------------------------------ */

struct Credentials
{
    std::string user;
    std::string pwd;    // 前端传来的 MD5(密码)
};

class LoginService
{
public:
    explicit LoginService(const AppConfig& cfg)
        : cfg_(cfg),
          mysql_(cfg.mysqlUser, cfg.mysqlPwd, cfg.mysqlDb),
          redis_(cfg.redisIp, cfg.redisPort)
    {
    }

    // 解析 {"user":"xxx","pwd":"yyy"}
    static bool parseLoginInfo(const std::string& body, Credentials& out)
    {
        CJsonPtr root(cJSON_Parse(body.c_str()));
        if (!root)
        {
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "cJSON_Parse failed\n");
            return false;
        }

        const cJSON* jUser = cJSON_GetObjectItem(root.get(), "user");
        const cJSON* jPwd  = cJSON_GetObjectItem(root.get(), "pwd");

        /*
         * 关键修复：原实现只判断了 child1 == NULL，没判断 child1->valuestring == NULL。
         * 发一句 {"user": 123} 这种字段不是字符串的 JSON，valuestring 就是空指针，
         * 紧接着的 strcpy(username, NULL) 会让登录服务直接段错误 —— 无需任何凭据的拒绝服务。
         * 这里必须两个都判。
         */
        if (!jUser || !jUser->valuestring || !jPwd || !jPwd->valuestring)
        {
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "missing or non-string user/pwd field\n");
            return false;
        }

        out.user = jUser->valuestring;
        out.pwd  = jPwd->valuestring;
        return true;
    }

    // 校验用户名密码，成功返回 true
    bool checkUserPwd(const Credentials& cred)
    {
        if (!isSafeUserName(cred.user))
        {
            // 这条日志就是 SQL 注入被拦下来的证据
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC,
                "illegal user_name, request rejected\n");
            return false;
        }
        if (cred.pwd.empty() || cred.pwd.size() > MAX_PWD_LEN)
        {
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "illegal pwd length\n");
            return false;
        }

        // 查存储的密码哈希
        std::string sql = "select password from user_info where user_name='" + cred.user + "'";
        std::string storedHash = queryOneField(sql, "select password");

        // 查盐值
        sql = "select salt from user_info where user_name='" + cred.user + "'";
        std::string salt = queryOneField(sql, "select salt");

        if (storedHash.empty() || salt.empty())
        {
            return false;
        }

        // 前端传的是 MD5(明文密码)，库里存的是 MD5(salt + 前端传来的值)
        return md5Hex(salt + cred.pwd) == storedHash;
    }

    // 登录成功时生成 token 并写入 Redis
    std::string createToken(const std::string& user)
    {
        /*
         * 32 字节 = 256 bit 真随机熵。
         * 原实现是 srand((unsigned int)time(NULL)) 之后取 4 个 rand()%1000，
         * 大约只有 40 bit，而且 srand 的种子只有"秒"级分辨率 ——
         * 攻击者只要知道你大概在哪个时刻登录，就能把 token 重算出来。
         */
        std::string seed = user + randomHex(32);

        /*
         * 保留原来的 DES -> Base64 -> MD5 流水线，
         * 这样 token 仍然是 32 位小写 hex，和前端以及 util_cgi.c 里的
         * verify_token() 约定完全兼容，不用动其它模块。
         */
        std::vector<unsigned char> plain(seed.begin(), seed.end());
        std::vector<unsigned char> enc(plain.size() * 2 + 16, 0);
        int encLen = 0;
        if (DesEnc(plain.data(), static_cast<int>(plain.size()), enc.data(), &encLen) != 0)
        {
            throw CgiError("DesEnc failed");
        }

        // base64 编码，防止加密结果里出现不可见字符
        std::vector<char> b64(enc.size() * 4 / 3 + 16, 0);
        base64_encode(enc.data(), encLen, b64.data());

        std::string token = md5Hex(std::string(b64.data()));

        /*
         * key 就是用户名，值是 token，24 小时过期。
         * 注意这意味着"一个用户同时只有一个有效 token"——
         * 后登录的会把先登录的挤下线。这不是 bug，是原设计的约定，
         * verify_token() 也是按这个键格式去读的，重构不能改。
         */
        if (rop_setex_string(redis_.get(), cstr(user), TOKEN_TTL_SEC, cstr(token)) != 0)
        {
            throw CgiError("redis setex failed");
        }

        return token;
    }

private:
    // 查一个字段出来。原实现在查 salt 时完全没检查返回值，
    // 查不到就拿着空字符串去算 MD5，这里统一处理。
    std::string queryOneField(const std::string& sql, const char* what)
    {
        char buf[PWD_LEN] = {0};

        // process_result_one 的入参是 char*（非 const），但它只读 sql_cmd，不会写
        int res = process_result_one(mysql_.get(), cstr(sql), buf);
        if (res != 0)
        {
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "%s failed, res=%d\n", what, res);
            return std::string();
        }
        return std::string(buf);
    }

    AppConfig cfg_;
    MySqlConn mysql_;
    RedisConn redis_;
};

/*
 * 把结果写回给 web 服务器。
 * 注意这里必须写 printf 而不是 std::printf ——
 * fcgi_stdio.h 把 printf 定义成了 FCGI_printf，只有不带 std:: 的
 * 写法才会走 FCGI 的流；std::printf 会写到真正的标准输出上，静默失效。
 */
static void respond(RespCode code, const std::string& token)
{
    CJsonPtr root(cJSON_CreateObject());
    if (!root)
    {
        printf("{\"code\":%d,\"token\":\"fail\"}", static_cast<int>(code));
        return;
    }

    cJSON_AddItemToObject(root.get(), "code", cJSON_CreateNumber(static_cast<int>(code)));
    cJSON_AddStringToObject(root.get(), "token", token.c_str());

    MallocPtr out(cJSON_Print(root.get()));
    if (out)
    {
        printf("%s", out.get());
    }
}

// 读取请求体。长度完全由客户端通过 CONTENT_LENGTH 控制，必须设上限
static std::string readBody()
{
    const char* contentLength = getenv("CONTENT_LENGTH");
    if (contentLength == nullptr)
    {
        return std::string();
    }

    long len = std::strtol(contentLength, nullptr, 10);
    if (len <= 0)
    {
        return std::string();
    }

    /*
     * 关键修复：原实现是 char buf[4 * 1024]; fread(buf, 1, len, stdin);
     * 而 len 直接取自客户端可控的 CONTENT_LENGTH，发一个大数就能把栈写穿。
     */
    if (static_cast<size_t>(len) > MAX_BODY_LEN)
    {
        throw CgiError("request body too large");
    }

    std::string body(static_cast<size_t>(len), '\0');
    // stdin 和 fread 都会被 fcgi_stdio.h 替换成 FCGI_stdin / FCGI_fread
    size_t got = fread(&body[0], 1, static_cast<size_t>(len), stdin);
    body.resize(got);
    return body;
}

int main()
{
    // 只播一次随机种子。原来是在 set_token() 里每个请求播一次，
    // 同一个请求内根本无法体现随机性
    std::srand(static_cast<unsigned int>(std::time(nullptr)));

    AppConfig cfg;
    if (!loadConfig(cfg))
    {
        LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "load config failed\n");
        return -1;
    }
    // 只打库名，不打数据库密码（原实现把密码明文写进了日志）
    LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "config loaded, db=%s\n", cfg.mysqlDb.c_str());

    LoginService service(cfg);

    // 阻塞等待用户连接。这是一个常驻进程，会一直跑下去
    while (FCGI_Accept() >= 0)
    {
        printf("Content-type: text/html\r\n\r\n");

        /*
         * 每个请求都必须包在 try 里。
         * C++ 里如果异常逃出 main，会调用 std::terminate() 直接终止进程 ——
         * 对一个所有用户共享的常驻 FastCGI 进程来说，等于一个坏请求就能
         * 把整个登录服务打死，是实打实的拒绝服务。
         */
        try
        {
            std::string body = readBody();
            if (body.empty())
            {
                LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "empty body\n");
                respond(RespCode::Fail, "fail");
                continue;
            }

            Credentials cred;
            if (!LoginService::parseLoginInfo(body, cred))
            {
                respond(RespCode::Fail, "fail");
                continue;
            }

            // 注意：不要把密码写进日志。原实现这里打印了完整的 pwd
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "login request, user=%s\n", cred.user.c_str());

            if (!service.checkUserPwd(cred))
            {
                respond(RespCode::Fail, "fail");
                continue;
            }

            std::string token = service.createToken(cred.user);
            respond(RespCode::Ok, token);
        }
        catch (const CgiError& e)
        {
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "CgiError: %s\n", e.what());
            respond(RespCode::Fail, "fail");
        }
        catch (const std::exception& e)
        {
            LOG(LOGIN_LOG_MODULE, LOGIN_LOG_PROC, "exception: %s\n", e.what());
            respond(RespCode::Fail, "fail");
        }
    }

    return 0;
}
