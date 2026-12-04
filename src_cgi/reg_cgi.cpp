/**
 * @file reg_cgi.cpp
 * @brief   用户注册后台 CGI 程序（C++ 重构版）
 *
 * 由 src_cgi/reg_cgi.c 重构而来。原始版本的问题比登录那个还多，改动点：
 *
 *   1. RAII 管理 MySQL / cJSON 资源，取代原来满地的 goto END 手工清理
 *
 *   2. 三条 SQL 全部加固：user_name 走白名单校验，nick_name / tel / email
 *      走 mysql_real_escape_string。原实现把 5 个字段直接 sprintf 进 SQL，
 *      任何人都能把 where 条件注掉
 *
 *   3. 拼 SQL 改用 std::string。原实现是 char sql_cmd[SQL_MAX_LEN]，
 *      而 SQL_MAX_LEN 只有 512 —— 那条 insert 光模板就占 120 多字节，
 *      剩下 5 个字段随便填长一点就写穿栈
 *
 *   4. JSON 字段两层校验（字段不存在 / 字段存在但不是字符串），
 *      修掉 strcpy(dst, NULL) 造成的段错误
 *
 *   5. 请求体长度上限，修掉 CONTENT_LENGTH 造成的栈溢出
 *
 *   6. 五个字段都做长度和格式校验（原实现只看"在不在"，不看"合不合法"）
 *
 *   7. 不再把用户密码和数据库口令明文写进日志（原实现两处都打了）
 *
 *   8. 盐值改用 getrandom()，并且检查返回值 —— 原实现 read() 的返回值
 *      没判，短读时会把未初始化的栈内存当成盐值用
 *
 *   9. process_result_one 返回 -1（查询失败）不再被当成"用户不存在"
 *      然后继续往库里插
 *
 *  10. 靠唯一索引 + ER_DUP_ENTRY 兜住"先查再插"之间的竞态
 *
 *  11. 任何分支都必定回一个 JSON 给前端。原实现有几条路径什么都不输出，
 *      前端 response.json() 会直接抛异常
 *
 *  12. 配置只在进程启动时读一次
 *
 *  13. 每个请求的异常都在循环内就地捕获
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
#include <cstring>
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
 *
 * 注册用不到 redis / des / base64，所以这里不包含。
 */
extern "C" {
#include "make_log.h"
#include "util_cgi.h"
#include "deal_mysql.h"
#include "cfg.h"
#include "cJSON.h"
#include "md5.h"
}

#define REG_LOG_MODULE "cgi"
#define REG_LOG_PROC   "reg"

/* ------------------------------------------------------------------
 * 各种上限，全部照抄 docker/mysql/init.sql 里的列定义
 * ------------------------------------------------------------------ */
static const size_t MAX_BODY_LEN = 8 * 1024;   // 注册请求体上限（比登录大：5 个字段）

static const size_t MAX_USER_LEN  = 32;   // user_info.user_name  varchar(32)
static const size_t MAX_NICK_LEN  = 32;   // user_info.nick_name  varchar(32)
static const size_t MAX_TEL_LEN   = 16;   // user_info.phone      varchar(16)
static const size_t MAX_EMAIL_LEN = 64;   // user_info.email      varchar(64)

static const size_t MD5_HEX_LEN = 32;     // 前端传上来的是 MD5(明文)，32 位 hex

// 盐值 8 字节 -> 16 位 hex，和原实现保持一致（库表 salt 是 varchar(32)，够放）
static const size_t SALT_BYTES = 8;

/*
 * 返回给前端的 code，直接沿用 include/util_cgi.h 里的全局定义。
 * 前端 picture_bed/src/services/auth.js 认得的就是 0 / 2 / 6 这三个值。
 */
enum class RespCode : int
{
    Ok        = HTTP_RESP_OK,           // 0 注册成功
    Fail      = HTTP_RESP_FAIL,         // 1 注册失败
    UserExist = HTTP_RESP_USER_EXIST,   // 2 用户名已存在
    NickExist = HTTP_RESP_NICK_EXIST,   // 6 昵称已存在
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
            // 常驻进程必须处理这个，否则空闲一夜之后所有注册都会失败。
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
 * 原实现是每个请求都调一次 get_mysql_info()，每次都重新
 * fopen + fread + cJSON_Parse 一遍，纯属浪费。
 *
 * 注册只用得到 MySQL，不需要 Redis，所以这里只留 mysql_* 三个字段。
 * ------------------------------------------------------------------ */
struct AppConfig
{
    std::string mysqlUser;
    std::string mysqlPwd;
    std::string mysqlDb;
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
        LOG(REG_LOG_MODULE, REG_LOG_PROC, "config missing: [%s] %s\n", section, key);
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
        && readCfgStr("mysql", "database", cfg.mysqlDb);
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

// 生成 nbytes 字节的真随机数，返回 hex 字符串（长度 2*nbytes）
static std::string randomHex(size_t nbytes)
{
    std::vector<unsigned char> buf(nbytes, 0);

    /*
     * 原实现是 open("/dev/urandom") + read()，方向是对的，
     * 但 read() 的返回值根本没判 —— 短读（比如信号打断）时
     * 后面那半截 raw[] 就是未初始化的栈内存，等于拿栈上的残留数据当盐值。
     * getrandom() 要么给满，要么直接失败，没有"给一半"这种状态。
     */
    ssize_t got = getrandom(buf.data(), buf.size(), 0);
    if (got != static_cast<ssize_t>(buf.size()))
    {
        // 极老的内核没有 getrandom()，退化成 /dev/urandom
        LOG(REG_LOG_MODULE, REG_LOG_PROC, "getrandom failed, fallback to urandom\n");
        bool ok = false;
        FILE* fp = fopen("/dev/urandom", "rb");
        if (fp != nullptr)
        {
            ok = (fread(buf.data(), 1, buf.size(), fp) == buf.size());
            fclose(fp);
        }
        if (!ok)
        {
            // 真随机拿不到就别假装能注册了，宁可失败也不要发可预测的盐值
            throw CgiError("cannot obtain random bytes for salt");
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

/*
 * 数一个 UTF-8 字符串有多少个"字符"（不是字节）。
 *
 * 为什么要这个：MySQL 的 varchar(32) 数的是字符数不是字节数，
 * 而 std::string::size() 数的是字节数 —— 一个汉字在 UTF-8 里占 3 字节，
 * 所以"梅西梅西…"这种 11 个汉字的昵称，size() 已经是 33 了。
 * 如果拿 size() 去和 32 比，中文昵称会被误判成超长。
 *
 * UTF-8 里，续接字节长这样：10xxxxxx（即 c & 0xC0 == 0x80）。
 * 不是续接字节的，就是一个新字符的开头。
 */
static size_t utf8Length(const std::string& s)
{
    size_t n = 0;
    for (unsigned char c : s)
    {
        if ((c & 0xC0) != 0x80)
        {
            ++n;
        }
    }
    return n;
}

static bool isAllDigits(const std::string& s)
{
    for (char c : s)
    {
        if (std::isdigit(static_cast<unsigned char>(c)) == 0)
        {
            return false;
        }
    }
    return true;
}

// 前端传上来的密码是 MD5(明文)，必须正好是 32 位 hex
static bool isMd5Hex(const std::string& s)
{
    if (s.size() != MD5_HEX_LEN)
    {
        return false;
    }
    for (char c : s)
    {
        if (std::isxdigit(static_cast<unsigned char>(c)) == 0)
        {
            return false;
        }
    }
    return true;
}

/*
 * 用户名白名单校验。
 *
 * ⚠️ 必须和 login_cgi.cpp 里的 isSafeUserName() 保持完全一致！
 * 如果注册这边松、登录那边紧，用户就能注册出一个自己登不上去的账号；
 * 反过来则会给登录留下一个绕过白名单的后门。
 *
 * 原实现这里是纯粹的 "%s" 直拼：
 *     sprintf(sql_cmd, "select * from user_info where user_name = '%s'", user_name);
 * 传一个  x' OR '1'='1  就能注掉条件；更狠的是往 insert 里注，
 * 直接把别人的账号密码改掉。
 */
static bool isSafeUserName(const std::string& s)
{
    if (s.empty() || utf8Length(s) > MAX_USER_LEN)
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

/*
 * 把字符串转义成可以安全放进单引号里的形式。
 *
 * nick_name / phone / email 这三个字段不能像用户名那样用白名单 ——
 * 昵称必须允许中文和表情。所以这里用 MySQL 官方提供的转义函数，
 * 它知道当前连接用的是哪个字符集（我们前面 set names utf8 过），
 * 会把 '  "  \  NUL  换行这些字符全部转义掉。
 *
 * 注意：必须用 mysql_real_escape_string 而不是自己手写 str_replace，
 * 手写版几乎一定会漏掉字符集相关的边界情况（比如 GBK 的宽字节注入）。
 */
static std::string escapeSql(MYSQL* conn, const std::string& in)
{
    if (in.empty())
    {
        return std::string();
    }
    // 最坏情况每个字节都变成 \x 两个字节，再留一个结束符
    std::string out(in.size() * 2 + 1, '\0');
    unsigned long n = mysql_real_escape_string(conn, &out[0], in.c_str(),
                                               static_cast<unsigned long>(in.size()));
    out.resize(n);
    return out;
}

// 取当前本地时间，格式化成 "2026-09-22 15:04:05"
static std::string nowString()
{
    std::time_t t = std::time(nullptr);
    std::tm tmBuf{};

    /*
     * localtime() 返回的是指向一个静态缓冲区的指针，多线程下会被互相覆盖；
     * localtime_r 是自己传缓冲区进去，可重入。这个 FastCGI 进程是单线程的，
     * 用哪个都对，但养成习惯没坏处。
     */
    if (localtime_r(&t, &tmBuf) == nullptr)
    {
        return std::string();
    }

    char buf[TIME_STRING_LEN] = {0};   // TIME_STRING_LEN = 25，见 util_cgi.h
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmBuf) == 0)
    {
        return std::string();
    }
    return std::string(buf);
}

/* ------------------------------------------------------------------
 * 注册业务
 * ------------------------------------------------------------------ */

struct RegisterInfo
{
    std::string user;     // userName
    std::string nick;     // nickName
    std::string pwd;      // firstPwd —— 前端传来的 MD5(明文)，32 位小写 hex
    std::string tel;      // phone
    std::string email;    // email
};

class RegisterService
{
public:
    explicit RegisterService(const AppConfig& cfg)
        : cfg_(cfg),
          mysql_(cfg.mysqlUser, cfg.mysqlPwd, cfg.mysqlDb)
    {
    }

    /*
     * 解析前端发来的注册 JSON：
     *   { "userName":.., "nickName":.., "firstPwd":.., "phone":.., "email":.. }
     * 对应 picture_bed/src/services/auth.js 的 registerUser()。
     */
    static bool parseRegisterInfo(const std::string& body, RegisterInfo& out)
    {
        CJsonPtr root(cJSON_Parse(body.c_str()));
        if (!root)
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "cJSON_Parse failed\n");
            return false;
        }

        return jsonStr(root.get(), "userName", out.user)
            && jsonStr(root.get(), "nickName", out.nick)
            && jsonStr(root.get(), "firstPwd", out.pwd)
            && jsonStr(root.get(), "phone",    out.tel)
            && jsonStr(root.get(), "email",    out.email);
    }

    // 校验通过返回 true；不通过会打出具体是哪个字段不合法（日志里好排查）
    static bool validate(const RegisterInfo& in)
    {
        if (!isSafeUserName(in.user))
        {
            // 这条日志就是 SQL 注入被拦下来的证据
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "illegal user_name, request rejected\n");
            return false;
        }

        if (in.nick.empty() || utf8Length(in.nick) > MAX_NICK_LEN)
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "illegal nick_name length\n");
            return false;
        }

        // 密码必须是前端算好的 MD5。放开这一条等于允许客户端直接往
        // password 列里塞任意内容，后面的加盐哈希就形同虚设了
        if (!isMd5Hex(in.pwd))
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "illegal pwd format (expect 32 hex)\n");
            return false;
        }

        // 手机号、邮箱前端是必填的，但后端宽容一点：允许留空。
        // 只要填了，就必须是正常格式
        if (!in.tel.empty() && (in.tel.size() > MAX_TEL_LEN || !isAllDigits(in.tel)))
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "illegal phone\n");
            return false;
        }

        if (!in.email.empty()
            && (utf8Length(in.email) > MAX_EMAIL_LEN || in.email.find('@') == std::string::npos))
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "illegal email\n");
            return false;
        }

        return true;
    }

    // 注册用户，返回给前端的 code
    RespCode registerUser(const RegisterInfo& info)
    {
        MYSQL* conn = mysql_.get();

        /*
         * 查用户名 / 昵称是否已存在。
         *
         * 用户名已经过白名单，拼进去是安全的；昵称必须转义 ——
         * 原实现这里同样是 %s 直拼，是第二个注入口。
         */
        if (exists("select * from user_info where user_name='" + info.user + "'",
                   "check user_name"))
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "user_name already exists\n");
            return RespCode::UserExist;
        }

        if (exists("select * from user_info where nick_name='" + escapeSql(conn, info.nick) + "'",
                   "check nick_name"))
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "nick_name already exists\n");
            return RespCode::NickExist;
        }

        /*
         * 加盐哈希：MD5(salt + MD5(明文密码))
         *   - info.pwd 就是前端算好的 MD5(明文)
         *   - 这里再拼上盐做一次 MD5，存进 password 列
         *
         * ⚠️ 这个公式必须和 login_cgi.cpp 的 checkUserPwd() 里那句
         *    md5Hex(salt + cred.pwd) == storedHash
         *    完全一致，改一边就必须改另一边。
         */
        std::string salt = randomHex(SALT_BYTES);          // 16 位 hex
        std::string saltedHash = md5Hex(salt + info.pwd);  // 32 位 hex

        /*
         * 拼 INSERT。
         *
         * 原实现是 char sql_cmd[SQL_MAX_LEN]（512 字节）+ sprintf，
         * 而这条语句的模板本身就有 120 多字节，剩下 5 个字段只要
         * 随便有一个填长一点就会写穿栈。这里用 std::string 拼接，
         * 长度由堆自己管，不存在溢出这回事。
         *
         * 拼出来仍然要保证每个值都是安全的：
         *   - info.user  : 白名单过了，只含字母数字下划线
         *   - nick/tel/email : 上面 escapeSql 转义过了
         *   - saltedHash / salt / 时间 : 都是我们自己生成的 hex/数字
         */
        std::string createTime = nowString();
        std::string sql =
            "insert into user_info "
            "(user_name, nick_name, password, salt, phone, email, create_time) values ('"
            + info.user + "', '"
            + escapeSql(conn, info.nick) + "', '"
            + saltedHash + "', '"
            + salt + "', '"
            + escapeSql(conn, info.tel) + "', '"
            + escapeSql(conn, info.email) + "', '"
            + createTime + "')";

        if (mysql_query(conn, sql.c_str()) != 0)
        {
            unsigned int errNo = mysql_errno(conn);

            /*
             * 1062 = ER_DUP_ENTRY，撞唯一索引。
             *
             * 上面那两次 select 和这次 insert 之间不是原子的 ——
             * 同一个名字两个请求同时注册，两边都可能通过 select 检查，
             * 然后一起走到这里。init.sql 里的 uq_user_name / uq_nick_name
             * 是最后一道闸，靠它才能给出正确的错误码而不是"注册失败"。
             */
            if (errNo == 1062)
            {
                const char* msg = mysql_error(conn);
                LOG(REG_LOG_MODULE, REG_LOG_PROC, "duplicate entry: %s\n", msg);
                return (std::strstr(msg, "uq_nick_name") != nullptr)
                           ? RespCode::NickExist
                           : RespCode::UserExist;
            }

            // 注意：这里绝对不能把 sql 打出来 —— 里面含密码哈希和盐值
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "insert failed: %s\n", mysql_error(conn));
            return RespCode::Fail;
        }

        LOG(REG_LOG_MODULE, REG_LOG_PROC, "register ok, user=%s\n", info.user.c_str());
        return RespCode::Ok;
    }

private:
    // 取一个字符串字段，两层校验一次做掉
    static bool jsonStr(cJSON* root, const char* key, std::string& out)
    {
        const cJSON* item = cJSON_GetObjectItem(root, key);

        /*
         * 关键修复：原实现只判了 item == NULL，没判 item->valuestring == NULL。
         * 发一句 {"userName": 123, ...} 这种字段不是字符串的 JSON，
         * valuestring 就是空指针，紧接着的 strcpy(user, NULL)
         * 会让注册服务直接段错误 —— 无需任何凭据的拒绝服务。
         * 这里两层必须都判。
         */
        if (item == nullptr || item->valuestring == nullptr)
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC,
                "missing or non-string field: %s\n", key);
            return false;
        }

        out = item->valuestring;
        return true;
    }

    /*
     * 查库里有没有这条记录。
     *
     * process_result_one 的返回值（见 include/deal_mysql.h）：
     *    0 成功并保存记录集（buf 非空时才会出现）
     *    1 没有记录集
     *    2 有记录集但是没有保存（buf 传 NULL 时的"存在"）
     *   -1 失败
     *
     * 原实现是这样写的：
     *    ret2 = process_result_one(conn, sql_cmd, NULL);
     *    if (ret2 == 2) { 用户已存在 }
     * 然后就不管了 —— 查询失败(-1)和"不存在"(1)被当成同一件事，
     * 于是数据库一出问题，代码会认为用户名没被占用，继续往下 INSERT。
     *
     * 这里只把 1 当成"确定不存在"，其余一律当成硬错误抛出去。
     */
    bool exists(const std::string& sql, const char* what)
    {
        // process_result_one 的入参是 char*（非 const），但它只读 sql_cmd，不会写
        int res = process_result_one(mysql_.get(), cstr(sql), nullptr);
        if (res == 1)
        {
            return false;
        }
        if (res == 2)
        {
            return true;
        }
        throw CgiError(std::string("query failed: ") + what + ", res=" + std::to_string(res));
    }

    AppConfig cfg_;
    MySqlConn mysql_;
};

/*
 * 把结果写回给 web 服务器。
 *
 * 原实现用的是 util_cgi.c 里的 return_status()，它内部 cJSON_Print 出来的
 * 字符串要调用方自己 free()，而原代码在 out == NULL 的分支上干脆什么都不输出，
 * 前端 response.json() 就会抛异常。这里统一走 RAII，任何分支都必定有一个 JSON。
 *
 * 注意这里必须写 printf 而不是 std::printf ——
 * fcgi_stdio.h 把 printf 定义成了 FCGI_printf，只有不带 std:: 的
 * 写法才会走 FCGI 的流；std::printf 会写到真正的标准输出上，静默失效。
 */
static void respond(RespCode code)
{
    CJsonPtr root(cJSON_CreateObject());
    if (!root)
    {
        printf("{\"code\":%d}", static_cast<int>(code));
        return;
    }

    cJSON_AddItemToObject(root.get(), "code", cJSON_CreateNumber(static_cast<int>(code)));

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
    AppConfig cfg;
    if (!loadConfig(cfg))
    {
        LOG(REG_LOG_MODULE, REG_LOG_PROC, "load config failed\n");
        return -1;
    }
    // 只打库名，不打数据库密码（原实现把用户名和口令明文写进了日志）
    LOG(REG_LOG_MODULE, REG_LOG_PROC, "config loaded, db=%s\n", cfg.mysqlDb.c_str());

    RegisterService service(cfg);

    // 阻塞等待用户连接。这是一个常驻进程，会一直跑下去
    while (FCGI_Accept() >= 0)
    {
        printf("Content-type: text/html\r\n\r\n");

        /*
         * 每个请求都必须包在 try 里。
         * C++ 里如果异常逃出 main，会调用 std::terminate() 直接终止进程 ——
         * 对一个所有用户共享的常驻 FastCGI 进程来说，等于一个坏请求就能
         * 把整个注册服务打死，是实打实的拒绝服务。
         */
        try
        {
            std::string body = readBody();
            if (body.empty())
            {
                // 原实现在这里输出的是纯文本 "No data from standard input.<p>"，
                // 前端拿到之后 response.json() 直接抛异常。必须回 JSON
                LOG(REG_LOG_MODULE, REG_LOG_PROC, "empty body\n");
                respond(RespCode::Fail);
                continue;
            }

            RegisterInfo info;
            if (!RegisterService::parseRegisterInfo(body, info))
            {
                respond(RespCode::Fail);
                continue;
            }

            // 注意：不要把密码写进日志。原实现这里打印了完整的 pwd
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "register request, user=%s\n", info.user.c_str());

            if (!RegisterService::validate(info))
            {
                respond(RespCode::Fail);
                continue;
            }

            respond(service.registerUser(info));
        }
        catch (const CgiError& e)
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "CgiError: %s\n", e.what());
            respond(RespCode::Fail);
        }
        catch (const std::exception& e)
        {
            LOG(REG_LOG_MODULE, REG_LOG_PROC, "exception: %s\n", e.what());
            respond(RespCode::Fail);
        }
    }

    return 0;
}
