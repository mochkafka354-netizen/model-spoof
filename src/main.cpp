#include <jni.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <android/log.h>
#include "zygisk.hpp"

#define TAG "ModelSpoof"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

static const char *CONFIG_PATH = "/data/adb/model_spoof/config.txt";

typedef void (*prop_cb_t)(void *, const char *, const char *, uint32_t);

static std::map<std::string, std::string> g_props;
static int (*orig_prop_get)(const char *, char *) = nullptr;
static void (*orig_read_cb)(const void *, prop_cb_t, void *) = nullptr;

struct CbCtx { prop_cb_t cb; void *cookie; };

static int my_prop_get(const char *name, char *value) {
    if (name && value) {
        auto it = g_props.find(name);
        if (it != g_props.end()) {
            strncpy(value, it->second.c_str(), 91);
            value[91] = '\0';
            return (int) strlen(value);
        }
    }
    return orig_prop_get ? orig_prop_get(name, value) : 0;
}

static void wrap_cb(void *c, const char *name, const char *value, uint32_t serial) {
    CbCtx *x = (CbCtx *) c;
    if (name) {
        auto it = g_props.find(name);
        if (it != g_props.end()) value = it->second.c_str();
    }
    x->cb(x->cookie, name, value, serial);
}

static void my_read_cb(const void *pi, prop_cb_t cb, void *cookie) {
    if (!orig_read_cb) return;
    CbCtx x{cb, cookie};
    orig_read_cb(pi, wrap_cb, &x);
}

static bool write_all(int fd, const void *b, size_t n) {
    const char *p = (const char *) b;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return false;
        p += w; n -= w;
    }
    return true;
}

static bool read_all(int fd, void *b, size_t n) {
    char *p = (char *) b;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return false;
        p += r; n -= r;
    }
    return true;
}

static bool send_str(int fd, const std::string &s) {
    uint32_t len = s.size();
    return write_all(fd, &len, sizeof(len)) && (len == 0 || write_all(fd, s.data(), len));
}

static bool recv_str(int fd, std::string &s) {
    uint32_t len = 0;
    if (!read_all(fd, &len, sizeof(len)) || len > 4096) return false;
    s.assign(len, '\0');
    return len == 0 || read_all(fd, &s[0], len);
}

static std::vector<std::string> split(const std::string &s, char d) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == d) { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}

static void companion_handler(int fd) {
    std::string pkg;
    if (!recv_str(fd, pkg)) return;
    std::string result, line;
    std::ifstream f(CONFIG_PATH);
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        auto p = split(line, '|');
        if (p.size() >= 2 && p[0] == pkg) { result = line; break; }
    }
    send_str(fd, result);
}

static void put_product(const char *suffix, const std::string &v) {
    if (v.empty()) return;
    const char *parts[] = {"", "system.", "vendor.", "odm.", "product."};
    for (auto p : parts) g_props[std::string("ro.product.") + p + suffix] = v;
}

static void build_props(const std::vector<std::string> &f) {
    auto get = [&](size_t i) -> std::string { return i < f.size() ? f[i] : std::string(); };
    put_product("model", get(1));
    put_product("brand", get(2));
    put_product("manufacturer", get(3));
    put_product("device", get(4));
    put_product("name", get(5));
    if (!get(4).empty()) g_props["ro.build.product"] = get(4);
    if (!get(6).empty()) g_props["ro.hardware"] = get(6);
    if (!get(7).empty()) {
        g_props["ro.product.board"] = get(7);
        g_props["ro.board.platform"] = get(7);
    }
    if (!get(8).empty()) g_props["ro.soc.model"] = get(8);
    if (!get(9).empty()) g_props["ro.soc.manufacturer"] = get(9);
}

static int hook_all(zygisk::Api *api) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;
    std::set<std::pair<dev_t, ino_t>> seen;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long s, e, off, ino;
        unsigned maj, mnr;
        char perms[8];
        if (sscanf(line, "%lx-%lx %7s %lx %x:%x %lu", &s, &e, perms, &off, &maj, &mnr, &ino) != 7) continue;
        if (ino == 0) continue;
        dev_t dev = makedev(maj, mnr);
        if (!seen.insert({dev, (ino_t) ino}).second) continue;
        api->pltHookRegister(dev, (ino_t) ino, "__system_property_get",
                             (void *) my_prop_get, (void **) &orig_prop_get);
        api->pltHookRegister(dev, (ino_t) ino, "__system_property_read_callback",
                             (void *) my_read_cb, (void **) &orig_read_cb);
    }
    fclose(fp);
    if (!api->pltHookCommit()) LOGI("pltHookCommit gagal");
    return (int) seen.size();
}

class ModelSpoof : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!args->nice_name) { unload(); return; }
        const char *raw = env->GetStringUTFChars(args->nice_name, nullptr);
        std::string pkg = raw ? raw : "";
        if (raw) env->ReleaseStringUTFChars(args->nice_name, raw);
        size_t c = pkg.find(':');
        if (c != std::string::npos) pkg.resize(c);
        if (pkg.empty()) { unload(); return; }
        LOGI("cek app: %s", pkg.c_str());
        int fd = api->connectCompanion();
        if (fd < 0) { LOGI("companion gagal"); unload(); return; }
        std::string line;
        bool ok = send_str(fd, pkg) && recv_str(fd, line);
        close(fd);
        if (!ok || line.empty()) { unload(); return; }
        fields = split(line, '|');
        active = true;
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!active) return;
        jclass build = env->FindClass("android/os/Build");
        if (!build) { env->ExceptionClear(); return; }
        const char *names[] = {"MODEL", "BRAND", "MANUFACTURER", "DEVICE", "PRODUCT",
                               "HARDWARE", "BOARD", "SOC_MODEL", "SOC_MANUFACTURER"};
        for (size_t i = 0; i < 9; i++) {
            size_t idx = i + 1;
            if (idx >= fields.size() || fields[idx].empty()) continue;
            jfieldID fid = env->GetStaticFieldID(build, names[i], "Ljava/lang/String;");
            if (!fid) { env->ExceptionClear(); continue; }
            jstring s = env->NewStringUTF(fields[idx].c_str());
            env->SetStaticObjectField(build, fid, s);
        }
        build_props(fields);
        int n = hook_all(api);
        LOGI("spoof dipasang untuk %s, hook prop di %d lib, get=%d cb=%d",
             fields[0].c_str(), n, orig_prop_get != nullptr, orig_read_cb != nullptr);
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    bool active = false;
    std::vector<std::string> fields;

    void unload() { api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY); }
};

REGISTER_ZYGISK_MODULE(ModelSpoof)
REGISTER_ZYGISK_COMPANION(companion_handler)
