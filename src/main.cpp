#include <jni.h>
#include <unistd.h>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>
#include <android/log.h>
#include "zygisk.hpp"

#define TAG "ModelSpoof"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

static const char *CONFIG_PATH = "/data/adb/model_spoof/config.txt";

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
        LOGI("spoof dipasang untuk %s", fields[0].c_str());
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
