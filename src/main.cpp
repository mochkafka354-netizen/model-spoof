#include <jni.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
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
#include <sys/stat.h>
#include <android/log.h>
#include "zygisk.hpp"

#define TAG "ModelSpoof"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

static const char *CONFIG_PATH = "/data/adb/model_spoof/config.txt";

typedef void (*prop_cb_t)(void *, const char *, const char *, uint32_t);

static std::map<std::string, std::string> g_props;
static std::string g_cpu_path;
static std::string g_gl_r, g_gl_v;
static bool g_freq = false;
static std::string g_freq_dir;

static int (*orig_prop_get)(const char *, char *) = nullptr;
static void (*orig_read_cb)(const void *, prop_cb_t, void *) = nullptr;
static const unsigned char *(*orig_glGetString)(unsigned int) = nullptr;
static void *(*orig_eglGetProcAddress)(const char *) = nullptr;
static void *(*orig_vkGetInstanceProcAddr)(void *, const char *) = nullptr;
static void (*orig_vkProps)(void *, void *) = nullptr;
static void (*orig_vkProps2)(void *, void *) = nullptr;
static void (*orig_vkProps2KHR)(void *, void *) = nullptr;
static int (*orig_open)(const char *, int, mode_t) = nullptr;
static int (*orig_openat)(int, const char *, int, mode_t) = nullptr;
static FILE *(*orig_fopen)(const char *, const char *) = nullptr;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_seen[96][64];
static int g_seen_n = 0;

static void log_once(const char *kind, const char *what, const char *extra) {
    char key[64];
    snprintf(key, sizeof(key), "%s %s", kind, what ? what : "?");
    bool added = false;
    pthread_mutex_lock(&g_mu);
    bool found = false;
    for (int i = 0; i < g_seen_n; i++) {
        if (strcmp(g_seen[i], key) == 0) { found = true; break; }
    }
    if (!found && g_seen_n < 96) {
        strncpy(g_seen[g_seen_n], key, 63);
        g_seen[g_seen_n][63] = '\0';
        g_seen_n++;
        added = true;
    }
    pthread_mutex_unlock(&g_mu);
    if (added) LOGI("%s %s", key, extra ? extra : "");
}

static bool interesting(const char *n) {
    if (!n) return false;
    return strncmp(n, "glGetString", 11) == 0 ||
           strncmp(n, "vkGetPhysicalDeviceProperties", 29) == 0;
}

static bool is_cpuinfo(const char *p) {
    return p && strcmp(p, "/proc/cpuinfo") == 0;
}

// Kalau path adalah cpuinfo_max_freq / cpuinfo_min_freq milik cpu0..cpu7,
// kembalikan path file palsu di cache app. Kalau bukan, kembalikan nullptr.
static const char *freq_path(const char *p, char *buf, size_t n) {
    if (!g_freq || !p) return nullptr;
    static const char pre[] = "/sys/devices/system/cpu/cpu";
    if (strncmp(p, pre, sizeof(pre) - 1) != 0) return nullptr;
    const char *q = p + sizeof(pre) - 1;
    if (*q < '0' || *q > '7') return nullptr;
    int core = *q - '0';
    q++;
    const char *kind = nullptr;
    if (strcmp(q, "/cpufreq/cpuinfo_max_freq") == 0) kind = "fmax";
    else if (strcmp(q, "/cpufreq/cpuinfo_min_freq") == 0) kind = "fmin";
    else return nullptr;
    snprintf(buf, n, "%s/cache/.%s%d.tmp", g_freq_dir.c_str(), kind, core);
    return buf;
}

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

static void *hook_lookup(const char *name, void *r);

static const unsigned char *my_glGetString(unsigned int name) {
    const unsigned char *r = orig_glGetString ? orig_glGetString(name) : nullptr;
    if (name == 0x1F01) log_once("QUERY", "GL_RENDERER", (const char *) r);
    else if (name == 0x1F00) log_once("QUERY", "GL_VENDOR", (const char *) r);
    else if (name == 0x1F02) log_once("QUERY", "GL_VERSION", (const char *) r);
    if (!g_gl_r.empty()) {
        if (name == 0x1F01) return (const unsigned char *) g_gl_r.c_str();
        if (name == 0x1F00 && !g_gl_v.empty()) return (const unsigned char *) g_gl_v.c_str();
    }
    return r;
}

// Timpa vendorID dan deviceName di struct hasil Vulkan.
// base = 0 untuk Properties, 16 untuk Properties2 (offset field properties).
static void patch_vk(void *props, size_t base) {
    if (g_gl_r.empty() || !props) return;
    char *p = (char *) props + base;
    if (g_gl_v.find("Qualcomm") != std::string::npos) *(uint32_t *) (p + 8) = 0x5143;
    char *nm = p + 20;
    strncpy(nm, g_gl_r.c_str(), 255);
    nm[255] = '\0';
}

static void my_vkProps(void *d, void *p) {
    log_once("QUERY", "VULKAN_PROPERTIES", "dipanggil");
    if (orig_vkProps) orig_vkProps(d, p);
    patch_vk(p, 0);
}

static void my_vkProps2(void *d, void *p) {
    log_once("QUERY", "VULKAN_PROPERTIES2", "dipanggil");
    if (orig_vkProps2) orig_vkProps2(d, p);
    patch_vk(p, 16);
}

static void my_vkProps2KHR(void *d, void *p) {
    log_once("QUERY", "VULKAN_PROPERTIES2KHR", "dipanggil");
    if (orig_vkProps2KHR) orig_vkProps2KHR(d, p);
    patch_vk(p, 16);
}

// Kalau game nyari fungsi lewat egl/vk GetProcAddress, kasih fungsi hook kita.
static void *hook_lookup(const char *name, void *r) {
    if (!name || !r || g_gl_r.empty()) return r;
    if (!strcmp(name, "glGetString")) {
        if (!orig_glGetString) orig_glGetString = (const unsigned char *(*)(unsigned int)) r;
        return (void *) my_glGetString;
    }
    if (!strcmp(name, "vkGetPhysicalDeviceProperties")) {
        if (!orig_vkProps) orig_vkProps = (void (*)(void *, void *)) r;
        return (void *) my_vkProps;
    }
    if (!strcmp(name, "vkGetPhysicalDeviceProperties2")) {
        if (!orig_vkProps2) orig_vkProps2 = (void (*)(void *, void *)) r;
        return (void *) my_vkProps2;
    }
    if (!strcmp(name, "vkGetPhysicalDeviceProperties2KHR")) {
        if (!orig_vkProps2KHR) orig_vkProps2KHR = (void (*)(void *, void *)) r;
        return (void *) my_vkProps2KHR;
    }
    return r;
}

static void *my_eglGetProcAddress(const char *name) {
    if (interesting(name)) log_once("LOOKUP", name, "via eglGetProcAddress");
    void *r = orig_eglGetProcAddress ? orig_eglGetProcAddress(name) : nullptr;
    return hook_lookup(name, r);
}

static void *my_vkGetInstanceProcAddr(void *inst, const char *name) {
    if (interesting(name)) log_once("LOOKUP", name, "via vkGetInstanceProcAddr");
    void *r = orig_vkGetInstanceProcAddr ? orig_vkGetInstanceProcAddr(inst, name) : nullptr;
    return hook_lookup(name, r);
}

static bool path_interesting(const char *p) {
    if (!p) return false;
    return strstr(p, "kgsl") || strstr(p, "mali") || strstr(p, "soc0") ||
           strstr(p, "/gpu") || strstr(p, "adreno") || strstr(p, "cpuinfo");
}

static int my_open(const char *p, int f, mode_t m) {
    if (!orig_open) return -1;
    if (is_cpuinfo(p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via open");
        return orig_open(g_cpu_path.c_str(), f, m);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via open");
        return orig_open(fp, f, m);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via open");
    return orig_open(p, f, m);
}

static int my_openat(int d, const char *p, int f, mode_t m) {
    if (!orig_openat) return -1;
    if (is_cpuinfo(p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via openat");
        return orig_openat(d, g_cpu_path.c_str(), f, m);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via openat");
        return orig_openat(d, fp, f, m);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via openat");
    return orig_openat(d, p, f, m);
}

static FILE *my_fopen(const char *p, const char *m) {
    if (!orig_fopen) return nullptr;
    if (is_cpuinfo(p) && !g_cpu_path.empty()) {
        log_once("OPEN", "cpuinfo", "dialihkan via fopen");
        return orig_fopen(g_cpu_path.c_str(), m);
    }
    char fb[512];
    if (const char *fp = freq_path(p, fb, sizeof(fb))) {
        log_once("OPEN", "freq", "dialihkan via fopen");
        return orig_fopen(fp, m);
    }
    if (path_interesting(p)) log_once("OPEN", p, "via fopen");
    return orig_fopen(p, m);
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

// cpuinfo palsu Snapdragon 8 Elite Gen 5, ditiru persis dari file Hardware Spoof
// (cpuinfo_snapdragon_8_elite_gen_5, 1830 byte). Baris Hardware ditambah belakangan.
static const char *kCpuinfoSM8850 =
    "Processor\t: AArch64 Processor rev 5 (aarch64)\n"
    "processor\t: 0\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x803\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 1\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x803\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 2\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x803\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 3\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x803\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 4\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x802\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 5\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x802\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 6\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x802\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 7\n"
    "BogoMIPS\t: 38.40\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid sve sve2\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0xb\n"
    "CPU part\t: 0x802\n"
    "CPU revision\t: 1\n"
    "\n";

// Bikin salinan /proc/cpuinfo dengan baris Hardware diganti nama chip target.
// Hasilnya ditulis ke folder cache app. Kosong = tidak ada yang di-spoof.
static std::string make_fake_cpuinfo(const std::string &dir, const std::vector<std::string> &f) {
    if (dir.empty()) return "";
    std::string soc = f.size() > 8 ? f[8] : "";
    std::string manu = f.size() > 9 ? f[9] : "";
    if (soc.empty()) return "";
    std::string name;
    if (manu == "QTI") name = "Qualcomm Technologies, Inc ";
    else if (!manu.empty()) name = manu + " ";
    name += soc;
    bool q = (manu == "QTI");

    std::string cache = dir + "/cache";
    mkdir(cache.c_str(), 0771);
    std::string path = cache + "/.cpuinfo.tmp";

    std::string out;
    if (soc.compare(0, 6, "SM8850") == 0) {
        out = kCpuinfoSM8850;
    } else {
        std::ifstream in("/proc/cpuinfo");
        if (!in) return "";
        std::string line;
        while (std::getline(in, line)) {
            if (line.compare(0, 8, "Hardware") == 0) continue;
            if (q && line.compare(0, 15, "CPU implementer") == 0) {
                out += "CPU implementer\t: 0x51\n";
                continue;
            }
            out += line;
            out += "\n";
        }
        in.close();
        while (out.size() >= 2 && out[out.size() - 1] == '\n' && out[out.size() - 2] == '\n')
            out.pop_back();
    }
    out += "Hardware\t: " + name + "\n";

    std::ofstream o(path, std::ios::trunc);
    if (!o) return "";
    o << out;
    o.close();
    if (!o.good() && access(path.c_str(), R_OK) != 0) return "";
    chmod(path.c_str(), 0644);
    return path;
}

// Frekuensi max per core (kHz) untuk chip yang kita kenal. Urutan cpu0..cpu7.
// Angka dari ingatan, bisa dicocokkan lagi. Chip yang nggak ada di sini = nggak di-spoof.
static bool freq_table(const std::string &soc, int *mx) {
    static const int e5[8] = {3628800, 3628800, 3628800, 3628800, 3628800, 3628800, 4608000, 4608000};
    static const int e1[8] = {3532800, 3532800, 3532800, 3532800, 3532800, 3532800, 4320000, 4320000};
    static const int g1[8] = {1804800, 1804800, 1804800, 1804800, 2515200, 2515200, 2515200, 2995200};
    const int *t = nullptr;
    if (soc.compare(0, 6, "SM8850") == 0) t = e5;
    else if (soc.compare(0, 6, "SM8750") == 0) t = e1;
    else if (soc.compare(0, 6, "SM8450") == 0) t = g1;
    if (!t) return false;
    for (int i = 0; i < 8; i++) mx[i] = t[i];
    return true;
}

// Bikin file palsu berisi frekuensi max dan min tiap core di folder cache app.
static bool make_fake_freq(const std::string &dir, const std::vector<std::string> &f) {
    if (dir.empty()) return false;
    std::string soc = f.size() > 8 ? f[8] : "";
    if (soc.empty()) return false;
    int mx[8];
    if (!freq_table(soc, mx)) return false;
    std::string cache = dir + "/cache";
    mkdir(cache.c_str(), 0771);
    for (int i = 0; i < 8; i++) {
        for (int k = 0; k < 2; k++) {
            char path[512];
            snprintf(path, sizeof(path), "%s/.%s%d.tmp", cache.c_str(), k == 0 ? "fmax" : "fmin", i);
            std::ofstream o(path, std::ios::trunc);
            if (!o) return false;
            o << (k == 0 ? mx[i] : 307200) << "\n";
            o.close();
            chmod(path, 0644);
        }
    }
    g_freq_dir = dir;
    return true;
}

static void reg(zygisk::Api *api, dev_t dev, ino_t ino, const char *sym, void *nf, void **of) {
    api->pltHookRegister(dev, ino, sym, nf, of);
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
        ino_t i = (ino_t) ino;
        reg(api, dev, i, "__system_property_get", (void *) my_prop_get, (void **) &orig_prop_get);
        reg(api, dev, i, "__system_property_read_callback", (void *) my_read_cb, (void **) &orig_read_cb);
        reg(api, dev, i, "glGetString", (void *) my_glGetString, (void **) &orig_glGetString);
        reg(api, dev, i, "eglGetProcAddress", (void *) my_eglGetProcAddress, (void **) &orig_eglGetProcAddress);
        reg(api, dev, i, "vkGetInstanceProcAddr", (void *) my_vkGetInstanceProcAddr, (void **) &orig_vkGetInstanceProcAddr);
        reg(api, dev, i, "vkGetPhysicalDeviceProperties", (void *) my_vkProps, (void **) &orig_vkProps);
        reg(api, dev, i, "vkGetPhysicalDeviceProperties2", (void *) my_vkProps2, (void **) &orig_vkProps2);
        reg(api, dev, i, "vkGetPhysicalDeviceProperties2KHR", (void *) my_vkProps2KHR, (void **) &orig_vkProps2KHR);
        reg(api, dev, i, "open", (void *) my_open, (void **) &orig_open);
        reg(api, dev, i, "openat", (void *) my_openat, (void **) &orig_openat);
        reg(api, dev, i, "fopen", (void *) my_fopen, (void **) &orig_fopen);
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
        if (args->app_data_dir) {
            const char *d = env->GetStringUTFChars(args->app_data_dir, nullptr);
            if (d) { data_dir = d; env->ReleaseStringUTFChars(args->app_data_dir, d); }
        }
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
        g_cpu_path = make_fake_cpuinfo(data_dir, fields);
        g_freq = make_fake_freq(data_dir, fields);
        if (fields.size() > 10) g_gl_r = fields[10];
        if (fields.size() > 11) g_gl_v = fields[11];
        int n = hook_all(api);
        LOGI("spoof dipasang untuk %s, hook di %d lib, get=%d cb=%d gl=%d egl=%d vk=%d open=%d fopen=%d cpu=%d freq=%d gpu=%d",
             fields[0].c_str(), n, orig_prop_get != nullptr, orig_read_cb != nullptr,
             orig_glGetString != nullptr, orig_eglGetProcAddress != nullptr,
             orig_vkGetInstanceProcAddr != nullptr || orig_vkProps != nullptr,
             orig_open != nullptr || orig_openat != nullptr, orig_fopen != nullptr,
             !g_cpu_path.empty(), g_freq, !g_gl_r.empty());
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    bool active = false;
    std::vector<std::string> fields;
    std::string data_dir;
    void unload() { api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY); }
};

REGISTER_ZYGISK_MODULE(ModelSpoof)
REGISTER_ZYGISK_COMPANION(companion_handler)
