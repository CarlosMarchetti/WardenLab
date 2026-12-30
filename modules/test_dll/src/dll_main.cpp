// test_dll.dll: cliente JNI sem CRT (importa so KERNEL32.dll).
// Executa no DllMain e sempre retorna TRUE, mesmo sem JVM ou alvo.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <jni.h>
#include "warden/ipc.h"

extern "C" {
void* memset(void* dst, int c, size_t n) {
    unsigned char* p = static_cast<unsigned char*>(dst);
    while (n--) *p++ = static_cast<unsigned char>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    unsigned char* a = static_cast<unsigned char*>(dst);
    const unsigned char* b = static_cast<const unsigned char*>(src);
    while (n--) *a++ = *b++;
    return dst;
}
}

namespace {

constexpr size_t kLineCap = 4096;
constexpr size_t kAckCap = 256;

char g_line[kLineCap];
char* g_pos = g_line;

void put(const char* s) {
    while (*s && g_pos < g_line + kLineCap - 2) *g_pos++ = *s++;
}
void put_u64(unsigned long long v) {
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    } while (v);
    while (n--) *g_pos++ = tmp[n];
}
void put_i64(long long v) {
    if (v < 0) {
        *g_pos++ = '-';
        put_u64(static_cast<unsigned long long>(-(v + 1)) + 1ULL);
    } else {
        put_u64(static_cast<unsigned long long>(v));
    }
}
void put_hex(unsigned long long v) {
    static const char* digits = "0123456789ABCDEF";
    put("0x");
    bool on = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        unsigned d = static_cast<unsigned>((v >> shift) & 0xF);
        if (d || on || shift == 0) {
            *g_pos++ = digits[d];
            on = true;
        }
    }
}
void put_kv(const char* key, const char* value) { put(" "); put(key); put("="); put(value); }
void put_kvu(const char* key, unsigned long long value) { put(" "); put(key); put("="); put_u64(value); }
void put_kvi(const char* key, long long value) { put(" "); put(key); put("="); put_i64(value); }
void put_kvh(const char* key, unsigned long long value) { put(" "); put(key); put("="); put_hex(value); }

template <typename T>
T proc_cast(FARPROC raw) {
    return reinterpret_cast<T>(reinterpret_cast<void (*)()>(raw));
}

struct Outcome {
    DWORD pid = 0;
    DWORD tid = 0;
    HMODULE hmod = nullptr;
    jint loader = 0;
    ULONGLONG tick = 0;
    const char* stage = "init";
    const char* lookup = "none";
    ULONGLONG jvm = 0;
    ULONGLONG getvms = 0;
    jint getenv_code = 0;
    bool attached = false;
    ULONGLONG cls = 0;
    ULONGLONG mid = 0;
    char ack[kAckCap] = {};
    bool has_ack = false;
};

void write_log(const Outcome& o, DWORD reason) {
    g_pos = g_line;
    put_kvu("proto", warden::ipc::kProtocolVersion);
    put_kvu("pid", o.pid);
    put_kvu("tid", o.tid);
    put_kvh("hmod", reinterpret_cast<ULONGLONG>(o.hmod));
    put_kvu("loader", static_cast<unsigned long long>(o.loader));
    put_kvu("reason", reason);
    put_kv("stage", o.stage);
    put_kv("lookup", o.lookup);
    put_kvh("jvm", o.jvm);
    put_kvh("getvms", o.getvms);
    put_kvi("getenv", static_cast<long long>(o.getenv_code));
    put_kvu("attached", o.attached ? 1 : 0);
    put_kvh("cls", o.cls);
    put_kvh("mid", o.mid);
    if (o.has_ack) put_kv("ack", o.ack);
    put("\n");

    wchar_t path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, path);
    if (!n || n >= MAX_PATH) return;

    const wchar_t* prefix = warden::ipc::kLogPrefix;
    DWORD plen = 0;
    while (prefix[plen]) ++plen;
    if (static_cast<size_t>(n) + plen + 16 >= MAX_PATH) return;
    for (DWORD i = 0; i < plen; ++i) path[n++] = prefix[i];

    wchar_t digits[12];
    int dc = 0;
    DWORD v = o.pid;
    do {
        digits[dc++] = static_cast<wchar_t>(L'0' + (v % 10));
        v /= 10;
    } while (v);
    while (dc--) path[n++] = digits[dc];

    for (DWORD i = 0; warden::ipc::kLogSuffix[i]; ++i) path[n++] = warden::ipc::kLogSuffix[i];
    path[n] = 0;

    HANDLE f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(f, g_line, static_cast<DWORD>(g_pos - g_line), &written, nullptr);
    CloseHandle(f);
}

// FindClass falha em thread nativa sem frame Java; cai para o context class loader.
jclass resolve_target_class(JNIEnv* env, const char** lookup) {
    jclass cls = env->FindClass(warden::ipc::kTargetClassSlash);
    if (cls) {
        *lookup = "findclass";
        return cls;
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    *lookup = "context_loader";

    jclass thread_cls = env->FindClass("java/lang/Thread");
    if (!thread_cls) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    jmethodID current = env->GetStaticMethodID(thread_cls, "currentThread", "()Ljava/lang/Thread;");
    jmethodID get_ccl = env->GetMethodID(thread_cls, "getContextClassLoader", "()Ljava/lang/ClassLoader;");
    if (!current || !get_ccl) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(thread_cls);
        return nullptr;
    }

    jobject th = env->CallStaticObjectMethod(thread_cls, current);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        th = nullptr;
    }
    jobject cl = th ? env->CallObjectMethod(th, get_ccl) : nullptr;
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        cl = nullptr;
    }
    if (!cl) {
        jclass cl_cls = env->FindClass("java/lang/ClassLoader");
        if (cl_cls) {
            jmethodID sys = env->GetStaticMethodID(cl_cls, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
            if (sys) cl = env->CallStaticObjectMethod(cl_cls, sys);
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(cl_cls);
        }
    }

    jclass out = nullptr;
    if (cl) {
        jclass cl_cls = env->FindClass("java/lang/ClassLoader");
        if (cl_cls) {
            jmethodID load = env->GetMethodID(cl_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
            if (load) {
                jstring name = env->NewStringUTF(warden::ipc::kTargetClassDotted);
                if (name) {
                    out = static_cast<jclass>(env->CallObjectMethod(cl, load, name));
                    if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                        out = nullptr;
                    }
                    env->DeleteLocalRef(name);
                }
            }
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(cl_cls);
        }
        env->DeleteLocalRef(cl);
    }
    if (th) env->DeleteLocalRef(th);
    env->DeleteLocalRef(thread_cls);
    return out;
}

} // namespace

// System.out.println para aparecer no console do processo alvo.
void send_message_to_java_stdout(JNIEnv* env, const char* message) {
    jclass system_cls = env->FindClass("java/lang/System");
    if (!system_cls) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    jfieldID out_fid = env->GetStaticFieldID(system_cls, "out", "Ljava/io/PrintStream;");
    if (!out_fid) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(system_cls);
        return;
    }
    jobject out = env->GetStaticObjectField(system_cls, out_fid);
    if (!out) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(system_cls);
        return;
    }
    jclass ps_cls = env->FindClass("java/io/PrintStream");
    if (!ps_cls) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(out);
        env->DeleteLocalRef(system_cls);
        return;
    }
    jmethodID println_mid = env->GetMethodID(ps_cls, "println", "(Ljava/lang/String;)V");
    if (!println_mid) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(ps_cls);
        env->DeleteLocalRef(out);
        env->DeleteLocalRef(system_cls);
        return;
    }
    jstring jmsg = env->NewStringUTF(message);
    if (jmsg) {
        env->CallVoidMethod(out, println_mid, jmsg);
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(jmsg);
    }
    env->DeleteLocalRef(ps_cls);
    env->DeleteLocalRef(out);
    env->DeleteLocalRef(system_cls);
}

extern "C" BOOL WINAPI DllMain(HMODULE hmod, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;

    Outcome o;
    o.pid = GetCurrentProcessId();
    o.tid = GetCurrentThreadId();
    o.hmod = hmod;
    o.tick = GetTickCount64();

    HMODULE self = nullptr;
    BOOL listed = GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(&DllMain), &self);
    o.loader = listed ? warden::ipc::kLoaderClassic : warden::ipc::kLoaderManualMap;

    HMODULE jvm = GetModuleHandleW(L"jvm.dll");
    o.jvm = reinterpret_cast<ULONGLONG>(jvm);
    if (!jvm) {
        o.stage = "no_jvm";
        write_log(o, reason);
        return TRUE;
    }

    typedef jint(JNICALL * GetCreatedVmsFn)(JavaVM**, jsize, jsize*);
    GetCreatedVmsFn getvms = proc_cast<GetCreatedVmsFn>(GetProcAddress(jvm, "JNI_GetCreatedJavaVMs"));
    o.getvms = reinterpret_cast<ULONGLONG>(getvms);
    if (!getvms) {
        o.stage = "no_getvms";
        write_log(o, reason);
        return TRUE;
    }

    JavaVM* vm = nullptr;
    jsize count = 0;
    if (getvms(&vm, 1, &count) != JNI_OK || count < 1 || !vm) {
        o.stage = "no_vm";
        write_log(o, reason);
        return TRUE;
    }

    JNIEnv* env = nullptr;
    jint jni_status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    o.getenv_code = jni_status;
    bool attached_now = false;
    if (jni_status == JNI_EDETACHED) {
        jni_status = vm->AttachCurrentThread(reinterpret_cast<void**>(&env), nullptr);
        attached_now = true;
        o.attached = true;
        o.getenv_code = jni_status;
        if (jni_status != JNI_OK || !env) {
            o.stage = "attach_fail";
            write_log(o, reason);
            return TRUE;
        }
    } else if (jni_status != JNI_OK || !env) {
        o.stage = "getenv_fail";
        write_log(o, reason);
        return TRUE;
    }

    jclass cls = resolve_target_class(env, &o.lookup);
    o.cls = reinterpret_cast<ULONGLONG>(cls);
    if (!cls) {
        o.stage = "no_class";
        send_message_to_java_stdout(env, "test_dll.dll injetada no Minecraft!");
        if (attached_now) vm->DetachCurrentThread();
        write_log(o, reason);
        return TRUE;
    }

    jmethodID mid = env->GetStaticMethodID(cls, warden::ipc::kTargetMethod, warden::ipc::kTargetSignature);
    if (!mid && env->ExceptionCheck()) env->ExceptionClear();
    o.mid = reinterpret_cast<ULONGLONG>(mid);
    if (!mid) {
        o.stage = "no_method";
        env->DeleteLocalRef(cls);
        if (attached_now) vm->DetachCurrentThread();
        write_log(o, reason);
        return TRUE;
    }

    jstring note = env->NewStringUTF(warden::ipc::kDllNote);
    jstring ack = nullptr;
    if (note) {
        ack = static_cast<jstring>(env->CallStaticObjectMethod(
            cls, mid,
            static_cast<jint>(warden::ipc::kProtocolVersion),
            static_cast<jint>(o.pid),
            static_cast<jint>(o.tid),
            static_cast<jint>(o.loader),
            static_cast<jlong>(reinterpret_cast<ULONGLONG>(hmod)),
            static_cast<jlong>(o.tick),
            note));
    }
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        o.stage = "call_exception";
    } else if (!ack) {
        o.stage = "ack_null";
    } else {
        const char* utf = env->GetStringUTFChars(ack, nullptr);
        if (utf) {
            size_t i = 0;
            for (; utf[i] && i + 1 < kAckCap; ++i) o.ack[i] = utf[i];
            o.ack[i] = 0;
            o.has_ack = true;
            env->ReleaseStringUTFChars(ack, utf);
            o.stage = "ack";
        } else {
            if (env->ExceptionCheck()) env->ExceptionClear();
            o.stage = "ack_chars_fail";
        }
    }

    if (ack) env->DeleteLocalRef(ack);
    if (note) env->DeleteLocalRef(note);
    env->DeleteLocalRef(cls);
    if (attached_now) vm->DetachCurrentThread();
    write_log(o, reason);
    return TRUE;
}
