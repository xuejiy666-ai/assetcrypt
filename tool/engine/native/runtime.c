#include <jni.h>
#include <android/asset_manager_jni.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "monocypher.h"

/* Patched in-place by AssetCrypt, without changing these exact byte lengths. */
/* Shares raise static extraction cost only; they are not a secret boundary. */
static const volatile unsigned char catalog_share_a[32] = "AC_KEY_MARKER_0123456789ABCDEF01";
static const volatile unsigned char catalog_share_b[32] = "AC_PAD_MARKER_0123456789ABCDEF01";
static const char catalog_path[] = "ac/catalog.bin";
static const char boot_class[] = "assetcrypt/template/Boot";
static const char bridge_class[] = "assetcrypt/template/Bridge";
/* Leading NUL prevents linker string-tail merging and gives the patcher a boundary. */
static const char method_start[] = "\0start";
static const char method_read[] = "\0read";
static const char method_names[] = "\0names";
static const char method_member[] = "\0member";
static const char method_descriptor[] = "\0descriptor";
static const char method_initialize[] = "\0initialize";
#define MAX_CATALOG_BYTES (64u * 1024u * 1024u)
#define MAX_PATH_BYTES 65535u

struct entry {
    char *name;
    char *path;
    uint32_t name_length;
    uint32_t path_length;
    uint64_t size;
    const unsigned char *key;
};
struct catalog {
    unsigned char sealed_hash[32];
    size_t sealed_size;
    unsigned char *plain;
    size_t plain_size;
    struct entry *entries;
    uint32_t count;
};
static _Atomic(struct catalog *) current;
static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
struct member {
    jweak assets;
    struct member *next;
};
static struct member *members;
static pthread_mutex_t members_lock = PTHREAD_MUTEX_INITIALIZER;

static void error(JNIEnv *env, const char *text) {
    if ((*env)->ExceptionCheck(env)) return;
    jclass cls = (*env)->FindClass(env, "java/io/IOException");
    if (cls) {
        (*env)->ThrowNew(env, cls, text);
        (*env)->DeleteLocalRef(env, cls);
    }
}
static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t get64(const unsigned char *p) {
    return (uint64_t)get32(p) | (uint64_t)get32(p + 4) << 32;
}
/* Strict standard UTF-8, not JNI's modified UTF-8. */
static int next_utf8(const unsigned char *p, size_t length, size_t *position, uint32_t *out) {
    if (*position >= length) return 0;
    unsigned char first = p[(*position)++];
    uint32_t value;
    unsigned int extra;
    if (first < 0x80) { *out = first; return first != 0; }
    if (first >= 0xc2 && first <= 0xdf) { value = first & 31u; extra = 1; }
    else if (first >= 0xe0 && first <= 0xef) { value = first & 15u; extra = 2; }
    else if (first >= 0xf0 && first <= 0xf4) { value = first & 7u; extra = 3; }
    else return 0;
    if (length - *position < extra) return 0;
    for (unsigned int i = 0; i < extra; ++i) {
        unsigned char c = p[(*position)++];
        if ((c & 0xc0) != 0x80) return 0;
        value = (value << 6) | (c & 63u);
    }
    if ((extra == 1 && value < 0x80) || (extra == 2 && value < 0x800)
            || (extra == 3 && value < 0x10000) || value > 0x10ffff
            || (value >= 0xd800 && value <= 0xdfff)) return 0;
    *out = value;
    return 1;
}
static int valid_utf8(const unsigned char *p, size_t length) {
    size_t position = 0;
    uint32_t value;
    while (position < length) if (!next_utf8(p, length, &position, &value)) return 0;
    return 1;
}
static int entry_compare(const void *a, const void *b) {
    const struct entry *x = a, *y = b;
    size_t n = x->name_length < y->name_length ? x->name_length : y->name_length;
    int result = memcmp(x->name, y->name, n);
    if (result) return result;
    return (x->name_length > y->name_length) - (x->name_length < y->name_length);
}
static int read_exact(AAsset *asset, unsigned char *buffer, size_t size) {
    size_t pos = 0;
    while (pos < size) {
        size_t count = size - pos;
        if (count > 1024 * 1024) count = 1024 * 1024;
        int n = AAsset_read(asset, buffer + pos, count);
        if (n <= 0) return 0;
        pos += (size_t)n;
    }
    return 1;
}
static void free_catalog(struct catalog *data) {
    if (!data) return;
    if (data->plain) { crypto_wipe(data->plain, data->plain_size); free(data->plain); }
    free(data->entries);
    free(data);
}
static struct catalog *load_catalog(JNIEnv *env, jobject assets) {
    struct catalog *data = calloc(1, sizeof(*data));
    unsigned char *cipher = NULL;
    AAsset *asset = NULL;
    if (!data) goto fail;
    AAssetManager *manager = AAssetManager_fromJava(env, assets);
    if (!manager) goto fail;
    asset = AAssetManager_open(manager, catalog_path, AASSET_MODE_STREAMING);
    if (!asset) goto fail;
    off64_t length = AAsset_getLength64(asset);
    if (length < 44 || length > (off64_t)MAX_CATALOG_BYTES + 40) goto fail;
    size_t size = (size_t)length;
    data->plain_size = size - 40;
    cipher = malloc(size);
    data->plain = malloc(data->plain_size);
    if (!cipher || !data->plain || !read_exact(asset, cipher, size)) goto fail;
    unsigned char key[32];
    for (size_t i = 0; i < sizeof(key); ++i)
        key[i] = catalog_share_a[i] ^ catalog_share_b[i];
    int unlocked = crypto_aead_unlock(data->plain, cipher + 24, key, cipher,
            (const unsigned char *)catalog_path, sizeof(catalog_path) - 1,
            cipher + 40, data->plain_size);
    crypto_wipe(key, sizeof(key));
    if (unlocked) goto fail;
    data->count = get32(data->plain);
    /* Every record needs at least two lengths, size and key (48 bytes). */
    if (data->count > (data->plain_size - 4) / 48
            || data->count > INT_MAX) goto fail;
#if SIZE_MAX < UINT64_MAX
    if (data->count > SIZE_MAX / sizeof(struct entry)) goto fail;
#endif
    if (data->count) {
        data->entries = calloc(data->count, sizeof(struct entry));
        if (!data->entries) goto fail;
    }
    size_t pos = 4;
    for (uint32_t i = 0; i < data->count; ++i) {
        struct entry *item = &data->entries[i];
        if (data->plain_size - pos < 4) goto fail;
        item->name_length = get32(data->plain + pos); pos += 4;
        if (!item->name_length || item->name_length > MAX_PATH_BYTES
                || item->name_length > data->plain_size - pos) goto fail;
        item->name = (char *)data->plain + pos; pos += item->name_length;
        if (!valid_utf8((unsigned char *)item->name, item->name_length)) goto fail;
        if (data->plain_size - pos < 4) goto fail;
        item->path_length = get32(data->plain + pos); pos += 4;
        if (!item->path_length || item->path_length > MAX_PATH_BYTES
                || item->path_length > data->plain_size - pos) goto fail;
        item->path = (char *)data->plain + pos; pos += item->path_length;
        if (!valid_utf8((unsigned char *)item->path, item->path_length)) goto fail;
        if (data->plain_size - pos < 40) goto fail;
        item->size = get64(data->plain + pos);
        /* The serialized size is cached; reuse its first byte to terminate the path. */
        data->plain[pos] = 0; pos += 8;
        if (item->size > INT_MAX || item->size > SIZE_MAX - 40) goto fail;
        item->key = data->plain + pos; pos += 32;
    }
    if (pos != data->plain_size) goto fail;
    if (data->count > 1) qsort(data->entries, data->count, sizeof(struct entry), entry_compare);
    for (uint32_t i = 1; i < data->count; ++i)
        if (!entry_compare(&data->entries[i - 1], &data->entries[i])) goto fail;
    data->sealed_size = size;
    /* Fingerprint only ciphertext whose AEAD authentication and catalog parsing succeeded. */
    crypto_blake2b(data->sealed_hash, sizeof(data->sealed_hash), cipher, size);
    AAsset_close(asset);
    free(cipher);
    return data;
fail:
    if (asset) AAsset_close(asset);
    free(cipher);
    free_catalog(data);
    error(env, "Resource catalog authentication, format or read failed");
    return NULL;
}

/* A manager is a member only when it supplies the exact authenticated sealed catalog.
 * Weak identity references do not retain Activity resources. Cache successes only:
 * a manager populated later with addAssetPath must be allowed to try again. */
static AAssetManager *authenticated_manager(JNIEnv *env, jobject assets, const struct catalog *data) {
    if (!assets || (*env)->ExceptionCheck(env)) return NULL;
    AAssetManager *manager = AAssetManager_fromJava(env, assets);
    if (!manager || (*env)->ExceptionCheck(env)) return NULL;
    pthread_mutex_lock(&members_lock);
    struct member **link = &members;
    while (*link) {
        struct member *item = *link;
        if ((*env)->IsSameObject(env, item->assets, NULL)) {
            *link = item->next;
            (*env)->DeleteWeakGlobalRef(env, item->assets);
            free(item);
        } else if ((*env)->IsSameObject(env, item->assets, assets)) {
            pthread_mutex_unlock(&members_lock);
            return manager;
        } else {
            link = &item->next;
        }
    }
    AAsset *asset = AAssetManager_open(manager, catalog_path, AASSET_MODE_STREAMING);
    int matches = 0;
    if (asset && AAsset_getLength64(asset) == (off64_t)data->sealed_size) {
        crypto_blake2b_ctx hash;
        unsigned char buffer[4096], digest[32];
        crypto_blake2b_init(&hash, sizeof(digest));
        size_t remaining = data->sealed_size;
        while (remaining) {
            size_t count = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
            if (!read_exact(asset, buffer, count)) break;
            crypto_blake2b_update(&hash, buffer, count);
            remaining -= count;
        }
        crypto_blake2b_final(&hash, digest);
        matches = !remaining && !crypto_verify32(digest, data->sealed_hash);
    }
    if (asset) AAsset_close(asset);
    if (matches) {
        struct member *item = malloc(sizeof(*item));
        if (!item) {
            error(env, "Resource manager membership allocation failed");
            matches = 0;
        } else {
            item->assets = (*env)->NewWeakGlobalRef(env, assets);
            if (!item->assets) {
                free(item);
                error(env, "Resource manager membership reference failed");
                matches = 0;
            } else {
                item->next = members;
                members = item;
            }
        }
    }
    pthread_mutex_unlock(&members_lock);
    return matches ? manager : NULL;
}
static jboolean member(JNIEnv *env, jclass cls, jobject assets) {
    (void)cls;
    struct catalog *data = atomic_load_explicit(&current, memory_order_acquire);
    if (!data) { error(env, "Resource catalog is not initialized"); return JNI_FALSE; }
    return authenticated_manager(env, assets, data) ? JNI_TRUE : JNI_FALSE;
}

static unsigned char *java_utf8(JNIEnv *env, jstring text, size_t *length) {
    if (!text) {
        jclass cls = (*env)->FindClass(env, "java/lang/NullPointerException");
        if (cls) { (*env)->ThrowNew(env, cls, "path"); (*env)->DeleteLocalRef(env, cls); }
        return NULL;
    }
    jsize count = (*env)->GetStringLength(env, text);
    if ((size_t)count > MAX_PATH_BYTES) return NULL;
    const jchar *chars = (*env)->GetStringChars(env, text, NULL);
    if (!chars) return NULL;
    unsigned char *bytes = malloc((size_t)count * 3 + 1);
    if (!bytes) { (*env)->ReleaseStringChars(env, text, chars); error(env, "Resource path allocation failed"); return NULL; }
    size_t pos = 0;
    for (jsize i = 0; i < count; ++i) {
        uint32_t value = chars[i];
        if (value >= 0xd800 && value <= 0xdbff) {
            if (i + 1 >= count || chars[i + 1] < 0xdc00 || chars[i + 1] > 0xdfff) goto invalid;
            value = 0x10000 + ((value - 0xd800) << 10) + (chars[++i] - 0xdc00);
        } else if (value >= 0xdc00 && value <= 0xdfff) goto invalid;
        if (!value) goto invalid;
        if (value < 0x80) bytes[pos++] = value;
        else if (value < 0x800) { bytes[pos++] = 0xc0 | (value >> 6); bytes[pos++] = 0x80 | (value & 63); }
        else if (value < 0x10000) {
            bytes[pos++] = 0xe0 | (value >> 12); bytes[pos++] = 0x80 | ((value >> 6) & 63); bytes[pos++] = 0x80 | (value & 63);
        } else {
            bytes[pos++] = 0xf0 | (value >> 18); bytes[pos++] = 0x80 | ((value >> 12) & 63);
            bytes[pos++] = 0x80 | ((value >> 6) & 63); bytes[pos++] = 0x80 | (value & 63);
        }
    }
    (*env)->ReleaseStringChars(env, text, chars);
    bytes[pos] = 0; *length = pos;
    return bytes;
invalid:
    (*env)->ReleaseStringChars(env, text, chars); free(bytes);
    return NULL; /* Cannot match a standard UTF-8 ZIP entry; let the original API handle it. */
}
static jstring utf8_string(JNIEnv *env, const unsigned char *bytes, size_t length) {
    jchar *chars = malloc((length ? length : 1) * sizeof(jchar));
    if (!chars) { error(env, "Resource names allocation failed"); return NULL; }
    size_t pos = 0, count = 0;
    uint32_t value;
    while (pos < length) {
        if (!next_utf8(bytes, length, &pos, &value)) { free(chars); error(env, "Resource name encoding failed"); return NULL; }
        if (value < 0x10000) chars[count++] = value;
        else { value -= 0x10000; chars[count++] = 0xd800 | (value >> 10); chars[count++] = 0xdc00 | (value & 1023); }
    }
    jstring result = (*env)->NewString(env, chars, (jsize)count);
    free(chars);
    return result;
}
static jbyteArray read_resource(JNIEnv *env, jclass cls, jobject assets, jstring name) {
    (void)cls;
    struct catalog *data = atomic_load_explicit(&current, memory_order_acquire);
    if (!data) { error(env, "Resource catalog is not initialized"); return NULL; }
    AAssetManager *manager = authenticated_manager(env, assets, data);
    if (!manager) return NULL;
    size_t requested_length = 0;
    unsigned char *requested = java_utf8(env, name, &requested_length);
    if (!requested) return NULL;
    struct entry key = {.name = (char *)requested, .name_length = (uint32_t)requested_length};
    const struct entry *item = data->count ? bsearch(&key, data->entries, data->count, sizeof(struct entry), entry_compare) : NULL;
    free(requested);
    if (!item) return NULL;
    /* Never substitute the bootstrap manager for the caller's asset namespace. */
    AAsset *asset = AAssetManager_open(manager, item->path, AASSET_MODE_STREAMING);
    size_t size = (size_t)item->size, sealed_size = size + 40;
    unsigned char *cipher = NULL;
    jbyteArray result = NULL;
    if (!asset || AAsset_getLength64(asset) != (off64_t)sealed_size) goto fail;
    cipher = malloc(sealed_size);
    if (!cipher || !read_exact(asset, cipher, sealed_size)) goto fail;
    if (crypto_aead_unlock(cipher + 40, cipher + 24, item->key, cipher,
            (const unsigned char *)item->path, item->path_length, cipher + 40, size)) goto fail;
    result = (*env)->NewByteArray(env, (jsize)size);
    if (result && size) (*env)->SetByteArrayRegion(env, result, 0, (jsize)size, (const jbyte *)cipher + 40);
    goto done;
fail:
    error(env, "Resource authentication or read failed");
done:
    if (asset) AAsset_close(asset);
    if (cipher) { crypto_wipe(cipher, sealed_size); free(cipher); }
    return result;
}
static jobjectArray list_names(JNIEnv *env, jclass cls) {
    (void)cls;
    struct catalog *data = atomic_load_explicit(&current, memory_order_acquire);
    if (!data) { error(env, "Resource catalog is not initialized"); return NULL; }
    jclass string = (*env)->FindClass(env, "java/lang/String");
    if (!string) return NULL;
    jobjectArray result = (*env)->NewObjectArray(env, (jsize)data->count, string, NULL);
    (*env)->DeleteLocalRef(env, string);
    for (uint32_t i = 0; result && i < data->count; ++i) {
        jstring value = utf8_string(env, (const unsigned char *)data->entries[i].name, data->entries[i].name_length);
        if (!value) return NULL;
        (*env)->SetObjectArrayElement(env, result, (jsize)i, value);
        (*env)->DeleteLocalRef(env, value);
        if ((*env)->ExceptionCheck(env)) return NULL;
    }
    return result;
}
static jint descriptor(JNIEnv *env, jclass cls, jbyteArray data) {
    (void)cls;
    if (!data) { error(env, "Missing resource bytes"); return -1; }
    int fd = (int)syscall(__NR_memfd_create, "asset", 1);
    if (fd < 0) { error(env, "Memory descriptor creation failed"); return -1; }
    jsize size = (*env)->GetArrayLength(env, data);
    unsigned char buffer[4096];
    for (jsize pos = 0; pos < size;) {
        jsize count = size - pos < (jsize)sizeof(buffer) ? size - pos : (jsize)sizeof(buffer);
        (*env)->GetByteArrayRegion(env, data, pos, count, (jbyte *)buffer);
        if ((*env)->ExceptionCheck(env)) goto fail;
        for (jsize off = 0; off < count;) {
            ssize_t n = write(fd, buffer + off, (size_t)(count - off));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) goto fail;
            off += (jsize)n;
        }
        pos += count;
    }
    crypto_wipe(buffer, sizeof(buffer));
    if (lseek(fd, 0, SEEK_SET) >= 0) return fd;
fail:
    crypto_wipe(buffer, sizeof(buffer)); close(fd);
    error(env, "Memory descriptor write failed");
    return -1;
}
static void initialize(JNIEnv *env, jclass cls, jobject base) {
    (void)cls;
    if (!base) { error(env, "Missing application context"); return; }
    pthread_mutex_lock(&init_lock);
    struct catalog *data = atomic_load_explicit(&current, memory_order_acquire);
    if (!data) {
        jclass context = (*env)->FindClass(env, "android/content/Context");
        jmethodID get_assets = context ? (*env)->GetMethodID(env, context, "getAssets", "()Landroid/content/res/AssetManager;") : NULL;
        jobject assets = get_assets ? (*env)->CallObjectMethod(env, base, get_assets) : NULL;
        if (context) (*env)->DeleteLocalRef(env, context);
        if (assets && !(*env)->ExceptionCheck(env)) data = load_catalog(env, assets);
        if (assets) (*env)->DeleteLocalRef(env, assets);
        if (data) atomic_store_explicit(&current, data, memory_order_release);
        else error(env, "Application assets unavailable");
    }
    pthread_mutex_unlock(&init_lock);
    if (!data || (*env)->ExceptionCheck(env)) return;
    jclass bridge = (*env)->FindClass(env, bridge_class);
    if (!bridge) return;
    jmethodID method = (*env)->GetStaticMethodID(env, bridge, method_initialize + 1, "(Landroid/content/Context;)V");
    if (method) (*env)->CallStaticVoidMethod(env, bridge, method, base);
    (*env)->DeleteLocalRef(env, bridge);
}
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass bridge = (*env)->FindClass(env, bridge_class);
    if (!bridge) return JNI_ERR;
    JNINativeMethod methods[] = {
        {(char *)method_read + 1, "(Landroid/content/res/AssetManager;Ljava/lang/String;)[B", (void *)read_resource},
        {(char *)method_names + 1, "()[Ljava/lang/String;", (void *)list_names},
        {(char *)method_member + 1, "(Landroid/content/res/AssetManager;)Z", (void *)member},
        {(char *)method_descriptor + 1, "([B)I", (void *)descriptor}
    };
    int status = (*env)->RegisterNatives(env, bridge, methods, sizeof(methods) / sizeof(methods[0]));
    (*env)->DeleteLocalRef(env, bridge);
    if (status) return JNI_ERR;
    jclass boot = (*env)->FindClass(env, boot_class);
    if (!boot) return JNI_ERR;
    JNINativeMethod start = {(char *)method_start + 1, "(Landroid/content/Context;)V", (void *)initialize};
    status = (*env)->RegisterNatives(env, boot, &start, 1);
    (*env)->DeleteLocalRef(env, boot);
    return status ? JNI_ERR : JNI_VERSION_1_6;
}
