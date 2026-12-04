/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Host build tool: writes the classes.dex (format 035) that holds the three Java classes the app needs,
 *
 *   public final class org.z23.nativeapp.NodeService extends android.app.Service {
 *       static { System.loadLibrary("z23android"); }
 *       public NodeService() { super(); }
 *       public IBinder onBind(Intent i) { return null; }
 *       public int onStartCommand(Intent i, int flags, int id) { return start(this, id); }
 *       private static native int start(Service service, int id);
 *   }
 *
 *   public final class org.z23.nativeapp.KeyPrompt extends BiometricPrompt.AuthenticationCallback
 *       implements TextView.OnEditorActionListener {
 *       public KeyPrompt() { super(); }
 *       public native void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result);
 *       public native void onAuthenticationError(int code, CharSequence text);
 *       public native boolean onEditorAction(TextView view, int action, KeyEvent event);
 *   }
 *
 *   public final class org.z23.nativeapp.ShareActivity extends android.app.Activity {
 *       static { System.loadLibrary("z23android"); }
 *       public void onCreate(Bundle state) { super.onCreate(state); shareCreate(); }
 *       public void onActivityResult(int request, int result, Intent data) { if (shareResultNative(request, result, data) != 0) finish(); }
 *       private native void shareCreate();
 *       private native int shareResultNative(int request, int result, Intent data);
 *   }
 *
 * KeyPrompt supplies native callbacks for the device key prompt and editor action. The respective
 * native modules register their methods with RegisterNatives after loading the class.
 * The output is deterministic. Usage: dexgen <output.dex> */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { DEX_MAX = 4096, HEADER_SIZE = 0x70, NO_INDEX = -1 };

/* String ids, in modified-UTF-8 byte order as the format requires. */
enum {
    S_CLINIT, S_INIT, S_I, S_IIIL, S_ILI, S_ILII, S_LL, S_ACTIVITY, S_SERVICE, S_INTENT, S_CALLBACK, S_RESULT,
    S_BUNDLE, S_IBINDER, S_KEYEVENT, S_EDITORLISTENER, S_TEXTVIEW, S_CHARSEQ, S_STRING, S_SYSTEM,
    S_KEYPROMPT, S_NODE, S_SHARE, S_V, S_VIIL, S_VIL, S_VL, S_Z, S_ZLIL, S_FINISH, S_LOADLIB, S_ONACTIVITY,
    S_ONERROR, S_ONSUCCEEDED, S_ONBIND, S_ONCREATE, S_ONEDITOR, S_ONSTART, S_SHARECREATE,
    S_SHARENATIVERESULT, S_START, S_LIB, S_COUNT
};
static const char *const strings[S_COUNT] = {
    "<clinit>", "<init>", "I", "IIIL", "ILI", "ILII", "LL", "Landroid/app/Activity;", "Landroid/app/Service;",
    "Landroid/content/Intent;", "Landroid/hardware/biometrics/BiometricPrompt$AuthenticationCallback;",
    "Landroid/hardware/biometrics/BiometricPrompt$AuthenticationResult;", "Landroid/os/Bundle;",
    "Landroid/os/IBinder;", "Landroid/view/KeyEvent;", "Landroid/widget/TextView$OnEditorActionListener;",
    "Landroid/widget/TextView;", "Ljava/lang/CharSequence;", "Ljava/lang/String;", "Ljava/lang/System;",
    "Lorg/z23/nativeapp/KeyPrompt;", "Lorg/z23/nativeapp/NodeService;", "Lorg/z23/nativeapp/ShareActivity;",
    "V", "VIIL", "VIL", "VL", "Z", "ZLIL", "finish", "loadLibrary", "onActivityResult", "onAuthenticationError",
    "onAuthenticationSucceeded", "onBind", "onCreate", "onEditorAction", "onStartCommand", "shareCreate",
    "shareResultNative", "start", "z23android"
};

/* Type ids, ascending by string id. */
enum { T_I, T_ACTIVITY, T_SERVICE, T_INTENT, T_CALLBACK, T_RESULT, T_BUNDLE, T_IBINDER, T_KEYEVENT,
       T_EDITORLISTENER, T_TEXTVIEW, T_CHARSEQ, T_STRING, T_SYSTEM, T_KEYPROMPT, T_NODE, T_SHARE, T_V, T_Z, T_COUNT };
static const uint8_t type_string[T_COUNT] = {
    S_I, S_ACTIVITY, S_SERVICE, S_INTENT, S_CALLBACK, S_RESULT, S_BUNDLE, S_IBINDER, S_KEYEVENT,
    S_EDITORLISTENER, S_TEXTVIEW, S_CHARSEQ, S_STRING, S_SYSTEM, S_KEYPROMPT, S_NODE, S_SHARE, S_V, S_Z
};

/* Parameter lists referenced by prototypes. */
enum { L_NONE = -1, L_STRING, L_SERVICE_I, L_INTENT, L_INTENT_II, L_I_CHARSEQ, L_RESULT, L_BUNDLE,
       L_II_INTENT, L_EDITOR_ARGS, L_EDITOR_INTERFACE, L_COUNT };
static const struct { uint8_t count; uint8_t types[3]; } lists[L_COUNT] = {
    { 1, { T_STRING } }, { 2, { T_SERVICE, T_I } }, { 1, { T_INTENT } }, { 3, { T_INTENT, T_I, T_I } },
    { 2, { T_I, T_CHARSEQ } }, { 1, { T_RESULT } }, { 1, { T_BUNDLE } }, { 3, { T_I, T_I, T_INTENT } },
    { 3, { T_TEXTVIEW, T_I, T_KEYEVENT } }, { 1, { T_EDITORLISTENER } }
};

/* Prototypes, ascending by return type, then parameter types. */
enum { P_I_II_INTENT, P_I_SERVICE_I, P_I_INTENT_II, P_IBINDER_INTENT, P_V, P_V_II_INTENT, P_V_I_CHARSEQ, P_V_RESULT,
       P_V_BUNDLE, P_V_STRING, P_Z_EDITOR, P_COUNT };
static const struct { uint8_t shorty, ret; int8_t list; } protos[P_COUNT] = {
    { S_IIIL, T_I, L_II_INTENT }, { S_ILI, T_I, L_SERVICE_I }, { S_ILII, T_I, L_INTENT_II }, { S_LL, T_IBINDER, L_INTENT },
    { S_V, T_V, L_NONE }, { S_VIIL, T_V, L_II_INTENT }, { S_VIL, T_V, L_I_CHARSEQ },
    { S_VL, T_V, L_RESULT }, { S_VL, T_V, L_BUNDLE }, { S_VL, T_V, L_STRING }, { S_ZLIL, T_Z, L_EDITOR_ARGS }
};

/* Methods, ascending by class, then name, then prototype. */
enum { M_ACTIVITY_INIT, M_ACTIVITY_FINISH, M_ACTIVITY_ONCREATE, M_SERVICE_INIT, M_CALLBACK_INIT, M_LOADLIB, M_KP_INIT,
       M_KP_ERROR, M_KP_SUCCEEDED, M_KP_EDITOR, M_CLINIT, M_INIT, M_ONBIND, M_ONSTART, M_START,
       M_SHARE_CLINIT, M_SHARE_INIT, M_SHARE_RESULT, M_ONCREATE, M_SHARE_CREATE, M_SHARE_NATIVE_RESULT, M_COUNT };
static const struct { uint8_t cls, proto, name; } methods[M_COUNT] = {
    { T_ACTIVITY, P_V, S_INIT }, { T_ACTIVITY, P_V, S_FINISH }, { T_ACTIVITY, P_V_BUNDLE, S_ONCREATE },
    { T_SERVICE, P_V, S_INIT }, { T_CALLBACK, P_V, S_INIT }, { T_SYSTEM, P_V_STRING, S_LOADLIB },
    { T_KEYPROMPT, P_V, S_INIT }, { T_KEYPROMPT, P_V_I_CHARSEQ, S_ONERROR }, { T_KEYPROMPT, P_V_RESULT, S_ONSUCCEEDED },
    { T_KEYPROMPT, P_Z_EDITOR, S_ONEDITOR },
    { T_NODE, P_V, S_CLINIT }, { T_NODE, P_V, S_INIT }, { T_NODE, P_IBINDER_INTENT, S_ONBIND },
    { T_NODE, P_I_INTENT_II, S_ONSTART }, { T_NODE, P_I_SERVICE_I, S_START },
    { T_SHARE, P_V, S_CLINIT }, { T_SHARE, P_V, S_INIT }, { T_SHARE, P_V_II_INTENT, S_ONACTIVITY },
    { T_SHARE, P_V_BUNDLE, S_ONCREATE }, { T_SHARE, P_V, S_SHARECREATE }, { T_SHARE, P_I_II_INTENT, S_SHARENATIVERESULT }
};

/* Dalvik bytecode. */
static const uint16_t code_clinit[] = { 0x001a, S_LIB, 0x1071, M_LOADLIB, 0x0000, 0x000e };
static const uint16_t code_service_init[] = { 0x1070, M_SERVICE_INIT, 0x0000, 0x000e };
static const uint16_t code_activity_init[] = { 0x1070, M_ACTIVITY_INIT, 0x0000, 0x000e };
static const uint16_t code_kp_init[] = { 0x1070, M_CALLBACK_INIT, 0x0000, 0x000e };
static const uint16_t code_onbind[] = { 0x0012, 0x0011 };
static const uint16_t code_onstart[] = { 0x2071, M_START, 0x0041, 0x000a, 0x000f };
static const uint16_t code_share_create[] = { 0x206f, M_ACTIVITY_ONCREATE, 0x0010, 0x1070, M_SHARE_CREATE, 0x0000, 0x000e };
static const uint16_t code_share_result[] = { 0x4070, M_SHARE_NATIVE_RESULT, 0x4321, 0x000a, 0x0038, 0x0005, 0x106e, M_ACTIVITY_FINISH, 0x0001, 0x000e };
enum { C_CLINIT, C_SERVICE_INIT, C_ACTIVITY_INIT, C_KP_INIT, C_ONBIND, C_ONSTART, C_SHARE_CREATE, C_SHARE_RESULT, C_COUNT };
static const struct { uint16_t regs, ins, outs, units; const uint16_t *insns; } codes[C_COUNT] = {
    { 1, 0, 1, 6, code_clinit }, { 1, 1, 1, 4, code_service_init }, { 1, 1, 1, 4, code_activity_init },
    { 1, 1, 1, 4, code_kp_init }, { 3, 2, 0, 2, code_onbind }, { 5, 4, 2, 5, code_onstart },
    { 2, 2, 2, 7, code_share_create }, { 5, 4, 4, 10, code_share_result }
};

enum { ACC_PUBLIC = 0x1, ACC_PRIVATE = 0x2, ACC_STATIC = 0x8, ACC_FINAL = 0x10, ACC_NATIVE = 0x100,
       ACC_CONSTRUCTOR = 0x10000 };

/* Output cursor over a fixed buffer; overflow is sticky. */
struct out { uint8_t b[DEX_MAX]; uint32_t n; bool over; };

static void put(struct out *o, uint32_t v, unsigned bytes)
{
    if (o->n + bytes > DEX_MAX) { o->over = true; return; }
    for (unsigned i = 0; i < bytes; ++i) o->b[o->n++] = (uint8_t)(v >> (8 * i));
}
static void patch32(struct out *o, uint32_t at, uint32_t v)
{
    if (at + 4 > o->n) { o->over = true; return; }
    for (unsigned i = 0; i < 4; ++i) o->b[at + i] = (uint8_t)(v >> (8 * i));
}
static void uleb(struct out *o, uint32_t v)
{
    do { uint8_t byte = v & 0x7f; v >>= 7; put(o, byte | (v ? 0x80 : 0), 1); } while (v);
}
static void align4(struct out *o) { put(o, 0, (4 - (o->n & 3)) & 3); }

uint32_t dexgen_adler32(const uint8_t *p, size_t n)
{
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < n; ++i) { a = (a + p[i]) % 65521; b = (b + a) % 65521; }
    return b << 16 | a;
}

static uint32_t rol(uint32_t v, unsigned s) { return v << s | v >> (32 - s); }
static void sha1_block(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 16; ++i) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; ++i) {
        uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 || i >= 60 ? b ^ c ^ d : (b & c) | (b & d) | (c & d);
        uint32_t k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6;
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}
void dexgen_sha1(const uint8_t *p, size_t n, uint8_t digest[20])
{
    uint32_t h[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    size_t whole = n & ~(size_t)63;
    for (size_t i = 0; i < whole; i += 64) sha1_block(h, p + i);
    uint8_t tail[128] = { 0 };
    size_t rest = n - whole, len = rest < 56 ? 64 : 128;
    memcpy(tail, p + whole, rest);
    tail[rest] = 0x80;
    for (int i = 0; i < 8; ++i) tail[len - 1 - i] = (uint8_t)(((uint64_t)n * 8) >> (8 * i));
    for (size_t i = 0; i < len; i += 64) sha1_block(h, tail + i);
    for (int i = 0; i < 20; ++i) digest[i] = (uint8_t)(h[i / 4] >> (24 - 8 * (i % 4)));
}

static void emit_ids(struct out *o, uint32_t at[2], uint32_t params[P_COUNT])
{
    for (int i = 0; i < S_COUNT; ++i) put(o, 0, 4);
    at[0] = o->n;
    for (int i = 0; i < T_COUNT; ++i) put(o, type_string[i], 4);
    at[1] = o->n;
    for (int i = 0; i < P_COUNT; ++i) {
        put(o, protos[i].shorty, 4); put(o, protos[i].ret, 4);
        params[i] = o->n; put(o, 0, 4);
    }
}
static void emit_strings(struct out *o, uint32_t ids_at)
{
    for (int i = 0; i < S_COUNT; ++i) {
        patch32(o, ids_at + 4 * (uint32_t)i, o->n);
        size_t len = strlen(strings[i]);
        uleb(o, (uint32_t)len);
        for (size_t j = 0; j <= len; ++j) put(o, (uint8_t)strings[i][j], 1);
    }
}
static void emit_lists(struct out *o, const uint32_t params[P_COUNT], uint32_t *first, uint32_t *interface_at)
{
    uint32_t at[L_COUNT];
    align4(o); *first = o->n;
    for (int i = 0; i < L_COUNT; ++i) {
        align4(o); at[i] = o->n;
        put(o, lists[i].count, 4);
        for (int j = 0; j < lists[i].count; ++j) put(o, lists[i].types[j], 2);
    }
    for (int i = 0; i < P_COUNT; ++i)
        if (protos[i].list != L_NONE) patch32(o, params[i], at[protos[i].list]);
    *interface_at = at[L_EDITOR_INTERFACE];
}
static void emit_code(struct out *o, uint32_t at[C_COUNT])
{
    for (int i = 0; i < C_COUNT; ++i) {
        align4(o); at[i] = o->n;
        put(o, codes[i].regs, 2); put(o, codes[i].ins, 2); put(o, codes[i].outs, 2); put(o, 0, 2);
        put(o, 0, 4); put(o, codes[i].units, 4);
        for (int j = 0; j < codes[i].units; ++j) put(o, codes[i].insns[j], 2);
    }
}
struct member { uint8_t method; uint32_t flags; int8_t code; };
/* Direct methods then virtual methods, each as method-index delta, flags and code offset. */
static void emit_members(struct out *o, const struct member *list, int count, const uint32_t code[C_COUNT])
{
    int previous = 0;
    for (int i = 0; i < count; ++i) {
        uleb(o, (uint32_t)(list[i].method - previous)); previous = list[i].method;
        uleb(o, list[i].flags); uleb(o, list[i].code < 0 ? 0 : code[list[i].code]);
    }
}
/* The class_data_item of each class, in class definition order; at[] receives their offsets. */
static void emit_class_data(struct out *o, const uint32_t code[C_COUNT], uint32_t at[3])
{
    static const struct member node_direct[] = {
        { M_CLINIT, ACC_STATIC | ACC_CONSTRUCTOR, C_CLINIT }, { M_INIT, ACC_PUBLIC | ACC_CONSTRUCTOR, C_SERVICE_INIT },
        { M_START, ACC_PRIVATE | ACC_STATIC | ACC_NATIVE, -1 }
    }, node_virtual[] = { { M_ONBIND, ACC_PUBLIC, C_ONBIND }, { M_ONSTART, ACC_PUBLIC, C_ONSTART } },
    prompt_direct[] = { { M_KP_INIT, ACC_PUBLIC | ACC_CONSTRUCTOR, C_KP_INIT } },
    prompt_virtual[] = { { M_KP_ERROR, ACC_PUBLIC | ACC_NATIVE, -1 }, { M_KP_SUCCEEDED, ACC_PUBLIC | ACC_NATIVE, -1 },
                         { M_KP_EDITOR, ACC_PUBLIC | ACC_NATIVE, -1 } },
    share_direct[] = { { M_SHARE_CLINIT, ACC_STATIC | ACC_CONSTRUCTOR, C_CLINIT },
                       { M_SHARE_INIT, ACC_PUBLIC | ACC_CONSTRUCTOR, C_ACTIVITY_INIT },
                       { M_SHARE_CREATE, ACC_PRIVATE | ACC_NATIVE, -1 },
                       { M_SHARE_NATIVE_RESULT, ACC_PRIVATE | ACC_NATIVE, -1 } },
    share_virtual[] = { { M_SHARE_RESULT, ACC_PUBLIC, C_SHARE_RESULT }, { M_ONCREATE, ACC_PUBLIC, C_SHARE_CREATE } };
    at[0] = o->n;
    uleb(o, 0); uleb(o, 0); uleb(o, 3); uleb(o, 2);
    emit_members(o, node_direct, 3, code); emit_members(o, node_virtual, 2, code);
    at[1] = o->n;
    uleb(o, 0); uleb(o, 0); uleb(o, 1); uleb(o, 3);
    emit_members(o, prompt_direct, 1, code); emit_members(o, prompt_virtual, 3, code);
    at[2] = o->n;
    uleb(o, 0); uleb(o, 0); uleb(o, 4); uleb(o, 2);
    emit_members(o, share_direct, 4, code); emit_members(o, share_virtual, 2, code);
}
struct section { uint16_t type; uint32_t size, offset; };
static void emit_map(struct out *o, const struct section *s, int count)
{
    align4(o);
    put(o, (uint32_t)count, 4);
    for (int i = 0; i < count; ++i) {
        put(o, s[i].type, 2); put(o, 0, 2); put(o, s[i].size, 4); put(o, s[i].offset, 4);
    }
}
/* s holds the header, string, type, prototype, method and class definition sections in that order. */
static void emit_header(struct out *o, const struct section *s, uint32_t map, uint32_t class_def, uint32_t data)
{
    memcpy(o->b, "dex\n035", 8);
    patch32(o, 32, o->n); patch32(o, 36, HEADER_SIZE); patch32(o, 40, 0x12345678);
    patch32(o, 52, map);
    for (int i = 0; i < 2; ++i) { patch32(o, 56 + 8 * (uint32_t)i, s[i + 1].size); patch32(o, 60 + 8 * (uint32_t)i, s[i + 1].offset); }
    patch32(o, 72, s[3].size); patch32(o, 76, s[3].offset);
    patch32(o, 88, s[4].size); patch32(o, 92, s[4].offset);
    patch32(o, 96, s[5].size); patch32(o, 100, class_def);
    patch32(o, 104, o->n - data); patch32(o, 108, data);
}

/* Builds the dex into out and returns its size, or 0 when cap is too small. */
size_t dexgen_build(uint8_t *out, size_t cap)
{
    static struct out o;
    uint32_t params[P_COUNT], code[C_COUNT], ids[2], lists_at, interface_at, class_data[3];
    memset(&o, 0, sizeof(o));
    for (int i = 0; i < HEADER_SIZE; ++i) put(&o, 0, 1);
    uint32_t string_ids = o.n;
    emit_ids(&o, ids, params);
    uint32_t method_ids = o.n;
    for (int i = 0; i < M_COUNT; ++i) { put(&o, methods[i].cls, 2); put(&o, methods[i].proto, 2); put(&o, methods[i].name, 4); }
    uint32_t class_def = o.n;
    static const struct { uint8_t cls, super; } defs[3] = {
        { T_NODE, T_SERVICE }, { T_KEYPROMPT, T_CALLBACK }, { T_SHARE, T_ACTIVITY }
    };
    for (int i = 0; i < 3; ++i) {
        put(&o, defs[i].cls, 4); put(&o, ACC_PUBLIC | ACC_FINAL, 4); put(&o, defs[i].super, 4); put(&o, 0, 4);
        put(&o, (uint32_t)NO_INDEX, 4); put(&o, 0, 4); put(&o, 0, 4); put(&o, 0, 4);
    }
    uint32_t data = o.n, string_data = o.n;
    emit_strings(&o, string_ids);
    emit_lists(&o, params, &lists_at, &interface_at);
    patch32(&o, class_def + 32 + 12, interface_at);
    emit_code(&o, code);
    emit_class_data(&o, code, class_data);
    for (uint32_t i = 0; i < 3; ++i) patch32(&o, class_def + 32 * i + 24, class_data[i]);
    uint32_t map = (o.n + 3) & ~3u;
    const struct section sections[] = {
        { 0x0000, 1, 0 }, { 0x0001, S_COUNT, string_ids }, { 0x0002, T_COUNT, ids[0] },
        { 0x0003, P_COUNT, ids[1] }, { 0x0005, M_COUNT, method_ids }, { 0x0006, 3, class_def },
        { 0x2002, S_COUNT, string_data }, { 0x1001, L_COUNT, lists_at }, { 0x2001, C_COUNT, code[0] },
        { 0x2000, 3, class_data[0] }, { 0x1000, 1, map }
    };
    emit_map(&o, sections, (int)(sizeof(sections) / sizeof(sections[0])));
    emit_header(&o, sections, map, class_def, data);
    if (o.over || o.n > cap) return 0;
    dexgen_sha1(o.b + 32, o.n - 32, o.b + 12);
    patch32(&o, 8, dexgen_adler32(o.b + 12, o.n - 12));
    memcpy(out, o.b, o.n);
    return o.n;
}

#ifndef DEXGEN_NO_MAIN
int main(int argc, char **argv)
{
    static uint8_t dex[DEX_MAX];
    if (argc != 2) { fputs("usage: dexgen <output.dex>\n", stderr); return 2; }
    size_t n = dexgen_build(dex, sizeof(dex));
    FILE *f = n ? fopen(argv[1], "wb") : NULL;
    bool ok = f && fwrite(dex, 1, n, f) == n;
    if (f && fclose(f) != 0) ok = false;
    if (!ok) { fprintf(stderr, "dexgen: Could not save the app setup file to %s. Check that the folder exists, is writable, and has free space, then try again.\n", argv[1]); return 1; }
    return 0;
}
#endif
