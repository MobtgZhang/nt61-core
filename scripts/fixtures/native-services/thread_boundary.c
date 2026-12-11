typedef unsigned long long u64;
typedef unsigned int u32;

extern u64 ntcall(u64 number, const u64 *arguments);
#if defined(__riscv)
extern int thread_pointer_round_trip(u64 expected_last_error);
#endif

#if defined(__x86_64__)
#define WINAPI __attribute__((ms_abi))
#else
#define WINAPI
#endif

extern const struct {
    u32 (WINAPI *get_last_error)(void);
    void (WINAPI *set_last_error)(u32);
    u32 (WINAPI *tls_alloc)(void);
    u32 (WINAPI *tls_free)(u32);
    u64 (WINAPI *tls_get)(u32);
    u32 (WINAPI *tls_set)(u32, u64);
} fixture_iat;

static u32 call(u64 service, u64 first, u64 second, u64 third, u64 fourth, u64 fifth) {
    u64 arguments[17];
    volatile u64 *slots = arguments;
    slots[0] = first;
    slots[1] = second;
    slots[2] = third;
    slots[3] = fourth;
    slots[4] = fifth;
    for (unsigned index = 5; index < 17; ++index) slots[index] = 0;
    return (u32)ntcall(service, arguments);
}

static void print(const char *text) {
    while (*text) call(0x202, (unsigned char)*text++, 0, 0, 0, 0);
}

static void park(void) __attribute__((noreturn));
static void park(void) {
    for (;;) __asm__ volatile ("" ::: "memory");
}

static void require(int condition, const char *stage) {
    if (condition) return;
    print(stage);
    print("\r\n[NATIVE-THREAD] FAIL\r\n");
    park();
}

static void print_hex(u64 value, unsigned digits) {
    char text[17];
    for (unsigned index = 0; index < digits; ++index)
        text[index] = "0123456789abcdef"[(value >> (4 * (digits - index - 1))) & 15];
    text[digits] = 0;
    print(text);
}

static void tls_observations(void) {
    static const u32 slots[] = {0, 64, 0, 0, 64, 64, 1087, 1087, 1088, 1088, 0xffffffffU, 0xffffffffU};
    const u32 set_cases = 0x554, marker = 0xff823456U;
    const u64 value = 0xabcdef0187654321ULL;
    for (unsigned index = 0; index < sizeof(slots) / sizeof(slots[0]); ++index) {
        int set = (set_cases >> index) & 1;
        fixture_iat.set_last_error(marker);
        u64 result = set ? fixture_iat.tls_set(slots[index], value) : fixture_iat.tls_get(slots[index]);
        u32 error = fixture_iat.get_last_error();
        print("[NATIVE-TLS] ");
        print_hex(index, 2);
        print(" ");
        print_hex(result, 16);
        print(" ");
        print_hex(error, 8);
        print("\r\n");
        require(result == (index >= 8 || index < 2 ? 0 : (set ? 1 : value))
                && error == (index >= 8 ? 87 : (set ? marker : 0)), "TLS slot behavior");
    }
}

static void dynamic_tls(void) {
    const u32 exhausted = 0xffffffffU, error_marker = 0xff823456U;
    const u64 value = 0xabcdef0187654321ULL;
    u32 indices[1088];
    tls_observations();
    fixture_iat.set_last_error(error_marker);
#if defined(__riscv)
    require(thread_pointer_round_trip(error_marker), "user thread pointer isolation and preservation");
#endif
    require(fixture_iat.get_last_error() == error_marker, "LastError round trip");
    for (unsigned index = 0; index < 1088; ++index) {
        indices[index] = fixture_iat.tls_alloc();
        require(indices[index] == index, "allocate process TLS slot");
    }
    require(fixture_iat.tls_alloc() == exhausted, "TLS slots are bounded");
    const u32 slot = indices[1087];
    require(fixture_iat.tls_get(slot) == 0 && fixture_iat.get_last_error() == 0,
            "new TLS slot is zero and clears LastError");
    fixture_iat.set_last_error(error_marker);
    require(fixture_iat.tls_set(slot, value) && fixture_iat.get_last_error() == error_marker,
            "TLS set preserves LastError on success");
    require(fixture_iat.tls_get(slot) == value && fixture_iat.get_last_error() == 0,
            "TLS preserves pointer-width bits and clears LastError");
    require(fixture_iat.tls_free(slot) && fixture_iat.tls_alloc() == slot
            && fixture_iat.tls_get(slot) == 0, "reallocated TLS slot does not expose stale data");
    require(!fixture_iat.tls_set(exhausted, value) && fixture_iat.get_last_error() == 87,
            "TLS set rejects an out-of-range index");
    require(fixture_iat.tls_get(exhausted) == 0 && fixture_iat.get_last_error() == 87,
            "TLS get reports an out-of-range index");
    for (unsigned index = 0; index < 1088; ++index) {
        require(fixture_iat.tls_free(indices[index]), "free process TLS slot");
    }
    print("[NATIVE-THREAD] Kernel32 dynamic TLS and last error passed\r\n");
}

void fixture_main(void) {
    const u32 invalid_handle = 0xc0000008, access_denied = 0xc0000022;
    const u32 invalid_cid = 0xc000000b, not_implemented = 0xc0000002;
    const u32 info_length_mismatch = 0xc0000004;
    const u32 access_violation = 0xc0000005, no_token = 0xc0000120;
    const u32 query_information = 0x0040, suspend_resume = 0x0002;
    const u32 token_query = 0x0008, token_duplicate = 0x0002, token_type_class = 8;
    const u64 current = (u64)-2;
    const u64 current_process = (u64)-1;
    u64 basic[7] = {0, 0, 0, 0, 0, 0, 0x0123456789abcdefULL};
    u32 length = 0;
    require(call(0x22, current, 0, (u64)basic, 40, (u64)&length) == info_length_mismatch
            && length == 0 && basic[0] == 0, "short ThreadBasicInformation");
    require(call(0x22, current, 0, (u64)basic, 48, (u64)&length) == 0
            && length == 48 && basic[2] > 4 && basic[3] != 0
            && basic[6] == 0x0123456789abcdefULL, "PE32+ ThreadBasicInformation");
    print("[NATIVE-THREAD] basic information layout passed\r\n");

    u64 cid[2] = {basic[2], basic[3]};
    u64 handle = 0;
    require(call(0xfe, (u64)&handle, query_information, 0, (u64)cid, 0) == 0 && handle != 0,
            "open calling thread");
    require(call(0x22, handle, 0, (u64)basic, 48, (u64)&length) == 0
            && basic[2] == cid[0] && basic[3] == cid[1], "query opened calling thread");
    u64 zero_timeout = 0;
    require(call(1, handle, 0, (u64)&zero_timeout, 0, 0) == access_denied,
            "query handle lacks synchronize access");
    u32 suspend_count = 0x12345678;
    require(call(0x4f, handle, (u64)&suspend_count, 0, 0, 0) == access_denied
            && suspend_count == 0x12345678, "query handle lacks suspend/resume access");
    require(call(0x0c, handle, 0, 0, 0, 0) == 0, "close calling thread handle");
    require(call(0x22, handle, 0, (u64)basic, 48, (u64)&length) == invalid_handle,
            "closed thread handle is invalid");
    handle = 0;
    cid[0] = 4;
    require(call(0xfe, (u64)&handle, query_information, 0, (u64)cid, 0) == access_denied
            && handle == 0, "thread open is restricted to the calling process");
    cid[0] = basic[2];
    cid[1] = basic[3];
    require(call(0xfe, (u64)&handle, 0x00100000, 0, (u64)cid, 0) == 0 && handle != 0,
            "open calling thread for wait");
    require(call(1, handle, 0, (u64)&zero_timeout, 0, 0) == 0x102,
            "the live thread object is unsignaled");
    require(call(0x0c, handle, 0, 0, 0, 0) == 0, "close wait handle");
    handle = 0;
    cid[1] = 0;
    require(call(0xfe, (u64)&handle, query_information, 0, (u64)cid, 0) == invalid_cid
            && handle == 0, "invalid thread identity is not opened");
    print("[NATIVE-THREAD] handle access and lifetime passed\r\n");

    cid[1] = basic[3];
    require(call(0xfe, (u64)&handle, suspend_resume, 0, (u64)cid, 0) == 0 && handle != 0,
            "open a suspend/resume handle");
    require(call(0x4f, handle, (u64)&suspend_count, 0, 0, 0) == not_implemented
            && suspend_count == 0x12345678, "unavailable resume leaves output unchanged");
    require(call(0x0c, handle, 0, 0, 0, 0) == 0, "close suspend/resume handle");
    print("[NATIVE-THREAD] unsupported operation fails closed passed\r\n");

    u64 process_basic[6];
    process_basic[0] = 0;
    cid[1] = 0;
    require(call(0x23, (u64)&handle, 0x00100000, 0, (u64)cid, 0) == 0,
            "open process with only synchronize access");
    length = 0;
    require(call(0x16, handle, 0, (u64)process_basic, sizeof(process_basic), (u64)&length) == access_denied
            && length == 0 && process_basic[0] == 0, "process handle lacks query rights");
    u64 token = 0;
    require(call(0xf9, handle, token_query, (u64)&token, 0, 0) == access_denied && token == 0,
            "process token open requires process query rights");
    require(call(0x2d, handle, token_query, 0, (u64)&token, 0) == access_denied && token == 0,
            "extended process token open requires process query rights");
    require(call(0x0c, handle, 0, 0, 0, 0) == 0, "close synchronize-only process handle");
    require(call(0x23, (u64)&handle, 0x0400, 0, (u64)cid, 0) == 0,
            "open process with query access");
    require(call(0x16, handle, 0, (u64)process_basic, sizeof(process_basic), (u64)&length) == 0
            && length == sizeof(process_basic) && process_basic[4] == cid[0], "query opened process");
    require(call(0xf9, handle, token_query, (u64)&token, 0, 0) == 0 && token != 0,
            "open primary token using query process handle");
    require(call(0x0c, handle, 0, 0, 0, 0) == 0, "close query process handle");
    print("[NATIVE-THREAD] process query access passed\r\n");

    u32 token_type = 0;
    length = 0;
    require(call(0x1e, token, token_type_class, (u64)&token_type, sizeof(token_type), (u64)&length) == 0
            && token_type == 1 && length == sizeof(token_type), "query the primary token");
    u64 token_user[4];
    require(call(0x1e, token, 1, (u64)token_user, sizeof(token_user), (u64)&length) == 0
            && length == sizeof(token_user) && token_user[0] == (u64)&token_user[2]
            && token_user[2] == 0x0500000000000201ULL && token_user[3] == 0x0000022100000020ULL,
            "primary token reports the boot user's SID rather than LocalSystem");
    require(call(0x0c, token, 0, 0, 0, 0) == 0, "close query token handle");
    require(call(0x1e, token, token_type_class, (u64)&token_type, sizeof(token_type), (u64)&length) == invalid_handle,
            "closed token handle is invalid");
    token = 0;
    require(call(0x2d, current_process, token_duplicate, 0, (u64)&token, 0) == 0 && token != 0,
            "extended token open accepts current process pseudo-handle");
    token_type = 0;
    length = 0;
    require(call(0x1e, token, token_type_class, (u64)&token_type, sizeof(token_type), (u64)&length) == access_denied
            && token_type == 0 && length == 0, "token handle retains requested access only");
    require(call(0x0c, token, 0, 0, 0, 0) == 0, "close duplicate-only token handle");
    require(call(0xf9, current_process, token_query, 0, 0, 0) == access_violation,
            "process token output must be writable user memory");
    token = 0;
    require(call(0x21, current, token_query, 0, (u64)&token, 0) == no_token && token == 0,
            "thread without an impersonation token cannot open one");
    require(call(0x2c, current, token_query, 0, 0, (u64)&token) == no_token && token == 0,
            "extended thread token open does not substitute a primary token");
    print("[NATIVE-THREAD] token access and lifetime passed\r\n");
    dynamic_tls();
    require(call(0x29, 0, 0, 0, 0, 0) == 0xc0000008u,
            "invalid process handle does not terminate caller");
    cid[1] = basic[3];
    require(call(0xfe, (u64)&handle, query_information, 0, (u64)cid, 0) == 0,
            "open a query-only thread handle before termination");
    require(call(0x50, handle, 0, 0, 0, 0) == access_denied,
            "thread termination requires THREAD_TERMINATE");
    require(call(0x0c, handle, 0, 0, 0, 0) == 0, "close query-only thread handle");
    require(call(0xfe, (u64)&handle, 1, 0, (u64)cid, 0) == 0,
            "open the only thread for termination");
    print("[NATIVE-THREAD] PASS\r\n");
    call(0x50, handle, 0x61e117u, 0, 0, 0);
    print("[NATIVE-THREAD] FAIL NtTerminateThread returned\r\n");
    park();
}
