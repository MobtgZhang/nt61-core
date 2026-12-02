typedef unsigned long long u64;
typedef unsigned int u32;

extern const struct {
    u32 (*query)(u32, void *, u32, u32 *);
    u32 (*close)(u64);
    u64 terminator;
    u64 (*current_process)(void);
    u64 (*current_thread)(void);
    void (*sleep)(u32);
} fixture_iat;

extern u64 ntcall(u64 number, const u64 *arguments);

static void print(const char *text) {
    u64 arguments[17];
    volatile u64 *slots = arguments;
    for (unsigned index = 1; index < 17; ++index) slots[index] = 0;
    while (*text) {
        arguments[0] = (unsigned char)*text++;
        ntcall(0x202, arguments);
    }
}

static u64 query_time(u64 *time) {
    u64 arguments[17];
    volatile u64 *slots = arguments;
    for (unsigned index = 1; index < 17; ++index) slots[index] = 0;
    slots[0] = (u64)time;
    return ntcall(0x57, arguments);
}

static void park(void) __attribute__((noreturn));
static void park(void) {
    for (;;) __asm__ volatile ("" ::: "memory");
}

static void require(int condition, const char *stage) {
    if (condition) return;
    print(stage);
    print("\n[NATIVE-IMPORTS] FAIL\r\n");
    park();
}

static u32 native_call(u64 service, u64 first, u64 second, u64 third, u64 fourth, u64 fifth, u64 sixth) {
    u64 arguments[17];
    volatile u64 *slots = arguments;
    for (unsigned index = 6; index < 17; ++index) slots[index] = 0;
    slots[0] = first;
    slots[1] = second;
    slots[2] = third;
    slots[3] = fourth;
    slots[4] = fifth;
    slots[5] = sixth;
    return (u32)ntcall(service, arguments);
}

static u32 vm_call(u64 service, u64 second, u64 third, u64 fourth, u64 fifth, u64 sixth) {
    return native_call(service, (u64)-1, second, third, fourth, fifth, sixth);
}

static void process_handle_isolation(void) {
    const u32 query_information = 0x0400;
    const u32 access_denied = 0xc0000022, access_violation = 0xc0000005;
    u64 basic_information[6], cid[2] = {0, 0}, handle = 0;
    u32 length = 0;
    require(native_call(0x16, (u64)-1, 0, (u64)basic_information, sizeof(basic_information), (u64)&length, 0) == 0
            && length == sizeof(basic_information), "query current process");
    cid[0] = basic_information[4];
    require(cid[0] > 4, "user process identity");
    require(native_call(0x23, 1, query_information, 0, (u64)cid, 0, 0) == access_violation,
            "process open rejects invalid user output");
    require(native_call(0x23, (u64)&handle, query_information, 0, (u64)cid, 0, 0) == 0 && handle != 0,
            "open current process");
    require(native_call(0x29, handle, 0, 0, 0, 0, 0) == access_denied, "query handle lacks terminate access");
    require(fixture_iat.close(handle) == 0, "close current process handle");
    cid[0] = 4;
    handle = 0;
    require(native_call(0x23, (u64)&handle, query_information, 0, (u64)cid, 0, 0) == access_denied && handle == 0,
            "cannot open System process from user mode");
    print("[NATIVE-IMPORTS] process handle isolation passed\r\n");
}

static void private_memory_lifecycle(void) {
    const u32 reserve = 0x2000, commit = 0x1000, decommit = 0x4000, release = 0x8000;
    const u32 read_write = 4, no_access = 1;
    u64 base = 0, size = 8192;
    u32 old_protect = 0;
    require(vm_call(0x15, (u64)&base, 0, (u64)&size, reserve, read_write) == 0, "reserve private pages");
    require(base != 0 && (base & 65535) == 0 && size == 8192, "reservation alignment");
    require(vm_call(0x15, (u64)&base, 0, (u64)&size, commit, read_write) == 0, "commit private pages");
    volatile u64 *first = (volatile u64 *)base;
    volatile u64 *second = (volatile u64 *)(base + 4096);
    require(*first == 0 && *second == 0, "committed pages are zeroed");
    *second = 0x12345678;
    u64 page_base = base + 4096, page_size = 4096;
    require(vm_call(0x4d, (u64)&page_base, (u64)&page_size, no_access, (u64)&old_protect, 0) == 0
            && old_protect == read_write, "revoke private page");
    require(fixture_iat.query(0, (void *)page_base, 128, 0) == 0xc0000005, "NOACCESS rejects syscall output");
    require(vm_call(0x4d, (u64)&page_base, (u64)&page_size, read_write, (u64)&old_protect, 0) == 0
            && old_protect == no_access && *second == 0x12345678, "restore private page");
    require(fixture_iat.query(0, (void *)page_base, 128, 0) == 0
            && ((volatile u32 *)second)[2] == 4096, "restored private page accepts syscall output");
    require(vm_call(0x1b, (u64)&page_base, (u64)&page_size, decommit, 0, 0) == 0, "decommit private page");
    require(fixture_iat.query(0, (void *)page_base, 128, 0) == 0xc0000005, "decommitted page rejects syscall output");
    require(vm_call(0x15, (u64)&page_base, 0, (u64)&page_size, commit, read_write) == 0
            && *second == 0, "recommit does not expose previous data");
    size = 0;
    require(vm_call(0x1b, (u64)&base, (u64)&size, release, 0, 0) == 0, "release reservation");
    print("[NATIVE-IMPORTS] private virtual memory lifecycle passed\r\n");
}

void fixture_main(void) {
    _Alignas(8) u32 basic[32];
    u32 length = 0;
    require(fixture_iat.query(0, basic, sizeof(basic), &length) == 0, "query system information");
    require(length >= 12 && length <= sizeof(basic) && basic[2] == 4096, "system page size");
    print("[NATIVE-IMPORTS] system information by name passed\r\n");

    require(fixture_iat.query(0, (void *)1, sizeof(basic), 0) == 0xc0000005, "invalid output pointer");
    print("[NATIVE-IMPORTS] invalid user pointer rejected passed\r\n");

    require(fixture_iat.close(0) == 0xc0000008, "invalid handle");
    print("[NATIVE-IMPORTS] NtClose by ordinal passed\r\n");

    require(fixture_iat.current_process() == (u64)-1, "current process pseudo-handle");
    require(fixture_iat.current_thread() == (u64)-2, "current thread pseudo-handle");
    print("[NATIVE-IMPORTS] Kernel32 pseudo-handles passed\r\n");

    u64 before = 0, after = 0;
    fixture_iat.sleep(0);
    require(query_time(&before) == 0, "system time before Sleep");
    fixture_iat.sleep(100);
    require(query_time(&after) == 0, "system time after Sleep");
    require(after - before >= 1000000 && after - before <= 20000000, "Sleep elapsed time");
    print("[NATIVE-IMPORTS] Kernel32 finite Sleep passed\r\n");
    private_memory_lifecycle();
    process_handle_isolation();
    print("[NATIVE-IMPORTS] PASS\r\n");
    park();
}
