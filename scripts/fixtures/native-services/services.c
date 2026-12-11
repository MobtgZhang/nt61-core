/* Shared Ring-3 assertions. All four ISAs execute the same service cases.
 * No libc, imports, or architecture-specific substitute service numbers. */
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
/* Compilers may lower aggregate initialization to these even freestanding. */
void *memset(void *destination, int byte, unsigned long length) {
    volatile u8 *output = destination;
    for (unsigned long i=0; i<length; ++i) output[i] = (u8)byte;
    return destination;
}
void *memcpy(void *destination, const void *source, unsigned long length) {
    volatile u8 *output = destination;
    const volatile u8 *input = source;
    for (unsigned long i=0; i<length; ++i) output[i] = input[i];
    return destination;
}
extern u64 ntcall(u64 number, const u64 *arguments);
#if defined(__aarch64__)
extern u64 exception_state_probe(void);
#endif
#define PTR(p) ((u64)(p))
#define CALL(n, ...) ntcall(n, (const u64[17]){__VA_ARGS__})

static u32 stage;
static u64 last;
static void print(const char *text) {
    while (*text) CALL(0x202, (u8)*text++);
}
static void hex(u32 value) {
    for (unsigned i = 0; i != 8; ++i) {
        unsigned digit = value >> 28;
        CALL(0x202, digit < 10 ? digit + '0' : digit - 10 + 'a');
        value <<= 4;
    }
    CALL(0x202, '\n');
}
static void park(void) __attribute__((noreturn));
static void park(void) { for (;;) __asm__ volatile ("" ::: "memory"); }
static void require_at(int condition, u32 line) {
    if (condition) return;
    print("[NATIVE-SERVICES] assertion line ");
    hex(line);
    hex(stage);
    hex((u32)last);
    print("[NATIVE-SERVICES] FAIL\r\n");
    park();
}
#define require(condition) require_at((condition), __LINE__)
static void status_at(u64 result, u32 expected, u32 line) {
    last = result;
    require_at((u32)result == expected, line);
}
#define status(result, expected) status_at((result), (expected), __LINE__)

struct Unicode { u16 length, maximum; u32 padding; u64 buffer; };
struct LargeString { u32 length, maximum; u64 buffer; };
struct Attributes {
    u32 length, padding;
    u64 root, name;
    u32 flags, padding2;
    u64 security, qos;
};
_Static_assert(sizeof(struct Unicode) == 16, "native Unicode ABI");
_Static_assert(sizeof(struct Attributes) == 48, "native object ABI");
/* The installed volatile backend currently exposes hive names at its root.
 * This tests that backend's read/denial paths; canonical NT namespace and
 * writable per-user hive behavior still need separate implementation. */
static const u16 key_text[] = {'S','O','F','T','W','A','R','E'};
static const u16 renamed_text[] = {'R','e','n','a','m','e','d'};
static const u16 value_text[] = {'V','a','l','u','e'};
static struct Unicode key_name, renamed_name, value_name;
static struct Attributes attributes;
static u64 key_handle;
static u32 required;
static u8 key_output[128] __attribute__((aligned(8)));
static long long write_time = -123456789;
static u32 load32(const u8 *bytes) {
    return (u32)bytes[0] | (u32)bytes[1]<<8 | (u32)bytes[2]<<16 | (u32)bytes[3]<<24;
}

/* The original x86-64 native-sync fixture's contracts, now exercised through
 * each ISA's real syscall trampoline and the same Win7 service numbers. */
static void sync_elapsed(u64 before) {
    u64 after = 0;
    status(CALL(0x57, PTR(&after)), 0);
    require(after-before >= 1000000 && after-before <= 20000000);
}
static void native_sync_cases(void) {
    long long interval = -1000000, watchdog = -20000000, zero = 0;
    u64 before = 0, event = 0, timer = 0;
    stage = 61;
    status(CALL(0x57, PTR(&before)), 0);
    status(CALL(0x31, 0, PTR(&interval)), 0);
    sync_elapsed(before);
    print("[NATIVE-SERVICES] sync delay passed\r\n");

    stage = 62;
    status(CALL(0x6a, -2), 0);
    status(CALL(0x6a, -2), 0);
    status(CALL(0x17e), 0x101);
    status(CALL(0x17e), 0);
    status(CALL(0x6a, -2), 0);
    status(CALL(0x31, 0, PTR(&zero)), 0);
    status(CALL(0x31, 1, PTR(&watchdog)), 0x101);
    status(CALL(0x45, PTR(&event), 0x1f0003, 0, 1, 1), 0);
    status(CALL(1, event, 0, PTR(&zero)), 0);
    status(CALL(0x57, PTR(&before)), 0);
    status(CALL(1, event, 0, PTR(&interval)), 0x102);
    sync_elapsed(before);
    print("[NATIVE-SERVICES] sync event timeout passed\r\n");
    status(CALL(0x6a, -2), 0);
    status(CALL(1, event, 1, PTR(&zero)), 0x101);
    status(CALL(1, event, 1, PTR(&zero)), 0x102);
    print("[NATIVE-SERVICES] sync user alert passed\r\n");

    stage = 63;
    u8 flags[2] = {1, 1}, queried[4] = {0xcc, 0xcc, 0xcc, 0xcc};
    u32 length = 0;
    status(CALL(0x59, event, 4, PTR(flags), 2), 0);
    status(CALL(0xd, event, 4, PTR(queried), 2, PTR(&length)), 0);
    require(length==2 && queried[0]==1 && queried[1]==1 && queried[2]==0xcc);
    status(CALL(0xc, event), 0xc0000235);
    status(CALL(1, event, 0, PTR(&zero)), 0x102);
    flags[0]=flags[1]=0;
    status(CALL(0x59, event, 4, PTR(flags), 2), 0);
    print("[NATIVE-SERVICES] sync handle flags passed\r\n");

    stage = 64;
    static const u16 text[] = {'\\','B','a','s','e','N','a','m','e','d','O','b','j','e','c','t','s','\\',
                               'P','o','r','t','a','b','l','e','S','y','n','c'};
    struct Unicode name = {sizeof(text), sizeof(text), 0, PTR(text)};
    struct Attributes oa = {sizeof(oa), 0, 0, PTR(&name), 0x80, 0, 0, 0};
    u64 named = 0, alias = 0, duplicate = 0;
    u8 buffer[128] __attribute__((aligned(8)));
    status(CALL(0x45, PTR(&named), 0x1f0003, PTR(&oa), 1, 1), 0);
    status(CALL(0x3d, PTR(&alias), 0x100000, PTR(&oa)), 0);
    status(CALL(0xd, alias, 1, PTR(buffer), sizeof(buffer), PTR(&length)), 0);
    struct Unicode *queried_name = (struct Unicode *)buffer;
    require(length==16+sizeof(text)+2 && queried_name->length==sizeof(text));
    require(queried_name->maximum==sizeof(text)+2 && queried_name->buffer==PTR(buffer+16));
    const u16 *actual = (const u16 *)(buffer+16);
    for (unsigned i=0; i<sizeof(text)/2; ++i) require(actual[i]==text[i]);
    require(actual[sizeof(text)/2]==0);
    status(CALL(0xb, alias, 0), 0xc0000022);
    status(CALL(1, alias, 0, PTR(&zero)), 0);
    status(CALL(1, named, 0, PTR(&zero)), 0x102);
    status(CALL(0x39, -1, named, -1, PTR(&duplicate), 0, 2, 3), 0);
    status(CALL(0xc, named), 0xc0000008);
    status(CALL(0xb, duplicate, 0), 0);
    status(CALL(1, alias, 0, PTR(&zero)), 0);
    status(CALL(0xc, alias), 0);
    status(CALL(0x39, -1, duplicate, 0, 0, 0, 0, 1), 0);
    status(CALL(0x3d, PTR(&alias), 1, PTR(&oa)), 0xc0000034);
    print("[NATIVE-SERVICES] sync named access duplicate passed\r\n");

    stage = 65;
    status(CALL(0xa6, PTR(&timer), 0x1f0003, 0, 1), 0);
    u8 previous[2] = {0xcc, 0xcc};
    status(CALL(0x57, PTR(&before)), 0);
    status(CALL(0x5f, timer, PTR(&interval), 0, 0, 0, 0, PTR(previous)), 0);
    require(previous[0]==0 && previous[1]==0xcc);
    status(CALL(1, timer, 0, PTR(&watchdog)), 0);
    sync_elapsed(before);
    status(CALL(1, timer, 0, PTR(&zero)), 0x102);
    status(CALL(0xc, event), 0);
    status(CALL(0xc, timer), 0);
    print("[NATIVE-SERVICES] sync timer passed\r\n");

    stage = 66;
    static const u16 atom_name[] = {'R','i','n','g','3','A','t','o','m'};
    static const u16 atom_lower[] = {'r','i','n','g','3','a','t','o','m'};
    u16 atom = 0, found = 0;
    u8 info[64] __attribute__((aligned(4)));
    status(CALL(0x44, PTR(atom_name), sizeof(atom_name), PTR(&atom)), 0);
    require(atom>=0xc000);
    status(CALL(0x11, PTR(atom_lower), sizeof(atom_lower), PTR(&found)), 0);
    require(found==atom);
    status(CALL(0x114, atom, 0, PTR(info), sizeof(info), PTR(&length)), 0);
    require(length==26 && ((u16 *)info)[0]==1 && ((u16 *)info)[2]==sizeof(atom_name));
    for (unsigned i=0; i<sizeof(atom_name)/2; ++i) require(((u16 *)info)[3+i]==atom_name[i]);
    status(CALL(0x44, PTR(atom_lower), sizeof(atom_lower), PTR(&found)), 0);
    require(found==atom);
    status(CALL(0xaf, atom), 0);
    status(CALL(0xaf, atom), 0);
    status(CALL(0x11, PTR(atom_name), sizeof(atom_name), PTR(&found)), 0xc0000034);
    print("[NATIVE-SERVICES] sync atoms passed\r\n");

    stage = 67;
    u64 first = 0, second = 0;
    status(CALL(0x6b, PTR(&first)), 0);
    status(CALL(0x6b, PTR(&second)), 0);
    require(second>first);
    status(CALL(0x6b, 1), 0x80000002);
    print("[NATIVE-SERVICES] sync luid passed\r\n");

    stage = 68;
    u32 locale[2] = {0, 0xdeadbeef}, profile[2] = {0, 0xdeadbeef};
    u16 language[2] = {0, 0xbeef};
    status(CALL(0x12, 0, PTR(locale)), 0);
    status(CALL(0x41, PTR(language)), 0);
    status(CALL(0x11d, 0, PTR(profile)), 0);
    require(locale[0] && locale[1]==0xdeadbeef && language[0] && language[1]==0xbeef);
    require(profile[0] && profile[1]==0xdeadbeef);
    print("[NATIVE-SERVICES] sync locale profile passed\r\n");
}
static void registry(void) {
    key_name = (struct Unicode){sizeof(key_text), sizeof(key_text), 0, PTR(key_text)};
    renamed_name = (struct Unicode){sizeof(renamed_text), sizeof(renamed_text), 0, PTR(renamed_text)};
    value_name = (struct Unicode){sizeof(value_text), sizeof(value_text), 0, PTR(value_text)};
    attributes.length = sizeof(attributes);
    attributes.name = PTR(&key_name);
    stage = 1;
    status(CALL(0xf, PTR(&key_handle), 1, PTR(&attributes)), 0);
    require(key_handle != 0);
    for (unsigned i=0; i<sizeof(key_output); ++i) key_output[i]=0xcc;
    status(CALL(0x13, key_handle, 0, PTR(key_output), 15, PTR(&required)), 0xc0000023);
    require(required == 16+sizeof(key_text) && key_output[0]==0xcc);
    status(CALL(0x13, key_handle, 0, PTR(key_output), sizeof(key_output), PTR(&required)), 0);
    require(load32(key_output+12) == sizeof(key_text));
    for (unsigned i=0; i<sizeof(key_text); ++i) require(key_output[16+i] == ((const u8*)key_text)[i]);
    print("[NATIVE-SERVICES] registry read layout passed\r\n");
    stage = 2;
    status(CALL(0x13b, key_handle, PTR(&renamed_name)), 0xc0000022);
    status(CALL(0x15c, key_handle, 0, PTR(&write_time), 8), 0xc0000022);
    status(CALL(0x5d, key_handle, PTR(&value_name), 0, 0xdeadbeef, 0, 0), 0xc0000022);
    status(CALL(0xb3, key_handle), 0xc0000022);
    print("[NATIVE-SERVICES] registry mutation denial passed\r\n");
    stage = 3;
    status(CALL(0x15c, key_handle, 0, PTR(&write_time), 4), 0xc0000004);
    status(CALL(0x15c, key_handle, 5, PTR(&write_time), 8), 0xc0000003);
    status(CALL(0x13, key_handle, 0, PTR(key_output), sizeof(key_output), PTR(&required)), 0);
    require(load32(key_output+12) == sizeof(key_text));
    for (unsigned i=0; i<sizeof(key_text); ++i) require(key_output[16+i] == ((const u8*)key_text)[i]);
    print("[NATIVE-SERVICES] registry rejected input passed\r\n");
}

static const u16 class_text[] = {'T','e','x','t'};
static u16 title[600], replacement[600], output[604];
static struct LargeString class_name, title_name, replacement_name;
static void window_text(void) {
    class_name = (struct LargeString){sizeof(class_text),sizeof(class_text),PTR(class_text)};
    title_name = (struct LargeString){sizeof(title),sizeof(title),PTR(title)};
    replacement_name = (struct LargeString){sizeof(replacement),sizeof(replacement),PTR(replacement)};
    for (unsigned i=0; i<600; ++i) { title[i]='A'; replacement[i]='B'; }
    for (unsigned i=0; i<604; ++i) output[i]=0xcccc;
    stage = 5;
    u64 window = CALL(0x1076, 0, PTR(&class_name), 0, PTR(&title_name), 0, 10, 10, 100, 100, 0, 0, 0, 0, 0, 0);
    last = window;
    require(window != 0);
    status(CALL(0x1063, window, PTR(output), 601), 600);
    for (unsigned i=0; i<600; ++i) require(output[i]=='A');
    require(output[600]==0 && output[601]==0xcccc);
    print("[NATIVE-SERVICES] text long create passed\r\n");
    stage = 6;
    status(CALL(0x107f, window, PTR(&replacement_name)), 1);
    status(CALL(0x1063, window, PTR(output), 4), 3);
    require(output[0]=='B' && output[1]=='B' && output[2]=='B' && output[3]==0 && output[4]=='A');
    status(CALL(0x1063, window, PTR(output), 601), 600);
    for (unsigned i=0; i<600; ++i) require(output[i]=='B');
    require(output[600]==0 && output[601]==0xcccc);
    print("[NATIVE-SERVICES] text replace truncate passed\r\n");
    stage = 7;
    status(CALL(0x107f, window, 0), 1);
    status(CALL(0x1063, window, PTR(output), 1), 0);
    require(output[0]==0);
    status(CALL(0x109d, window), 1);
    print("[NATIVE-SERVICES] text clear destroy passed\r\n");
}

static const u16 station_text[] = {'W','i','n','S','t','a','0'};
static const u16 desktop_text[] = {'D','e','f','a','u','l','t'};
static struct Unicode station_name, desktop_name;
static struct Attributes station_attributes, desktop_attributes;
static u16 object_output[32];
static void object_name(u64 handle, const u16 *expected, unsigned units) {
    for (unsigned i=0; i<32; ++i) object_output[i]=0xcccc;
    required = 0;
    status(CALL(0x106c, handle, 2, PTR(object_output), 2, PTR(&required)), 0);
    require(required == (units+1)*2);
    for (unsigned i=0; i<32; ++i) require(object_output[i]==0xcccc);
    status(CALL(0x106c, handle, 2, PTR(object_output), required, PTR(&required)), 1);
    for (unsigned i=0; i<units; ++i) require(object_output[i]==expected[i]);
    require(object_output[units]==0 && object_output[units+1]==0xcccc);
}
static void session_objects(void) {
    stage = 10;
    station_name = (struct Unicode){sizeof(station_text),sizeof(station_text),0,PTR(station_text)};
    desktop_name = (struct Unicode){sizeof(desktop_text),sizeof(desktop_text),0,PTR(desktop_text)};
    station_attributes = (struct Attributes){sizeof(station_attributes),0,0,PTR(&station_name),0x40,0,0,0};
    u64 original_station = CALL(0x1022, 0);
    require(original_station != 0);
    u64 station = CALL(0x10a0, PTR(&station_attributes), 0x80000000);
    last = station;
    require(station != 0 && station != original_station);
    desktop_attributes = (struct Attributes){sizeof(desktop_attributes),0,station,PTR(&desktop_name),0x40,0,0,0};
    u64 read_desktop = CALL(0x10a7, PTR(&desktop_attributes), 0, 1);
    last = read_desktop;
    require(read_desktop != 0 && read_desktop != station);
    object_name(station, station_text, 7);
    object_name(read_desktop, desktop_text, 7);
    /* The fifth argument and short-output contract cross the native ABI. */
    status(CALL(0x106c, read_desktop, 2, PTR(object_output), sizeof(object_output), 1), 0);
    status(CALL(0x106c, read_desktop, 2, 1, 16, PTR(&required)), 0);
    status(CALL(0x106c, read_desktop, 99, PTR(object_output), sizeof(object_output), PTR(&required)), 0);
    print("[NATIVE-SERVICES] user object layout passed\r\n");

    stage = 11;
    u64 switch_desktop = CALL(0x10a7, PTR(&desktop_attributes), 0, 0x100);
    last = switch_desktop;
    require(switch_desktop != 0 && switch_desktop != read_desktop);
    status(CALL(0x1326, read_desktop, 0), 0);
    status(CALL(0x1326, switch_desktop, 0), 1);
    status(CALL(0x1326, switch_desktop, 1), 0);
    status(CALL(0x10a6, switch_desktop), 1);
    status(CALL(0x1326, switch_desktop, 0), 0);
    status(CALL(0x10a6, switch_desktop), 0);
    status(CALL(0x10a6, read_desktop), 1);
    status(CALL(0x106c, read_desktop, 2, PTR(object_output), sizeof(object_output), PTR(&required)), 0);
    print("[NATIVE-SERVICES] desktop access passed\r\n");

    stage = 12;
    status(CALL(0x10a8, station), 1);
    last = CALL(0x1022, 0);
    require(last == station);
    status(CALL(0x10b5, station), 0);
    status(CALL(0x10a8, original_station), 1);
    status(CALL(0x10b5, station), 1);
    status(CALL(0x10b5, station), 0);
    status(CALL(0x10a8, station), 0);
    status(CALL(0x106c, station, 2, PTR(object_output), sizeof(object_output), PTR(&required)), 0);
    last = CALL(0x1022, 0);
    require(last == original_station);
    print("[NATIVE-SERVICES] station lifetime passed\r\n");
}

/* A writable copy of a uniquely named face is embedded by the fixture builder. */
extern u8 private_font[], private_font_end[];
static u8 logical_font[420], font_prefix[64], captured_prefix[64];
static u16 font_face[32];
static u32 font_count;
static int font_width;
static const u16 family[] = {'R','i','n','g','3',' ','F','o','n','t','s',0};
static void fonts(void) {
    u32 length = (u32)(private_font_end - private_font);
    stage = 20;
    font_count = 0xdeadbeef;
    status(CALL(0x1110, PTR(private_font), length, 0, 0, 1), 0);
    require(font_count == 0xdeadbeef);
    u64 resource = CALL(0x1110, PTR(private_font), length, 0, 0, PTR(&font_count));
    last = resource;
    require(resource && font_count == 1);
    memcpy(font_prefix, private_font, sizeof(font_prefix));
    memset(private_font, 0, length);
    status(CALL(0x105d, 1, 420, 0, 0, 0), 0);
    /* The native input is ENUMLOGFONTEXDVW, with LOGFONTW at offset zero. */
    int height = -32;
    u32 weight = 400;
    memcpy(logical_font, &height, 4);
    memcpy(logical_font+16, &weight, 4);
    memcpy(logical_font+28, family, sizeof(family));
    u64 font = CALL(0x105d, PTR(logical_font), sizeof(logical_font), 0, 0, 0);
    last = font;
    require(font && font != 0x00020002);
    memset(logical_font, 0, sizeof(logical_font));
    print("[NATIVE-SERVICES] font capture passed\r\n");

    stage = 21;
    u64 hdc = CALL(0x1055, 0);
    last = hdc;
    require(hdc != 0);
    CALL(0x1039, hdc, font);
    status(CALL(0x1080, hdc, 32, PTR(font_face), 0), 12);
    for (unsigned i=0; i<12; ++i) require(font_face[i] == family[i]);
    status(CALL(0x10c7, hdc, 'A', 1, 0, 3, PTR(&font_width)), 1);
    require(font_width > 0);
    status(CALL(0x10d7, hdc, 0, 0, 0, 0), length);
    status(CALL(0x10d7, hdc, 0, 0, PTR(captured_prefix), sizeof(captured_prefix)), sizeof(captured_prefix));
    for (unsigned i=0; i<sizeof(font_prefix); ++i) require(captured_prefix[i] == font_prefix[i]);
    print("[NATIVE-SERVICES] font selection passed\r\n");

    stage = 22;
    status(CALL(0x1113, resource), 1);
    status(CALL(0x1113, resource), 0);
    memset(font_face, 0, sizeof(font_face));
    status(CALL(0x1080, hdc, 32, PTR(font_face), 0), 12);
    for (unsigned i=0; i<12; ++i) require(font_face[i] == family[i]);
    memset(captured_prefix, 0, sizeof(captured_prefix));
    status(CALL(0x10d7, hdc, 0, 0, PTR(captured_prefix), sizeof(captured_prefix)), sizeof(captured_prefix));
    for (unsigned i=0; i<sizeof(font_prefix); ++i) require(captured_prefix[i] == font_prefix[i]);
    print("[NATIVE-SERVICES] font removal lifetime passed\r\n");
}

static int metafile_rect[4];
static u8 halftone_entries[866];
static u8 halftone_mask_entries[1026];
static u32 pen_styles[2] = {0, 3};
static u8 pen_output[64] __attribute__((aligned(8)));
static void pens(void) {
    stage = 44;
    status(CALL(0x10ab, 0x10007, 5, 0, 0, 0, 0, 2, 1, 0, 0, 0), 0);
    status(CALL(0x10ab, 0xffff0005, 0x80000000, 0, 0, 0, 0, 2, 1, 0, 0, 0), 0);
    u64 null_pen = CALL(0x10ab, 0xffff0005, 0x80000000, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    require(null_pen != 0);
    status(CALL(0x1052, null_pen, 0, 0), 16);
    status(CALL(0x1057, 7, 1, 0, 0), 0);
    u64 extended = CALL(0x10ab, 0x12207, (u32)-5, 0, 0x123456,
                        0x123456789abcdef0ULL, 0, 2, PTR(pen_styles), 0, 0, 0);
    last = extended;
    require(extended != 0 && extended != null_pen);
    status(CALL(0x1052, extended, 0, 0), 36);
    memset(pen_output, 0xa5, sizeof(pen_output));
    status(CALL(0x1052, extended, 35, PTR(pen_output)), 0);
    for (unsigned i=0; i<sizeof(pen_output); ++i) require(pen_output[i]==0xa5);
    status(CALL(0x1052, extended, sizeof(pen_output), PTR(pen_output)), 36);
    require(load32(pen_output)==0x12207 && load32(pen_output+4)==5 &&
            load32(pen_output+8)==0 && load32(pen_output+12)==0x123456 &&
            load32(pen_output+16)==0x9abcdef0 && load32(pen_output+20)==0x12345678 &&
            load32(pen_output+24)==2 && load32(pen_output+28)==0 && load32(pen_output+32)==3);
    for (unsigned i=36; i<sizeof(pen_output); ++i) require(pen_output[i]==0xa5);
    status(CALL(0x1052, extended, 36, 1), 0);
    u64 legacy = CALL(0x1057, 0, (u32)-3, 0x654321, 0);
    require(legacy && legacy != extended);
    status(CALL(0x1052, legacy, 0, 0), 16);
    memset(pen_output, 0xa5, sizeof(pen_output));
    status(CALL(0x1052, legacy, 16, PTR(pen_output)), 16);
    require(load32(pen_output)==0 && load32(pen_output+4)==3 &&
            load32(pen_output+8)==0 && load32(pen_output+12)==0x654321 && pen_output[16]==0xa5);
    print("[NATIVE-SERVICES] pen capture query passed\r\n");
    stage = 45;
    u64 dc = CALL(0x1055, 0);
    require(dc != 0);
    require(CALL(0x125e, dc, extended) != 0);
    status(CALL(0x1023, extended), 0);
    status(CALL(0x103b, dc), 1); /* NtGdiSaveDC */
    status(CALL(0x125e, dc, legacy), (u32)extended);
    status(CALL(0x1023, extended), 0);
    status(CALL(0x1023, legacy), 0);
    status(CALL(0x1023, dc), 1);
    status(CALL(0x1023, extended), 1);
    status(CALL(0x1023, legacy), 1);
    status(CALL(0x1052, extended, 0, 0), 0);
    print("[NATIVE-SERVICES] pen selection lifetime passed\r\n");
}
static void graphic_formats(void) {
    stage = 40;
    u64 dc = CALL(0x1055, 0);
    last = dc;
    require(dc != 0);
    metafile_rect[0]=30; metafile_rect[1]=40;
    metafile_rect[2]=10; metafile_rect[3]=20;
    status(CALL(0x1138, dc, PTR(metafile_rect)), 2);
    require(metafile_rect[0]==10 && metafile_rect[1]==20 &&
            metafile_rect[2]==29 && metafile_rect[3]==39);
    metafile_rect[0]=10; metafile_rect[1]=20;
    metafile_rect[2]=10; metafile_rect[3]=20;
    status(CALL(0x1138, dc, PTR(metafile_rect)), 1);
    require(metafile_rect[0]==10 && metafile_rect[1]==20 &&
            metafile_rect[2]==9 && metafile_rect[3]==19);
    print("[NATIVE-SERVICES] metafile bounds passed\r\n");
    stage = 41;
    status(CALL(0x1138, dc, 1), 0);
    status(CALL(0x1138, 0, PTR(metafile_rect)), 0);
    require(metafile_rect[2]==9 && metafile_rect[3]==19);
    status(CALL(0x1023, dc), 1);
    status(CALL(0x1138, dc, PTR(metafile_rect)), 0);
    print("[NATIVE-SERVICES] metafile validation passed\r\n");
    stage = 42;
    status(CALL(0x1237, 0, 10000, 22000, 65535), 216);
    status(CALL(0x1237, 1, 0, 0, 0), 0);
    memset(halftone_entries, 0xa5, sizeof(halftone_entries));
    status(CALL(0x1237, PTR(halftone_entries+1), 10000, 22000, 65535), 216);
    require(halftone_entries[0]==0xa5 && halftone_entries[865]==0xa5);
    for (unsigned i=0; i<216; ++i) {
        unsigned offset = 1+i*4;
        require(halftone_entries[offset]==(i%6)*51 &&
                halftone_entries[offset+1]==((i/6)%6)*51 &&
                halftone_entries[offset+2]==(i/36)*51 &&
                halftone_entries[offset+3]==0);
    }
    print("[NATIVE-SERVICES] halftone palette passed\r\n");
    stage = 43;
    status(CALL(0x1238, 1, 1, 1, 0, 0, 0), 0);
    /* Golden hashes cover the original Win7 helper's return DWORD and all
     * 1024 bytes, for every BYTE mask and both input palette layouts. */
    const u64 expected[2] = {0x30c592f3aa393d39ULL, 0x32f7d3750616896dULL};
    for (unsigned reverse=0; reverse<2; ++reverse) {
        u64 hash = 0xcbf29ce484222325ULL;
        for (unsigned mask=0; mask<256; ++mask) {
            memset(halftone_mask_entries, 0xa5, sizeof(halftone_mask_entries));
            u8 *entries = halftone_mask_entries+1;
            if (reverse) {
                entries[0]='R'; entries[1]='G'; entries[2]='B'; entries[3]='0';
            }
            u32 count = (u32)CALL(0x1238, PTR(entries), 1, mask, 10000, 22000, 65535);
            status(CALL(0x1238, 0, 1, mask, 0, 1, 2), count);
            require(halftone_mask_entries[0]==0xa5 && halftone_mask_entries[1025]==0xa5);
            for (unsigned byte=0; byte<4; ++byte)
                hash = (hash ^ ((count >> (byte*8)) & 255)) * 0x100000001b3ULL;
            for (unsigned byte=0; byte<1024; ++byte)
                hash = (hash ^ entries[byte]) * 0x100000001b3ULL;
        }
        last = hash;
        require(hash == expected[reverse]);
    }
    memset(halftone_mask_entries, 0xa5, sizeof(halftone_mask_entries));
    status(CALL(0x1238, PTR(halftone_mask_entries+1), 1ULL<<32, 3, 0, 0, 0), 216);
    for (unsigned i=0; i<864; ++i)
        require(halftone_mask_entries[i+1] == halftone_entries[i+1]);
    for (unsigned i=865; i<1026; ++i) require(halftone_mask_entries[i] == 0xa5);
    print("[NATIVE-SERVICES] halftone mask palette passed\r\n");
}

extern u8 code_probe[], code_probe_end[], code_replacement[];
static void publish_code(u64 base, u64 size, const u8 *source, unsigned length) {
    u64 protection_base = base, protection_size = size;
    u32 old = 0;
    memcpy((void*)base, source, length);
    status(CALL(0x4d, ~0ULL, PTR(&protection_base), PTR(&protection_size), 0x20, PTR(&old)), 0);
    require(protection_base == base && protection_size == size && old == 4);
    status(CALL(0xc2, ~0ULL, base, length), 0);
}
static void reopen_code_for_write(u64 base, u64 size) {
    u32 old = 0;
    status(CALL(0x4d, ~0ULL, PTR(&base), PTR(&size), 4, PTR(&old)), 0);
    require(old == 0x20);
}
static void instruction_cache(void) {
    stage = 30;
    status(CALL(0xc2, 0, 0, 0), 0xc0000008);
    status(CALL(0xc2, 0, 1, 0), 0);
    status(CALL(0xc2, ~0ULL, ~0ULL, 1), 0xc0000005);
    status(CALL(0xc2, ~0ULL, 0, 0), 0);
    print("[NATIVE-SERVICES] instruction validation passed\r\n");
    stage = 31;
    unsigned length = (unsigned)(code_probe_end - code_probe);
    require(length && length < 4096);
    u64 code_page = 0, page_size = 4096;
    status(CALL(0x15, ~0ULL, PTR(&code_page), 0, PTR(&page_size), 0x3000, 4), 0);
    require(code_page && (code_page & 4095) == 0 && page_size == 4096);
    publish_code(code_page, page_size, code_probe, length);
    int (*execute)(void) = (int (*)(void))code_page;
    last = (u64)execute();
    require(last == 37);
    reopen_code_for_write(code_page, page_size);
    publish_code(code_page, page_size, code_replacement, length);
    last = (u64)execute();
    require(last == 73);
    status(CALL(0xc2, ~0ULL, 0, 0), 0);
    last = (u64)execute();
    require(last == 73);
    stage = 32;
    /* Reuse the interrupt line and rendezvous arrays across generations. */
    for (unsigned generation=0; generation<32; ++generation) {
        reopen_code_for_write(code_page, page_size);
        publish_code(code_page, page_size, generation & 1 ? code_replacement : code_probe, length);
        last = (u64)execute();
        require(last == (generation & 1 ? 73 : 37));
    }
    page_size = 0;
    status(CALL(0x1b, ~0ULL, PTR(&code_page), PTR(&page_size), 0x8000), 0);
    print("[NATIVE-SERVICES] instruction execution passed\r\n");
}

/* These cases validate capture failures without relying on the incomplete
 * allocation/protection backend or touching an unbacked reserved address. */
static void virtual_memory_capture(void) {
    u64 base = 0x100000, size = 0x1000;
    u32 old = 0xabcdef01;
    stage = 46;
    status(CALL(0x1b, (u64)-1, 1, PTR(&size), 0x8000), 0xc0000005);
    require(size == 0x1000);
    status(CALL(0x4d, (u64)-1, 1, PTR(&size), 4, PTR(&old)), 0xc0000005);
    status(CALL(0x4d, (u64)-1, PTR(&base), 1, 4, PTR(&old)), 0xc0000005);
    require(base == 0x100000 && size == 0x1000 && old == 0xabcdef01);
    print("[NATIVE-SERVICES] virtual memory capture passed\r\n");
}

static void virtual_memory_handle_access(void) {
    stage = 0x4601;
    u64 process_information[6] = {0};
    u32 returned = 0;
    status(CALL(0x16, ~0ULL, 0, PTR(process_information), sizeof(process_information), PTR(&returned)), 0);
    require(returned == sizeof(process_information) && process_information[4] != 0);
    u64 client_id[2] = {process_information[4], 0};
    const u32 access[] = {0x8, 0x10, 0x20, 0x400};
    u64 handles[4] = {0};
    for (unsigned index = 0; index < 4; ++index) {
        status(CALL(0x23, PTR(handles + index), access[index], 0, PTR(client_id)), 0);
        require(handles[index] && handles[index] != ~0ULL);
    }
    u64 operation = handles[0], read = handles[1], write = handles[2], query = handles[3];

    stage = 0x4602;
    u64 base = 0, size = 1;
    status(CALL(0x15, query, PTR(&base), 0, PTR(&size), 0x3000, 4), 0xc0000022);
    require(base == 0 && size == 1);
    status(CALL(0x15, operation, PTR(&base), 0, PTR(&size), 0x3000, 4), 0);
    require(base != 0 && size == 4096);
    u64 info[6] = {0}, info_size = 99;
    status(CALL(0x20, operation, base, 0, PTR(info), sizeof(info), PTR(&info_size)), 0xc0000022);
    require(info[0] == 0 && info_size == 99);
    status(CALL(0x20, query, base, 0, PTR(info), sizeof(info), PTR(&info_size)), 0);
    require(info_size == sizeof(info) && info[0] == base && info[3] == size);

    stage = 0x4603;
    u32 input = 0x12345678, output = 0xabcdef01;
    u64 transferred = 99;
    status(CALL(0x37, read, base, PTR(&input), sizeof(input), PTR(&transferred)), 0xc0000022);
    status(CALL(0x3c, write, base, PTR(&output), sizeof(output), PTR(&transferred)), 0xc0000022);
    require(output == 0xabcdef01 && transferred == 99);
    status(CALL(0x37, write, base, PTR(&input), sizeof(input), 1), 0xc0000005);
    require(*(volatile u32 *)base == 0);
    status(CALL(0x37, write, base, PTR(&input), sizeof(input), PTR(&transferred)), 0);
    require(transferred == sizeof(input));
    status(CALL(0x3c, read, base, PTR(&output), sizeof(output), 1), 0xc0000005);
    require(output == 0xabcdef01);
    transferred = 99;
    status(CALL(0x3c, read, base, PTR(&output), sizeof(output), PTR(&transferred)), 0);
    require(output == input && transferred == sizeof(output));

    stage = 0x4604;
    u32 old_protect = 99;
    status(CALL(0x4d, write, PTR(&base), PTR(&size), 2, PTR(&old_protect)), 0xc0000022);
    require(old_protect == 99);
    status(CALL(0x4d, operation, PTR(&base), PTR(&size), 2, PTR(&old_protect)), 0);
    require(old_protect == 4);
    size = 0;
    status(CALL(0x1b, query, PTR(&base), PTR(&size), 0x8000), 0xc0000022);
    status(CALL(0x1b, operation, PTR(&base), PTR(&size), 0x8000), 0);
    for (unsigned index = 0; index < 4; ++index) status(CALL(0xc, handles[index]), 0);
    print("[NATIVE-SERVICES] virtual memory handle access passed\r\n");
}

/* Query owned objects through the real native dispatcher. The DDB structure
 * has a WORD-aligned reported scanline and must never expose pool storage. */
static u8 query_output[112] __attribute__((aligned(8)));
static void object_queries(void) {
    stage = 47;
    u64 brush = CALL(0x10b8, 0x123456, 0);
    u64 bitmap = CALL(0x106d, 3, 3, 1, 24, 0);
    u64 palette = CALL(0x10ed, 0);
    require(brush && bitmap && palette);
    status(CALL(0x1253, palette, 3), 1);
    status(CALL(0x1052, brush, 0, 0), 16);
    memset(query_output, 0xa5, sizeof(query_output));
    status(CALL(0x1052, brush, 1, PTR(query_output)), 16);
    require(query_output[0] == 0);
    for (unsigned i=1; i<sizeof(query_output); ++i) require(query_output[i] == 0xa5);
    status(CALL(0x1052, brush, sizeof(query_output), PTR(query_output)), 16);
    require(load32(query_output) == 0 && load32(query_output+4) == 0x123456);
    for (unsigned i=8; i<16; ++i) require(query_output[i] == 0);
    for (unsigned i=16; i<sizeof(query_output); ++i) require(query_output[i] == 0xa5);
    memset(query_output, 0xa5, sizeof(query_output));
    status(CALL(0x1052, bitmap, 31, PTR(query_output)), 0);
    for (unsigned i=0; i<sizeof(query_output); ++i) require(query_output[i] == 0xa5);
    status(CALL(0x1052, bitmap, sizeof(query_output), PTR(query_output)), 32);
    require(load32(query_output) == 0 && load32(query_output+4) == 3 &&
            load32(query_output+8) == 3 && load32(query_output+12) == 10 &&
            load32(query_output+16) == 0x00180001);
    for (unsigned i=20; i<32; ++i) require(query_output[i] == 0);
    for (unsigned i=32; i<sizeof(query_output); ++i) require(query_output[i] == 0xa5);
    memset(query_output, 0xa5, sizeof(query_output));
    status(CALL(0x1052, palette, sizeof(query_output), PTR(query_output)), 2);
    require(query_output[0] == 3 && query_output[1] == 0);
    for (unsigned i=2; i<sizeof(query_output); ++i) require(query_output[i] == 0xa5);
    status(CALL(0x1052, brush, 16, 1), 0);
    status(CALL(0x1023, brush), 1);
    status(CALL(0x1023, bitmap), 1);
    status(CALL(0x1023, palette), 1);
    status(CALL(0x1052, brush, 16, PTR(query_output)), 0);
    status(CALL(0x1052, bitmap, 32, PTR(query_output)), 0);
    status(CALL(0x1052, palette, 2, PTR(query_output)), 0);
    status(CALL(0x1052, bitmap, 0, 0), 32);
    status(CALL(0x1052, palette, 0, 0), 2);
    print("[NATIVE-SERVICES] object query layout passed\r\n");
}

static u8 description_input[592] __attribute__((aligned(8)));
static u8 description_expected[592];
static u8 description_output[600] __attribute__((aligned(8)));
static void logical_description_queries(void) {
    stage = 48;
    for (unsigned i=0; i<420; ++i) description_input[i] = (u8)(i*17+3);
    memcpy(description_expected, description_input, 356);
    memset(description_expected+352, 0, 4);
    u64 font = CALL(0x105d, PTR(description_input), 420, 0, 0, 0);
    require(font != 0);
    memset(description_input, 0, sizeof(description_input));
    status(CALL(0x1052, font, 0, 0), 356);
    memset(description_output, 0xa5, sizeof(description_output));
    status(CALL(0x1052, font, 1, PTR(description_output)), 1);
    require(description_output[0] == description_expected[0]);
    for (unsigned i=1; i<sizeof(description_output); ++i) require(description_output[i] == 0xa5);
    status(CALL(0x1052, font, 592, PTR(description_output)), 356);
    for (unsigned i=0; i<356; ++i) require(description_output[i] == description_expected[i]);
    for (unsigned i=356; i<sizeof(description_output); ++i) require(description_output[i] == 0xa5);
    status(CALL(0x1052, font, 356, 1), 0);
    status(CALL(0x1023, font), 1);
    status(CALL(0x1052, font, 0, 0), 0);
    print("[NATIVE-SERVICES] font description query passed\r\n");

    stage = 49;
    memset(description_input, 0, sizeof(description_input));
    u32 signature = 0x50534f43, version = 0x400, length = 588, intent = 1;
    memcpy(description_input, &signature, 4);
    memcpy(description_input+4, &version, 4);
    memcpy(description_input+8, &length, 4);
    memcpy(description_input+16, &intent, 4);
    for (unsigned i=20; i<588; ++i) description_input[i] = (u8)(i*13+1);
    memcpy(description_expected, description_input, 592);
    memset(description_expected+328, 0, 260);
    u64 color = CALL(0x111c, PTR(description_input));
    require(color != 0);
    memset(description_input, 0, sizeof(description_input));
    status(CALL(0x1052, color, 0, 0), 0);
    memset(description_output, 0xa5, sizeof(description_output));
    status(CALL(0x1052, color, 587, PTR(description_output)), 0);
    for (unsigned i=0; i<sizeof(description_output); ++i) require(description_output[i] == 0xa5);
    status(CALL(0x1052, color, 591, PTR(description_output)), 588);
    for (unsigned i=0; i<588; ++i) require(description_output[i] == description_expected[i]);
    for (unsigned i=588; i<sizeof(description_output); ++i) require(description_output[i] == 0xa5);
    status(CALL(0x1052, color, 592, PTR(description_output)), 592);
    for (unsigned i=0; i<592; ++i) require(description_output[i] == description_expected[i]);
    for (unsigned i=592; i<sizeof(description_output); ++i) require(description_output[i] == 0xa5);
    status(CALL(0x1052, color, 592, 1), 0);
    status(CALL(0x111d, color), 1);
    status(CALL(0x1052, color, 592, PTR(description_output)), 0);
    print("[NATIVE-SERVICES] colorspace description query passed\r\n");
}

/* These legacy Win7 x64 entry bodies are unconditional, unlike VDM and
 * UMS calls, which have real stateful branches and are not covered here. */
static void legacy_service_bodies(void) {
    stage = 50;
    status(CALL(0x124), 1); /* NtQueryPortInformationProcess, BOOLEAN */
    status(CALL(0x165, 0, 0, 0, 0, 0, 0), 0xc0000002); /* NtSetLdtEntries */
    status(CALL(0x165, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL), 0xc0000002);
    status(CALL(0x165, 1, 0xdeadbeef, 3, 0xffff, 5, 6), 0xc0000002);
    print("[NATIVE-SERVICES] legacy service bodies passed\r\n");
    const u64 ignored_ports[] = {0, 1, 4, 0xffffffffULL, 0x100000000ULL,
                                 0x7fffffffffffULL, ~0ULL};
    for (unsigned i=0; i<sizeof(ignored_ports)/sizeof(ignored_ports[0]); ++i) {
        last=CALL(0x8d,ignored_ports[i]); /* NtCompleteConnectPort */
        require(last==0);
    }
    print("[NATIVE-SERVICES] complete connect port passed\r\n");
}

static u8 enum_output[2256] __attribute__((aligned(8)));
static const u32 enum_colors[20] = {
    0x000000, 0xffffff, 0x0000ff, 0x00ff00, 0x00ffff,
    0xff0000, 0xff00ff, 0xffff00, 0x808080, 0xc0c0c0,
    0x000080, 0x008000, 0x008080, 0x800000, 0x800080,
    0x808000, 0xc0dcc0, 0xf0c8a4, 0xf0fbff, 0xa4a0a0
};
static void device_object_catalog(void) {
    stage = 51;
    u64 dc = CALL(0x1055, 0);
    require(dc != 0);
    status(CALL(0x11f7, dc, 1, 0, 0), 100);
    status(CALL(0x11f7, dc, 2, 0, 0), 140);
    status(CALL(0x11f7, dc, 3, 0, 0), 0);
    status(CALL(0x11f7, dc, 1, 15, 1), 100);
    memset(enum_output, 0xa5, sizeof(enum_output));
    status(CALL(0x11f7, dc, 1, 1599, PTR(enum_output)), 0);
    for (unsigned i=0; i<sizeof(enum_output); ++i) require(enum_output[i]==0xa5);
    status(CALL(0x11f7, dc, 1, sizeof(enum_output), PTR(enum_output)), 100);
    for (unsigned i=0; i<100; ++i) {
        const u8 *record = enum_output + i*16;
        require(load32(record)==i/20 && load32(record+4)==0 &&
                load32(record+8)==0 && load32(record+12)==enum_colors[i%20]);
    }
    for (unsigned i=1600; i<sizeof(enum_output); ++i) require(enum_output[i]==0xa5);
    memset(enum_output, 0xa5, sizeof(enum_output));
    /* Both records require DWORD alignment, including native LOGBRUSH. */
    status(CALL(0x11f7, dc, 2, 2248, PTR(enum_output+4)), 140);
    for (unsigned i=0; i<140; ++i) {
        const u8 *record = enum_output+4+i*16;
        u32 style = i/20;
        require(load32(record)==(style ? 2 : 0) &&
                load32(record+4)==enum_colors[i%20] &&
                load32(record+8)==(style ? style-1 : 0) && load32(record+12)==0);
    }
    for (unsigned i=0; i<4; ++i) require(enum_output[i]==0xa5);
    for (unsigned i=2244; i<sizeof(enum_output); ++i) require(enum_output[i]==0xa5);
    status(CALL(0x11f7, dc, 2, 2240, PTR(enum_output+1)), 0);
    status(CALL(0x1023, dc), 1);
    status(CALL(0x11f7, dc, 1, 0, 0), 0);
    print("[NATIVE-SERVICES] device object catalog passed\r\n");
}

struct FileIosb { u32 status, padding; u64 information; };
static const u16 file_path[] = {
    'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2',
    '\\','n','t','o','s','k','r','n','l','.','e','x','e'
};
static struct Unicode file_name;
static struct Attributes file_attributes;
static struct FileIosb file_iosb;
static u64 file_handles[2];
static long long file_offset;
/* Kept on an RX code page: ByteOffset must be captured without a write probe. */
__asm__(".pushsection .text.offset,\"ax\"\n"
        ".balign 8\n.global read_only_file_offset\n"
        "read_only_file_offset:\n.quad 0\n.popsection\n");
extern const long long read_only_file_offset;
static u8 captured_offset[16] __attribute__((aligned(8)));
static u8 file_bytes[16];
static u8 file_header[16];
static const u16 write_path[] = {
    'C',':','\\','n','t','6','1','-','i','o','-','t','e','s','t','.','b','i','n'
};
static const u8 write_bytes[] = {1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31};
static void synchronous_file_completion(void) {
    stage = 52;
    file_name = (struct Unicode){sizeof(file_path),sizeof(file_path),0,PTR(file_path)};
    file_attributes = (struct Attributes){sizeof(file_attributes),0,0,PTR(&file_name),0x40,0,0,0};
    for (unsigned i=0; i<2; ++i) {
        stage = 0x5200+i;
        status(CALL(0x52, PTR(file_handles+i), 0x100001, PTR(&file_attributes),
                    PTR(&file_iosb), 0, 0, 7, 1, 0x60, 0, 0), 0);
        require(file_handles[i] != 0 && file_iosb.status == 0 && file_iosb.information == 1);
    }
    stage = 0x5210;
    file_offset = 0;
    memset(file_bytes, 0xa5, sizeof(file_bytes));
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(&file_offset), 0), 0);
    require(file_iosb.status == 0 && file_iosb.information == 2);
    require(file_bytes[0]=='M' && file_bytes[1]=='Z' && file_bytes[2]==0xa5);
    /* Seeking beyond EOF must not turn the seek distance into bytes read. */
    stage = 0x5211;
    file_offset = 0x100000000LL;
    memset(file_bytes, 0xa5, sizeof(file_bytes));
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), sizeof(file_bytes), PTR(&file_offset), 0), 0xc0000011);
    require(file_iosb.status == 0xc0000011 && file_iosb.information == 0);
    for (unsigned i=0; i<sizeof(file_bytes); ++i) require(file_bytes[i]==0xa5);
    stage = 53;
    /* An explicit zero is a real seek, including after an EOF request. */
    file_offset = 0;
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(&file_offset), 0), 0);
    require(file_iosb.information == 2 && file_bytes[0]=='M' && file_bytes[1]=='Z');
    /* ByteOffset is captured input; callers may reuse it unchanged. */
    require(file_offset == 0);
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(&read_only_file_offset), 0), 0);
    require(file_iosb.information == 2 && file_bytes[0]=='M' && file_bytes[1]=='Z');
    memset(captured_offset, 0, sizeof(captured_offset));
    /* The native contract accepts DWORD-aligned input even when not QWORD aligned. */
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(captured_offset+4), 0), 0);
    require(file_iosb.information == 2 && file_bytes[0]=='M' && file_bytes[1]=='Z');
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(captured_offset+1), 0), 0x80000002);
    status(CALL(3, 0, 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(captured_offset+1), 0), 0x80000002);
    file_offset = 0;
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_header), sizeof(file_header), PTR(&file_offset), 0), 0);
    require(file_iosb.information == sizeof(file_header));
    file_offset = 0;
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 4, PTR(&file_offset), 0), 0);
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes+4), 4, 0, 0), 0);
    for (unsigned i=0; i<8; ++i) require(file_bytes[i]==file_header[i]);
    status(CALL(0xc, file_handles[0]), 0);
    /* Closing a different file must preserve this open's FCB and routing. */
    file_offset = 0;
    status(CALL(3, file_handles[1], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(&file_offset), 0), 0);
    require(file_iosb.information == 2 && file_bytes[0]=='M' && file_bytes[1]=='Z');
    status(CALL(0xc, file_handles[1]), 0);
    status(CALL(3, file_handles[1], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 2, PTR(&file_offset), 0), 0xc0000008);

    stage = 0x5400;
    file_name = (struct Unicode){sizeof(write_path),sizeof(write_path),0,PTR(write_path)};
    status(CALL(0x52, PTR(file_handles), 0x100003, PTR(&file_attributes),
                PTR(&file_iosb), 0, 0, 7, 2, 0x60, 0, 0), 0);
    require(file_iosb.information == 2);
    file_offset = 0;
    stage = 0x5401;
    status(CALL(5, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(write_bytes), 8, PTR(captured_offset+1), 0), 0x80000002);
    stage = 0x5402;
    status(CALL(5, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(write_bytes), 8, PTR(&read_only_file_offset), 0), 0);
    require(file_iosb.status == 0 && file_iosb.information == 8 && file_offset == 0);
    stage = 0x5403;
    file_offset = -2;
    status(CALL(5, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(write_bytes+8), 4, PTR(&file_offset), 0), 0);
    require(file_iosb.status == 0 && file_iosb.information == 4 && file_offset == -2);
    stage = 0x5404;
    file_offset = -1;
    status(CALL(5, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(write_bytes+12), 4, PTR(&file_offset), 0), 0);
    require(file_iosb.information == 4 && file_offset == -1);
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), 1, PTR(&file_offset), 0), 0xc000000d);
    file_offset = -3;
    status(CALL(5, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(write_bytes), 1, PTR(&file_offset), 0), 0xc000000d);
    file_offset = 0;
    status(CALL(3, file_handles[0], 0, 0, 0, PTR(&file_iosb),
                PTR(file_bytes), sizeof(file_bytes), PTR(&file_offset), 0), 0);
    require(file_iosb.information == sizeof(file_bytes) && file_offset == 0);
    for (unsigned i=0; i<sizeof(file_bytes); ++i) require(file_bytes[i]==write_bytes[i]);
    status(CALL(0xc, file_handles[0]), 0);
    print("[NATIVE-SERVICES] synchronous file completion passed\r\n");
}

static u8 directory_output[1024] __attribute__((aligned(8)));
static u16 directory_filter[]={'N','T','O','S','K','R','N','L','.','E','X','E'};
static void directory_queries(void) {
    stage=0x5900;
    /* Open System32; every class below must return the same selected file. */
    file_name=(struct Unicode){19*2,19*2,0,PTR(file_path)};
    file_attributes=(struct Attributes){sizeof(file_attributes),0,0,PTR(&file_name),0x40,0,0,0};
    u64 directory=0;
    status(CALL(0x52,PTR(&directory),0x100001,PTR(&file_attributes),PTR(&file_iosb),0,0,7,1,0x21,0,0),0);
    struct Unicode filter={sizeof(directory_filter),0,0,PTR(directory_filter)};
    memset(directory_output,0xa5,sizeof(directory_output));
    status(CALL(0x32,directory,0,0,0,PTR(&file_iosb),PTR(directory_output),17,12,0,PTR(&filter),0),0x80000005);
    require(file_iosb.information==17 && load32(directory_output+8)==24 && directory_output[17]==0xa5);
    stage=0x5901;
    memset(directory_output,0xa5,sizeof(directory_output));
    status(CALL(0x32,directory,0,0,0,PTR(&file_iosb),PTR(directory_output),17,12,0,0,0),0);
    require(file_iosb.information==0 && directory_output[0]==0xa5);
    /* Later names are captured, but cannot replace the first search expression. */
    for(unsigned i=0;i<12;++i) directory_filter[i]='z';
    const u32 classes[]={1,2,3,12,37,38};
    const u32 offsets[]={0x40,0x44,0x5e,0xc,0x68,0x50};
    for(unsigned i=0;i<6;++i) {
        stage=0x5910+i;
        memset(directory_output,0xa5,sizeof(directory_output));
        status(CALL(0x32,directory,0,0,0,PTR(&file_iosb),PTR(directory_output),sizeof(directory_output),classes[i],1,PTR(&filter),i!=0),0);
        require(file_iosb.information==offsets[i]+24 && load32(directory_output)==0);
        require(load32(directory_output+(classes[i]==12?8:0x3c))==24);
        for(unsigned j=0;j<24;++j) require(directory_output[offsets[i]+j]==((const u8*)(file_path+20))[j]);
        require(directory_output[offsets[i]+24]==0xa5);
        status(CALL(0x32,directory,0,0,0,PTR(&file_iosb),PTR(directory_output),sizeof(directory_output),classes[i],1,0,0),0x80000006);
        require(file_iosb.status==0x80000006 && file_iosb.information==0);
    }
    status(CALL(0xc,directory),0);
    print("[NATIVE-SERVICES] directory query layouts cursor filter passed\r\n");
}

static u8 server_meta_input[20] __attribute__((aligned(4)));
static u8 server_meta_output[24] __attribute__((aligned(4)));
static u32 server_meta_kind, server_meta_mode, server_meta_x, server_meta_y;
static void server_metafiles(void) {
    for (unsigned kind=0; kind<2; ++kind) {
        stage=0x5800+kind;
        for (unsigned i=0; i<sizeof(server_meta_input); ++i) server_meta_input[i]=(u8)(i*7+kind);
        const u32 tag=kind ? 0x5845464d : 0x5f50464d;
        u64 handle=CALL(0x1140, tag, sizeof(server_meta_input), PTR(server_meta_input), 8, -123, 456);
        require(handle!=0);
        status(CALL(0x122c, handle, 0, 0, 0, 0, 0, 0), sizeof(server_meta_input));
        memset(server_meta_output, 0xa5, sizeof(server_meta_output));
        status(CALL(0x122c, handle, sizeof(server_meta_input), PTR(server_meta_output),
                    PTR(&server_meta_kind), PTR(&server_meta_mode), PTR(&server_meta_x), PTR(&server_meta_y)), sizeof(server_meta_input));
        require(server_meta_kind==tag && server_meta_mode==8 && server_meta_x==(u32)-123 && server_meta_y==456);
        for (unsigned i=0; i<sizeof(server_meta_input); ++i) require(server_meta_output[i]==server_meta_input[i]);
        for (unsigned i=sizeof(server_meta_input); i<sizeof(server_meta_output); ++i) require(server_meta_output[i]==0xa5);
        stage=0x5810+kind;
        server_meta_kind=0xcccccccc;
        status(CALL(0x122c, handle, sizeof(server_meta_input)-1, PTR(server_meta_output),
                    PTR(&server_meta_kind), PTR(&server_meta_mode), PTR(&server_meta_x), PTR(&server_meta_y)), 0);
        require(server_meta_kind==0xcccccccc);
        /* Metadata is written in x,y,kind,mode order before a data fault. */
        status(CALL(0x122c, handle, sizeof(server_meta_input), 1,
                    PTR(&server_meta_kind), PTR(&server_meta_mode), PTR(&server_meta_x), PTR(&server_meta_y)), 0);
        require(server_meta_kind==tag);
        status(CALL(0x1023, handle), 1);
        status(CALL(0x122c, handle, 0, 0, 0, 0, 0, 0), 0);
    }
    print("[NATIVE-SERVICES] server metafile roundtrip lifetime passed\r\n");
    stage=0x5820;
    status(CALL(0x1140, 0, 20, PTR(server_meta_input), 0, 0, 0), 0);
    status(CALL(0x1140, 0x5f50464d, 20, PTR(server_meta_input)+1, 0, 0, 0), 0);
    status(CALL(0x1140, 0x5f50464d, 0, 0, 0, 0, 0), 0);
    u64 empty=CALL(0x1140, 0x5f50464d, 0, 1, 0, 0, 0);
    require(empty!=0);
    status(CALL(0x122c, empty, 0, 0, 0, 0, 0, 0), 0);
    status(CALL(0x1023, empty), 1);
    print("[NATIVE-SERVICES] server metafile capture validation passed\r\n");
}

static u64 manager_handles[2];
static void install_ui_language(void) {
    stage=0x5a00;
    u16 language=0;
    status(CALL(0x11c,PTR(&language)),0);
    require(language==0x409);
    status(CALL(0xda),0xc0000034);
    status(CALL(0xc1,0xabcd0409,0),0);
    status(CALL(0x11c,1),0xc0000005);
    /* Bootstrap has no installed-image NLS key. Publication still precedes
     * that failed open; identical-language requests do not retry the write. */
    status(CALL(0xc1,0x804,0),0xc0000034);
    status(CALL(0x11c,PTR(&language)),0);
    require(language==0x804);
    status(CALL(0x41,PTR(&language)),0);
    require(language==0x804);
    status(CALL(0xc1,0x804,0),0);
    status(CALL(0xda),0xc0000034);
    print("[NATIVE-SERVICES] install language publication passed\r\n");
    stage=0x5a01;
    status(CALL(0xc1,0x12340411,0x100),0xc0000034);
    status(CALL(0xda),0);
    status(CALL(0x11c,PTR(&language)),0);
    require(language==0x411);
    status(CALL(0x41,PTR(&language)),0);
    require(language==0x411);
    status(CALL(0xc1,0x12340411,0),0xc0000001);
    status(CALL(0xc1,0x411,0),0);
    status(CALL(0xc1,0x409,0),0xc0000001);
    print("[NATIVE-SERVICES] install language commit passed\r\n");
}
/* Native entry points and their saved state reach the actual mapping consumer. */
static void dc_device_dimensions(void) {
    stage = 56;
    status(CALL(0x1212, 0), 0xffffffff);
    status(CALL(0x126c, 0, 100, 200), 0);
    u64 dc = CALL(0x1055, 0);
    require(dc != 0);
    status(CALL(0x1212, dc), 1);
    u64 first = CALL(0x106d, 37, 19, 1, 1, 0);
    u64 second = CALL(0x106d, 13, 7, 1, 32, 0);
    require(first != 0 && second != 0);
    CALL(0x100b, dc, first);
    status(CALL(0x1212, dc), 37);
    status(CALL(0x103b, dc), 1);
    require(CALL(0x100b, dc, second) == first);
    status(CALL(0x1212, dc), 13);
    status(CALL(0x103a, dc, -1), 1);
    status(CALL(0x1212, dc), 37);
    status(CALL(0x126c, dc, 0, 200), 0);
    status(CALL(0x126c, dc, 100, 0), 0);
    status(CALL(0x126c, dc, 0x100000000ULL, 200), 0);
    status(CALL(0x10e6, dc, 100, 100, 100, 100), 1);
    u32 previous = 0;
    status(CALL(0x1068, dc, 8, 7, PTR(&previous)), 1);
    require(previous == 1);
    status(CALL(0x126c, dc, 100, 200), 1);
    int point[2] = {-1, -1};
    status(CALL(0x1073, dc, 1, PTR(point)), 1);
    require(point[0] == 100 && point[1] == -50);
    status(CALL(0x103b, dc), 1);
    status(CALL(0x126c, dc, 100, 100000), 1);
    status(CALL(0x1073, dc, 1, PTR(point)), 1);
    require(point[0] == 100 && point[1] == 0);
    status(CALL(0x103a, dc, -1), 1);
    status(CALL(0x1073, dc, 1, PTR(point)), 1);
    require(point[0] == 100 && point[1] == -50);
    status(CALL(0x1212, dc), 37);
    status(CALL(0x1023, dc), 1);
    status(CALL(0x1212, dc), 0xffffffff);
    status(CALL(0x1023, first), 1);
    status(CALL(0x1023, second), 1);
    print("[NATIVE-SERVICES] dc device dimensions passed\r\n");
}

static void volatile_manager_recovery(void) {
    stage = 55;
    status(CALL(0x160, 0, 2, 1, ~0u), 0xc0000003);
    status(CALL(0x160, 0, 3, 1, 1), 0xc0000004);
    status(CALL(0x160, 0, 3, 1, 0), 0xc0000008);
    status(CALL(0xa9, PTR(manager_handles), 2, 0, 0, 1, 0), 0);
    require(manager_handles[0] != 0);
    status(CALL(0x160, manager_handles[0], 3, 1, 0), 0xc019003b);
    status(CALL(0x160, manager_handles[0], 3, ~0ULL, 0), 0xc019003b);
    status(CALL(0xa9, PTR(manager_handles+1), 1, 0, 0, 1, 0), 0);
    status(CALL(0x160, manager_handles[1], 3, 0, 0), 0xc0000022);
    status(CALL(0xc, manager_handles[0]), 0);
    status(CALL(0xc, manager_handles[1]), 0);
    status(CALL(0x160, manager_handles[0], 3, 1, 0), 0xc0000008);
    print("[NATIVE-SERVICES] volatile manager recovery passed\r\n");
}

static volatile u32 retired_sentinels[32];
static void retired_gui_services(void) {
    stage = 57;
    status(CALL(0x123a), 1);
    status(CALL(0x123b), 0);
    status(CALL(0x1336, 0), 0);
    status(CALL(0x1336, ~0ULL), 0);
    print("[NATIVE-SERVICES] retired gui services passed\r\n");
    stage = 58;
    for (unsigned i=0; i<32; ++i) retired_sentinels[i]=0x71ae0000u+i;
    const u64 ignored[] = {PTR(retired_sentinels),0,1,0xffffffffULL,
                          0x100000000ULL,0x7fffffffffffULL,~0ULL};
    for (unsigned i=0; i<sizeof(ignored)/sizeof(ignored[0]); ++i) {
        u64 value=ignored[i];
        last=CALL(0x1206,value,value,value,value,value);
        require(last==0x00000000c0000001ULL);
        last=CALL(0x122d,value,value,value,value);
        require(last==0);
        last=CALL(0x1277,value,value);
        require(last==0);
        for (unsigned j=0; j<32; ++j) require(retired_sentinels[j]==0x71ae0000u+j);
    }
    last=CALL(0x1206,0,0,0,0,PTR(retired_sentinels));
    require(last==0x00000000c0000001ULL);
    last=CALL(0x1206,0,0,0,0,~0ULL);
    require(last==0x00000000c0000001ULL);
    for (unsigned i=0; i<32; ++i) require(retired_sentinels[i]==0x71ae0000u+i);
    print("[NATIVE-SERVICES] retired fullscreen and printer entries passed\r\n");
}

static void information_dc(void) {
    stage = 59;
    status(CALL(0x123d, 0, 1), 0);
    u64 display = CALL(0x100a, 0);
    u64 memory = CALL(0x1055, 0);
    u64 bitmap = CALL(0x106d, 4, 4, 1, 32, 0);
    require(display && memory && bitmap);
    CALL(0x100b, memory, bitmap);
    status(CALL(0x123d, memory, 1), 0);
    status(CALL(0x123d, display, 0x100000000ULL), 0);
    u32 original = (u32)CALL(0x10bf, display, 1, 1);
    require(original != 0xffffffffu);
    status(CALL(0x10af, display, 1, 1, 0x123456), 0x123456);
    status(CALL(0x10af, memory, 1, 1, 0x654321), 0x654321);
    status(CALL(0x123d, display, 0x100000001ULL), 1);
    status(CALL(0x123d, display, 1), 0);
    status(CALL(0x10af, display, 1, 1, 0xabcdef), 0xffffffff);
    status(CALL(0x10bf, display, 1, 1), 0xffffffff);
    /* The syscall's source snapshot must not rediscover the framebuffer. */
    status(CALL(0x1008, memory, 1, 1, 1, 1, display, 1, 1, 0x00cc0020, 0, 0), 0);
    status(CALL(0x10bf, memory, 1, 1), 0x654321);
    /* A source-free ROP still works with an information source. */
    status(CALL(0x1008, memory, 1, 1, 1, 1, display, 1, 1, 0x00000042, 0, 0), 1);
    status(CALL(0x10bf, memory, 1, 1), 0);
    status(CALL(0x100b, display, bitmap), 0);
    status(CALL(0x123d, display, 0), 1);
    status(CALL(0x10bf, display, 1, 1), 0x123456);
    print("[NATIVE-SERVICES] information dc pixels passed\r\n");
    stage = 60;
    status(CALL(0x103b, display), 1);
    status(CALL(0x123d, display, 1), 1);
    status(CALL(0x103a, display, -1), 1);
    status(CALL(0x10bf, display, 1, 1), 0xffffffff);
    status(CALL(0x123d, display, 0), 1);
    status(CALL(0x103b, display), 1);
    status(CALL(0x123d, display, 1), 1);
    status(CALL(0x103b, display), 2);
    status(CALL(0x123d, display, 0), 1);
    status(CALL(0x103a, display, -1), 1);
    status(CALL(0x10bf, display, 1, 1), 0x123456);
    status(CALL(0x103a, display, -1), 1);
    status(CALL(0x10af, display, 1, 1, original), original);
    status(CALL(0x123d, display, 1), 1);
    status(CALL(0x1023, display), 1);
    status(CALL(0x123d, display, 0), 0);
    /* Deleting the detached display DC must leave its borrowed surface alive. */
    display = CALL(0x100a, 0);
    require(display);
    status(CALL(0x10bf, display, 1, 1), original);
    status(CALL(0x1023, display), 1);
    status(CALL(0x1023, memory), 1);
    status(CALL(0x1023, bitmap), 1);
    print("[NATIVE-SERVICES] information dc saved state lifetime passed\r\n");
}

/* An ISA entry stub aligns the initial process stack before calling C. */
void fixture_main(void) __attribute__((noreturn));
void fixture_main(void) {
    print("[NATIVE-SERVICES] started\r\n");
#if defined(NATIVE_VM_ONLY)
    instruction_cache();
    virtual_memory_capture();
    virtual_memory_handle_access();
    print("[NATIVE-SERVICES] PASS\r\n");
    park();
#endif
    native_sync_cases();
#if defined(NATIVE_SYNC_ONLY)
    print("[NATIVE-SERVICES] PASS\r\n");
    park();
#endif
#if defined(__aarch64__)
    stage = 0;
    require(exception_state_probe());
    print("[NATIVE-SERVICES] exception state passed\r\n");
#endif
    instruction_cache();
    virtual_memory_capture();
    virtual_memory_handle_access();
    legacy_service_bodies();
    retired_gui_services();
    device_object_catalog();
    dc_device_dimensions();
    information_dc();
    synchronous_file_completion();
    directory_queries();
    server_metafiles();
    volatile_manager_recovery();
    registry();
    window_text();
    session_objects();
    fonts();
    graphic_formats();
    pens();
    object_queries();
    logical_description_queries();
    install_ui_language();
    print("[NATIVE-SERVICES] PASS\r\n");
    park();
}
