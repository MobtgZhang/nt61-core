typedef __UINTPTR_TYPE__ Socket;
#define IMPORT __declspec(dllimport)
#define CALL __stdcall

IMPORT __declspec(noreturn) void CALL ExitProcess(unsigned int);
IMPORT int CALL WSAStartup(unsigned short, void *);
IMPORT int CALL WSACleanup(void);
IMPORT Socket CALL socket(int, int, int);
IMPORT int CALL connect(Socket, const void *, int);
IMPORT int CALL send(Socket, const char *, int, int);
IMPORT int CALL recv(Socket, char *, int, int);
IMPORT int CALL closesocket(Socket);
IMPORT unsigned short CALL htons(unsigned short);
IMPORT unsigned long CALL htonl(unsigned long);

struct Ipv4Endpoint {
    unsigned short family, port;
    unsigned long address;
    unsigned char padding[8];
};
_Static_assert(sizeof(struct Ipv4Endpoint) == 16, "sockaddr_in ABI");

#ifdef PROBE_DNS
struct AddrInfo {
    int flags, family, type, protocol;
    __SIZE_TYPE__ address_length;
    char *canonical_name;
    struct Ipv4Endpoint *address;
    struct AddrInfo *next;
};
IMPORT int CALL getaddrinfo(const char *, const char *, const struct AddrInfo *, struct AddrInfo **);
IMPORT void CALL freeaddrinfo(struct AddrInfo *);

static int resolve_localhost(void) {
    static const struct AddrInfo hints = { .family = 2, .type = 1, .protocol = 6 };
    struct AddrInfo *result = 0;
    if (getaddrinfo("localhost", 0, &hints, &result) || !result) return 0;
    int valid = result->family == 2 && result->type == 1 && result->protocol == 6
        && result->address_length == sizeof(struct Ipv4Endpoint) && result->address
        && result->address->family == 2 && result->address->address == htonl(0x7f000001);
    freeaddrinfo(result);
    return valid;
}
#endif

static _Alignas(8) unsigned char winsock[408];
static unsigned char response[4096];
static const char request[] = "GET " PROBE_PATH " HTTP/1.0\r\nHost: 10.0.2.2\r\n\r\n";
static const char marker[] = PROBE_MARKER;

void CALL probe(void) {
    if (WSAStartup(0x0202, winsock)) ExitProcess(11);
#ifdef PROBE_DNS
    if (!resolve_localhost()) ExitProcess(19);
#endif
    Socket connection = socket(2, 1, 6);
    if (connection == (Socket)-1) ExitProcess(12);
    struct Ipv4Endpoint endpoint = {0};
    endpoint.family = 2;
    endpoint.port = htons(PROBE_PORT);
    endpoint.address = htonl(0x0a000202);
    if (connect(connection, &endpoint, sizeof(endpoint))) ExitProcess(13);

    int written = 0;
    while (written < sizeof(request) - 1) {
        int count = send(connection, request + written, sizeof(request) - 1 - written, 0);
        if (count <= 0) ExitProcess(14);
        written += count;
    }

    int received = 0;
    for (;;) {
        if (received == sizeof(response)) ExitProcess(15);
        int count = recv(connection, (char *)response + received, sizeof(response) - received, 0);
        if (count < 0) ExitProcess(16);
        if (count == 0) break;
        received += count;
    }

    int status = 17;
    if (received >= 12 && response[9] == '2' && response[10] == '0' && response[11] == '0') {
        for (int offset = 12; offset + sizeof(marker) - 1 <= received; ++offset) {
            int matched = 0;
            while (matched < sizeof(marker) - 1 && response[offset + matched] == marker[matched]) ++matched;
            if (matched == sizeof(marker) - 1) { status = 0; break; }
        }
    }
    if (closesocket(connection) || WSACleanup()) ExitProcess(18);
    ExitProcess(status);
}
