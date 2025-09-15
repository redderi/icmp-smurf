
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#include <string>
#include <stdexcept>

#pragma comment(lib, "Ws2_32.lib")

#define ICMP_ECHO_REQUEST 8

typedef struct {
    char target_ip[64];
    char broadcast_addr[64];
    int payload_size;
    uint64_t packets;
    int thread_id;
    DWORD_PTR affinity_mask;
    uint64_t bytes_sent;
    double duration;
} thread_args_t;

typedef uint8_t byte;

typedef struct {
    byte type;
    byte code;
    uint16_t checksum;
    uint16_t identifier;
    uint16_t sequence;
} ICMP_HEADER;

struct IPHeader {
    uint8_t  ver_ihl;      // версия + длина заголовка
    uint8_t  tos;
    uint16_t total_length;
    uint16_t id;
    uint16_t flags_offset;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dest_addr;
};


uint16_t calculate_checksum(const uint8_t* data, size_t length) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < length; i += 2) {
        uint16_t word = (data[i] << 8) + data[i + 1];
        sum += word;
    }
    if (length % 2) {
        uint16_t word = data[length - 1] << 8;
        sum += word;
    }
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

void build_icmp_echo(ICMP_HEADER& icmp_header, char* payload, int identifier, int sequence, int payload_size) {
    icmp_header.type = ICMP_ECHO_REQUEST;
    icmp_header.code = 0;
    icmp_header.checksum = 0;
    icmp_header.identifier = htons(identifier);  // уникальный идентификатор потока
    icmp_header.sequence = htons(sequence);      // уникальная последовательность пакета
    memset(payload, 'Q', payload_size);

    std::vector<uint8_t> buf(sizeof(ICMP_HEADER) + payload_size);
    memcpy(buf.data(), &icmp_header, sizeof(ICMP_HEADER));
    memcpy(buf.data() + sizeof(ICMP_HEADER), payload, payload_size);
    icmp_header.checksum = htons(calculate_checksum(buf.data(), buf.size()));
}

std::vector<uint8_t> build_ip_header(const std::string& source_ip, const std::string& dest_ip, uint16_t payload_len) {
    IPHeader ip{};
    ip.ver_ihl = (4 << 4) | 5;
    ip.tos = 0;
    ip.total_length = htons(20 + payload_len);
    ip.id = htons(54321);
    ip.flags_offset = 0;
    ip.ttl = 64;
    ip.protocol = 1; // ICMP
    ip.checksum = 0;

    if (inet_pton(AF_INET, source_ip.c_str(), &ip.src_addr) != 1)
        throw std::runtime_error("Invalid source IP");
    if (inet_pton(AF_INET, dest_ip.c_str(), &ip.dest_addr) != 1)
        throw std::runtime_error("Invalid dest IP");

    std::vector<uint8_t> buf(sizeof(IPHeader));
    memcpy(buf.data(), &ip, sizeof(IPHeader));
    ip.checksum = htons(calculate_checksum(buf.data(), buf.size()));
    memcpy(buf.data(), &ip, sizeof(IPHeader));
    return buf;
}

static inline uint64_t now_ns(void) {
    LARGE_INTEGER freq, t;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t);
    return (uint64_t)(t.QuadPart * (1000000000.0 / (double)freq.QuadPart));
}

unsigned __stdcall worker_thread(void *arg) {
    thread_args_t *a = (thread_args_t*)arg;

    SOCKET s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s == INVALID_SOCKET) {
        fprintf(stderr, "[T%d] socket() failed: %d\n", a->thread_id, WSAGetLastError());
        return 1;
    }

    int opt = 1;
    setsockopt(s, IPPROTO_IP, IP_HDRINCL, (const char*)&opt, sizeof(opt));

    int sndbuf = 512 * 1024 * 1024; // 512 MB
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&sndbuf, sizeof(sndbuf));

    if (a->affinity_mask)
        SetThreadAffinityMask(GetCurrentThread(), a->affinity_mask);

    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    InetPtonA(AF_INET, a->target_ip, &dst.sin_addr);

    int packet_size = sizeof(IPHeader) + sizeof(ICMP_HEADER) + a->payload_size;
    int B = 1024; 
    std::vector<std::vector<char>> batch(B, std::vector<char>(packet_size));

    std::vector<uint8_t> ip_header = build_ip_header(a->target_ip, a->broadcast_addr, sizeof(ICMP_HEADER) + a->payload_size);
    for (int i = 0; i < B; ++i)
        memcpy(batch[i].data(), ip_header.data(), sizeof(IPHeader));

    static std::vector<char> prefilled_payload(a->payload_size, 'Q');

    uint64_t sent_bytes = 0;
    uint64_t start = now_ns();
    uint64_t seq = 0;

    while (seq < a->packets) {
        int to_send = (int)((a->packets - seq) >= (uint64_t)B ? B : (a->packets - seq));

        for (int i = 0; i < to_send; ++i) {
            ICMP_HEADER* icmp = (ICMP_HEADER*)(batch[i].data() + sizeof(IPHeader));
            icmp->type = ICMP_ECHO_REQUEST;
            icmp->code = 0;
            icmp->identifier = htons(a->thread_id + 1);
            icmp->sequence = htons((int)seq + 1);

            memcpy(batch[i].data() + sizeof(IPHeader) + sizeof(ICMP_HEADER),
                   prefilled_payload.data(), a->payload_size);


            std::vector<uint8_t> buf(sizeof(ICMP_HEADER) + a->payload_size);
            memcpy(buf.data(), icmp, sizeof(ICMP_HEADER));
            memcpy(buf.data() + sizeof(ICMP_HEADER),
                   prefilled_payload.data(), a->payload_size);
            icmp->checksum = htons(calculate_checksum(buf.data(), buf.size()));

            ++seq;
        }

        for (int i = 0; i < to_send; ++i) {
            int res = sendto(s, batch[i].data(), packet_size, 0, (struct sockaddr*)&dst, sizeof(dst));
            if (res == SOCKET_ERROR) {
                int err = WSAGetLastError();
                if (err == WSAENOBUFS || err == WSAEWOULDBLOCK) {
                    Sleep(0);
                    --i;
                    continue;
                }
                fprintf(stderr, "[T%d] sendto error: %d\n", a->thread_id, err);
            } else {
                sent_bytes += res;
            }
        }
    }

    uint64_t end = now_ns();
    a->bytes_sent = sent_bytes;
    a->duration = (end - start) / 1e9;

    closesocket(s);
    return 0;
}


int main(int argc, char **argv) {
    if (argc < 7) {
        printf("Usage: %s <target_ip> <broadcast_addr> <threads> <payload_size> <packets_per_thread> <batch_size>\n", argv[0]);
        return 1;
    }

    char *target_ip = argv[1];
    char *broadcast_addr = argv[2];
    int threads = atoi(argv[3]);
    int payload_size = atoi(argv[4]);
    uint64_t packets_per_thread = _strtoui64(argv[5], NULL, 10);
    int batch_size = atoi(argv[6]);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    HANDLE *tids = (HANDLE*)malloc(sizeof(HANDLE) * threads);
    thread_args_t *args = (thread_args_t*)calloc(threads, sizeof(thread_args_t));
    SYSTEM_INFO si; GetSystemInfo(&si);
    DWORD_PTR cpu_count = si.dwNumberOfProcessors;

    for (int i = 0; i < threads; ++i) {
        strncpy(args[i].target_ip, target_ip, sizeof(args[i].target_ip)-1);
        strncpy(args[i].broadcast_addr, broadcast_addr, sizeof(args[i].broadcast_addr)-1);
        args[i].payload_size = payload_size;
        args[i].packets = packets_per_thread;
        args[i].thread_id = i;
        int cpu = i % (int)cpu_count;
        args[i].affinity_mask = ((DWORD_PTR)1 << cpu);
        args[i].bytes_sent = 0;
        args[i].duration = 0.0;
    }

    uint64_t wall_start = now_ns();
    for (int i = 0; i < threads; ++i) {
        unsigned threadID;
        tids[i] = (HANDLE)_beginthreadex(NULL, 0, worker_thread, &args[i], 0, &threadID);
        if (!tids[i]) fprintf(stderr, "CreateThread failed: %d\n", GetLastError());
    }

    WaitForMultipleObjects(threads, tids, TRUE, INFINITE);

    uint64_t total_bytes = 0;
    double max_dur = 0.0;
    for (int i = 0; i < threads; ++i) {
        total_bytes += args[i].bytes_sent;
        if (args[i].duration > max_dur) max_dur = args[i].duration;
        CloseHandle(tids[i]);
    }
    uint64_t wall_end = now_ns();
    double wall = (wall_end - wall_start) / 1e9;
    double mbits = (double)total_bytes * 8.0 / 1e6;

    printf("Sent %llu bytes in %.3f s (wall), max thread time %.3f s\n",
           (unsigned long long)total_bytes, wall, max_dur);
    printf("Throughput: %.2f Mbit/s (aggregate)\n", mbits / wall);

    free(tids);
    free(args);
    WSACleanup();
    return 0;
}
