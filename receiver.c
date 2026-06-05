/*
 * TCP PCAP Frame Receiver
 * Receives frames sent by tcpreplay --host/--port in the format:
 *   [MAGIC 4B "PCAP"] + [LENGTH 4B big-endian] + [PAYLOAD]
 *
 * Usage: ./receiver <port>
 *        Displays: packet count, PPS, and bit rate (bps/Mbps)
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAGIC_LEN   4
#define HEADER_LEN  8          /* 4 magic + 4 length */
#define MAX_PKT_LEN 65536
#define PRINT_INTERVAL_SEC 1   /* print stats every second */

static const uint8_t MAGIC[4] = {'P', 'C', 'A', 'P'};

static volatile int g_running = 1;

static void handle_sigint(int sig)
{
    (void)sig;
    g_running = 0;
}

/* Returns current time in nanoseconds */
static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Read exactly n bytes from fd; returns 0 on success, -1 on error/EOF */
static int read_exact(int fd, uint8_t *buf, size_t n)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r = read(fd, buf + done, n - done);
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        return 1;
    }

    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port: %s\n", argv[1]);
        return 1;
    }

    /* Set up listening socket */
    int lsock = socket(AF_INET, SOCK_STREAM, 0);
    if (lsock < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons((uint16_t)port);

    if (bind(lsock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(lsock);
        return 1;
    }

    if (listen(lsock, 1) < 0) {
        perror("listen");
        close(lsock);
        return 1;
    }

    signal(SIGINT, handle_sigint);
    printf("Listening on port %d...\n", port);
    fflush(stdout);

    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    int csock = accept(lsock, (struct sockaddr *)&client_addr, &client_len);
    if (csock < 0) {
        if (errno == EINTR) {
            close(lsock);
            return 0;
        }
        perror("accept");
        close(lsock);
        return 1;
    }

    printf("Connected from %s:%d\n",
           inet_ntoa(client_addr.sin_addr),
           ntohs(client_addr.sin_port));
    fflush(stdout);

    uint8_t header[HEADER_LEN];
    uint8_t *pktbuf = malloc(MAX_PKT_LEN);
    if (!pktbuf) {
        fprintf(stderr, "Out of memory\n");
        close(csock);
        close(lsock);
        return 1;
    }

    /* Stats */
    uint64_t total_pkts  = 0;
    uint64_t total_bytes = 0;

    /* Per-interval stats */
    uint64_t interval_pkts  = 0;
    uint64_t interval_bytes = 0;
    uint64_t interval_start = now_ns();

    while (g_running) {
        /* Read header: MAGIC(4) + LENGTH(4) */
        if (read_exact(csock, header, HEADER_LEN) < 0)
            break;

        /* Verify magic */
        if (memcmp(header, MAGIC, MAGIC_LEN) != 0) {
            fprintf(stderr, "Bad magic: %02x %02x %02x %02x\n",
                    header[0], header[1], header[2], header[3]);
            break;
        }

        /* Parse payload length (big-endian) */
        uint32_t pkt_len;
        memcpy(&pkt_len, header + MAGIC_LEN, 4);
        pkt_len = ntohl(pkt_len);

        if (pkt_len == 0 || pkt_len > MAX_PKT_LEN) {
            fprintf(stderr, "Invalid packet length: %u\n", pkt_len);
            break;
        }

        /* Read payload */
        if (read_exact(csock, pktbuf, pkt_len) < 0)
            break;

        total_pkts++;
        total_bytes += pkt_len;
        interval_pkts++;
        interval_bytes += pkt_len;

        /* Print stats every PRINT_INTERVAL_SEC seconds */
        uint64_t now = now_ns();
        uint64_t elapsed_ns = now - interval_start;
        if (elapsed_ns >= (uint64_t)PRINT_INTERVAL_SEC * 1000000000ULL) {
            double elapsed_s = (double)elapsed_ns / 1e9;
            double pps   = (double)interval_pkts  / elapsed_s;
            double bps   = (double)(interval_bytes * 8) / elapsed_s;
            double mbps  = bps / 1e6;

            printf("Pkts: %9llu  |  PPS: %10.0f  |  Rate: %9.3f Mbps  |  Total pkts: %llu\n",
                   (unsigned long long)interval_pkts,
                   pps, mbps,
                   (unsigned long long)total_pkts);
            fflush(stdout);

            interval_pkts  = 0;
            interval_bytes = 0;
            interval_start = now;
        }
    }

    /* Final summary */
    printf("\n--- Summary ---\n");
    printf("Total packets received: %llu\n", (unsigned long long)total_pkts);
    printf("Total bytes received:   %llu\n", (unsigned long long)total_bytes);

    free(pktbuf);
    close(csock);
    close(lsock);
    return 0;
}
