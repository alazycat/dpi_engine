/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * utils.c - Utility Functions Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <sys/time.h>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <sys/sysinfo.h>
#endif

#include "utils.h"
#include "log.h"

/* ============================================================================
 * Error Strings
 * ============================================================================ */

/* Error code to string mapping */
static const struct {
    int code;
    const char *msg;
} error_map[] = {
    /* Common errors */
    { -DPI_EINVAL,          "Invalid argument" },
    { -DPI_ENOMEM,          "Out of memory" },
    { -DPI_ENOENT,          "Entry not found" },
    { -DPI_EEXIST,          "Entry already exists" },
    { -DPI_EAGAIN,          "Try again" },
    { -DPI_EOVERFLOW,       "Buffer overflow" },
    { -DPI_EINTERNAL,       "Internal error" },
    { -DPI_ETIMEOUT,        "Timeout" },
    { -DPI_EBUSY,           "Resource busy" },
    { -DPI_ENOTSUP,         "Not supported" },
    { -DPI_EIO,             "I/O error" },

    /* DPDK errors */
    { -DPI_E_DPDK_INIT,     "DPDK initialization failed" },
    { -DPI_E_DPDK_PORT,     "Port error" },
    { -DPI_E_DPDK_QUEUE,    "Queue error" },
    { -DPI_E_DPDK_MEMPOOL,  "Mempool error" },
    { -DPI_E_DPDK_MBUF,     "mbuf error" },
    { -DPI_E_DPDK_RING,     "Ring error" },
    { -DPI_E_DPDK_START,    "Port start error" },
    { -DPI_E_DPDK_STOP,     "Port stop error" },
    { -DPI_E_DPDK_CONFIG,   "DPDK config error" },
    { -DPI_E_DPDK_NO_PKT,   "No packet available" },

    /* DPI errors */
    { -DPI_E_DPI_INIT,      "DPI engine init failed" },
    { -DPI_E_DPI_FLOW,      "Flow error" },
    { -DPI_E_DPI_PROTO,     "Protocol detection error" },
    { -DPI_E_DPI_TABLE,     "Flow table error" },
    { -DPI_E_DPI_TIMEOUT,   "Flow timeout" },
    { -DPI_E_DPI_DETECT,    "Detection failed" },
    { -DPI_E_DPI_OVERFLOW,  "Flow table full" },

    /* Metadata errors */
    { -DPI_E_META_TYPE,     "Unknown metadata type" },
    { -DPI_E_META_PARSE,    "Parse error" },
    { -DPI_E_META_TRUNC,    "Truncated data" },
    { -DPI_E_META_OUTPUT,   "Output error" },

    /* IPC errors */
    { -DPI_E_IPC_INIT,      "IPC init failed" },
    { -DPI_E_IPC_RING,      "Ring error" },
    { -DPI_E_IPC_SEND,      "Send error" },
    { -DPI_E_IPC_RECV,      "Receive error" },
    { -DPI_E_IPC_MSG,       "Invalid message" },
    { -DPI_E_IPC_FULL,      "Ring full" },
    { -DPI_E_IPC_EMPTY,     "Ring empty" },
    { -DPI_E_IPC_TIMEOUT,   "IPC timeout" },

    /* File restore errors */
    { -DPI_E_FILE_INIT,     "File restore init failed" },
    { -DPI_E_FILE_OPEN,     "File open error" },
    { -DPI_E_FILE_WRITE,    "File write error" },
    { -DPI_E_FILE_REASM,    "Reassembly error" },
    { -DPI_E_FILE_INVAL,    "Invalid file" },
    { -DPI_E_FILE_FULL,     "Disk full" },
    { -DPI_E_FILE_INTEGRITY,"Integrity check failed" },
    { -DPI_E_FILE_TIMEOUT,  "File transfer timeout" },

    /* Config errors */
    { -DPI_E_CONFIG_PARSE,  "Config parse error" },
    { -DPI_E_CONFIG_FILE,   "Config file error" },
    { -DPI_E_CONFIG_KEY,    "Missing key" },
    { -DPI_E_CONFIG_VALUE,  "Invalid value" },
    { -DPI_E_CONFIG_SECT,   "Missing section" },
};

const char *dpi_strerror(int err)
{
    size_t i;

    if (err == DPI_SUCCESS) {
        return "Success";
    }

    for (i = 0; i < sizeof(error_map) / sizeof(error_map[0]); i++) {
        if (error_map[i].code == err) {
            return error_map[i].msg;
        }
    }

    return "Unknown error";
}

/* ============================================================================
 * String Utilities
 * ============================================================================ */

char *dpi_strlcpy(char *dest, const char *src, size_t size)
{
    size_t src_len;

    if (dest == NULL || src == NULL) {
        errno = EINVAL;
        return NULL;
    }

    if (size == 0) {
        return dest;
    }

    src_len = strlen(src);
    if (src_len >= size) {
        src_len = size - 1;
    }

    memcpy(dest, src, src_len);
    dest[src_len] = '\0';

    return dest;
}

char *dpi_json_escape(const char *src, char *dest, size_t dest_size)
{
    size_t src_len;
    size_t i, j;

    if (dest == NULL || src == NULL) {
        errno = EINVAL;
        return NULL;
    }

    if (dest_size == 0) {
        return NULL;
    }

    src_len = strlen(src);
    j = 0;

    for (i = 0; i < src_len && j + 1 < dest_size; i++) {
        unsigned char c = (unsigned char)src[i];

        if (c == '"' || c == '\\') {
            if (j + 2 >= dest_size) break;
            dest[j++] = '\\';
            dest[j++] = c;
        } else if (c == '\n') {
            if (j + 2 >= dest_size) break;
            dest[j++] = '\\';
            dest[j++] = 'n';
        } else if (c == '\t') {
            if (j + 2 >= dest_size) break;
            dest[j++] = '\\';
            dest[j++] = 't';
        } else if (c == '\r') {
            if (j + 2 >= dest_size) break;
            dest[j++] = '\\';
            dest[j++] = 'r';
        } else if (c == '\b') {
            if (j + 2 >= dest_size) break;
            dest[j++] = '\\';
            dest[j++] = 'b';
        } else if (c == '\f') {
            if (j + 2 >= dest_size) break;
            dest[j++] = '\\';
            dest[j++] = 'f';
        } else if (c >= 32 && c < 127) {
            dest[j++] = c;
        }
        /* Skip non-printable and non-ASCII characters */
    }

    dest[j] = '\0';
    return dest;
}

size_t dpi_strlcat(char *dest, const char *src, size_t size)
{
    size_t dest_len;
    size_t src_len;
    size_t copy_len;

    dest_len = strlen(dest);
    src_len = strlen(src);

    if (dest_len >= size) {
        return dest_len + src_len;
    }

    copy_len = size - dest_len - 1;
    if (copy_len > src_len) {
        copy_len = src_len;
    }

    memcpy(dest + dest_len, src, copy_len);
    dest[dest_len + copy_len] = '\0';

    return dest_len + src_len;
}

int dpi_strcasecmp(const char *s1, const char *s2)
{
    while (*s1 && *s2) {
        int c1 = tolower((unsigned char)*s1);
        int c2 = tolower((unsigned char)*s2);

        if (c1 != c2) {
            return c1 - c2;
        }

        s1++;
        s2++;
    }

    return tolower((unsigned char)*s1) - tolower((unsigned char)*s2);
}

int dpi_strncasecmp(const char *s1, const char *s2, size_t n)
{
    while (n > 0 && *s1 && *s2) {
        int c1 = tolower((unsigned char)*s1);
        int c2 = tolower((unsigned char)*s2);

        if (c1 != c2) {
            return c1 - c2;
        }

        s1++;
        s2++;
        n--;
    }

    if (n == 0) {
        return 0;
    }

    return tolower((unsigned char)*s1) - tolower((unsigned char)*s2);
}

char *dpi_trim(char *str)
{
    char *end;

    /* Trim leading space */
    while (isspace((unsigned char)*str)) {
        str++;
    }

    if (*str == '\0') {
        return str;
    }

    /* Trim trailing space */
    end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) {
        end--;
    }
    end[1] = '\0';

    return str;
}

bool dpi_str_starts_with(const char *str, const char *prefix)
{
    size_t prefix_len;

    if (str == NULL || prefix == NULL) {
        return false;
    }

    prefix_len = strlen(prefix);
    return strncmp(str, prefix, prefix_len) == 0;
}

bool dpi_str_ends_with(const char *str, const char *suffix)
{
    size_t str_len;
    size_t suffix_len;

    if (str == NULL || suffix == NULL) {
        return false;
    }

    str_len = strlen(str);
    suffix_len = strlen(suffix);

    if (suffix_len > str_len) {
        return false;
    }

    return strcmp(str + str_len - suffix_len, suffix) == 0;
}

/* ============================================================================
 * Memory Utilities
 * ============================================================================ */

void *dpi_zmalloc(size_t size)
{
    void *ptr;

    ptr = malloc(size);
    if (ptr != NULL) {
        memset(ptr, 0, size);
    }

    return ptr;
}

void *dpi_aligned_alloc(size_t size, size_t alignment)
{
    void *ptr;

#ifdef _WIN32
    ptr = _aligned_malloc(size, alignment);
#else
    if (posix_memalign(&ptr, alignment, size) != 0) {
        return NULL;
    }
#endif

    return ptr;
}

void dpi_aligned_free(void *ptr)
{
#ifdef _WIN32
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

int dpi_memcmp_mask(const void *s1, const void *s2,
                    const void *mask, size_t n)
{
    const uint8_t *p1 = s1;
    const uint8_t *p2 = s2;
    const uint8_t *m = mask;
    size_t i;

    for (i = 0; i < n; i++) {
        if ((p1[i] & m[i]) != (p2[i] & m[i])) {
            return 1;
        }
    }

    return 0;
}

/* ============================================================================
 * Time Utilities
 * ============================================================================ */

uint64_t dpi_time_ms(void)
{
    struct timeval tv;

    gettimeofday(&tv, NULL);

    return (uint64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

uint64_t dpi_time_us(void)
{
    struct timeval tv;

    gettimeofday(&tv, NULL);

    return (uint64_t)tv.tv_sec * 1000000 + tv.tv_usec;
}

uint64_t dpi_mono_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);

    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

int dpi_time_format(time_t time, char *buf, size_t size)
{
    struct tm tm;

    localtime_r(&time, &tm);

    return snprintf(buf, size, "%04d-%02d-%02d %02d:%02d:%02d",
                    tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                    tm.tm_hour, tm.tm_min, tm.tm_sec);
}

int dpi_duration_format(uint32_t seconds, char *buf, size_t size)
{
    uint32_t days, hours, minutes, secs;
    int n = 0;

    days = seconds / 86400;
    seconds %= 86400;
    hours = seconds / 3600;
    seconds %= 3600;
    minutes = seconds / 60;
    secs = seconds % 60;

    if (days > 0) {
        n = snprintf(buf, size, "%ud %uh %um %us", days, hours, minutes, secs);
    } else if (hours > 0) {
        n = snprintf(buf, size, "%uh %um %us", hours, minutes, secs);
    } else if (minutes > 0) {
        n = snprintf(buf, size, "%um %us", minutes, secs);
    } else {
        n = snprintf(buf, size, "%us", secs);
    }

    return n;
}

/* ============================================================================
 * Network Utilities
 * ============================================================================ */

char *dpi_ip_to_str(uint32_t ip, char *buf, size_t size)
{
    /* IP is stored in network byte order, convert to host order for display */
    uint32_t host_ip = ntohl(ip);
    snprintf(buf, size, "%u.%u.%u.%u",
             (host_ip >> 24) & 0xFF,
             (host_ip >> 16) & 0xFF,
             (host_ip >> 8) & 0xFF,
             host_ip & 0xFF);
    return buf;
}

int dpi_str_to_ip(const char *str, uint32_t *ip)
{
    struct in_addr addr;

    if (inet_pton(AF_INET, str, &addr) != 1) {
        return -DPI_EINVAL;
    }

    *ip = addr.s_addr;
    return DPI_SUCCESS;
}

char *dpi_mac_to_str(const uint8_t *mac, char *buf, size_t size)
{
    snprintf(buf, size, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

int dpi_str_to_mac(const char *str, uint8_t *mac)
{
    unsigned int values[6];
    int i;

    if (sscanf(str, "%02X:%02X:%02X:%02X:%02X:%02X",
               &values[0], &values[1], &values[2],
               &values[3], &values[4], &values[5]) != 6) {
        return -DPI_EINVAL;
    }

    for (i = 0; i < 6; i++) {
        if (values[i] > 255) {
            return -DPI_EINVAL;
        }
        mac[i] = (uint8_t)values[i];
    }

    return DPI_SUCCESS;
}

uint16_t dpi_checksum(const void *data, uint16_t len,
                       uint32_t src_ip, uint32_t dst_ip,
                       uint8_t protocol)
{
    const uint16_t *ptr = data;
    uint32_t sum = 0;
    uint16_t i;

    /* Pseudo header checksum */
    sum += (src_ip >> 16) & 0xFFFF;
    sum += src_ip & 0xFFFF;
    sum += (dst_ip >> 16) & 0xFFFF;
    sum += dst_ip & 0xFFFF;
    sum += protocol;
    sum += len;

    /* Data checksum */
    for (i = 0; i < len / 2; i++) {
        sum += ptr[i];
    }

    if (len & 1) {
        sum += ((const uint8_t *)data)[len - 1];
    }

    /* Fold 32-bit sum to 16 bits */
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (uint16_t)~sum;
}

/* ============================================================================
 * Bit Utilities
 * ============================================================================ */

int dpi_clz(uint32_t x)
{
    if (x == 0) {
        return 32;
    }

#ifdef __GNUC__
    return __builtin_clz(x);
#else
    int n = 0;
    if ((x & 0xFFFF0000) == 0) { n += 16; x <<= 16; }
    if ((x & 0xFF000000) == 0) { n += 8;  x <<= 8;  }
    if ((x & 0xF0000000) == 0) { n += 4;  x <<= 4;  }
    if ((x & 0xC0000000) == 0) { n += 2;  x <<= 2;  }
    if ((x & 0x80000000) == 0) { n += 1; }
    return n;
#endif
}

int dpi_ctz(uint32_t x)
{
    if (x == 0) {
        return 32;
    }

#ifdef __GNUC__
    return __builtin_ctz(x);
#else
    int n = 0;
    if ((x & 0x0000FFFF) == 0) { n += 16; x >>= 16; }
    if ((x & 0x000000FF) == 0) { n += 8;  x >>= 8;  }
    if ((x & 0x0000000F) == 0) { n += 4;  x >>= 4;  }
    if ((x & 0x00000003) == 0) { n += 2;  x >>= 2;  }
    if ((x & 0x00000001) == 0) { n += 1; }
    return n;
#endif
}

int dpi_popcount(uint32_t x)
{
#ifdef __GNUC__
    return __builtin_popcount(x);
#else
    x = x - ((x >> 1) & 0x55555555);
    x = (x & 0x33333333) + ((x >> 2) & 0x33333333);
    x = (x + (x >> 4)) & 0x0F0F0F0F;
    x = x + (x >> 8);
    x = x + (x >> 16);
    return x & 0x3F;
#endif
}

uint32_t dpi_next_pow2(uint32_t x)
{
    if (x == 0) {
        return 1;
    }

    x--;
    x |= x >> 1;
    x |= x >> 2;
    x |= x >> 4;
    x |= x >> 8;
    x |= x >> 16;

    return x + 1;
}

/* ============================================================================
 * CRC Utilities
 * ============================================================================ */

/* CRC32 lookup table - thread-safe initialization */
static uint32_t crc32_table[256];
static volatile int crc32_table_init = 0;

static void init_crc32_table(void)
{
    uint32_t i, j, crc;

    /* Use atomic compare-and-swap for thread-safe initialization */
    if (__sync_bool_compare_and_swap(&crc32_table_init, 0, 1)) {
        /* We won the race, initialize the table */
        for (i = 0; i < 256; i++) {
            crc = i;
            for (j = 0; j < 8; j++) {
                if (crc & 1) {
                    crc = (crc >> 1) ^ 0xEDB88320;
                } else {
                    crc >>= 1;
                }
            }
            crc32_table[i] = crc;
        }
        /* Mark as fully initialized */
        __sync_bool_compare_and_swap(&crc32_table_init, 1, 2);
    } else {
        /* Another thread is initializing, wait for completion */
        while (crc32_table_init == 1) {
            /* Busy wait - table init is fast, this won't take long */
        }
    }
}

uint32_t dpi_crc32(const void *data, size_t len, uint32_t init)
{
    const uint8_t *ptr = data;
    uint32_t crc = init;
    size_t i;

    init_crc32_table();

    for (i = 0; i < len; i++) {
        crc = crc32_table[(crc ^ ptr[i]) & 0xFF] ^ (crc >> 8);
    }

    return crc;
}

/**
 * @brief SipHash-2-4 implementation for IPv6 (simplified)
 * This is a reduced version for performance
 */
static uint64_t siphash24(const uint8_t *in, size_t inlen, uint64_t k0, uint64_t k1)
{
    uint64_t v0 = k0 ^ 0x736f6d6570736575ULL;
    uint64_t v1 = k1 ^ 0x646f72616e646f6dULL;
    uint64_t v2 = k0 ^ 0x6c7967656e657261ULL;
    uint64_t v3 = k1 ^ 0x7465646279746573ULL;
    uint64_t b;
    const uint8_t *end = in + inlen - (inlen % 8);

    for (; in != end; in += 8) {
        b = *(const uint64_t *)in;
        v3 ^= b;
        v0 += v1; v1 = (v1 << 13) | (v1 >> 51); v1 ^= v0;
        v0 = (v0 << 32) | (v0 >> 32);
        v2 += v3; v3 = (v3 << 16) | (v3 >> 48); v3 ^= v2;
        v0 += v3; v3 = (v3 << 21) | (v3 >> 43); v3 ^= v0;
        v2 += v1; v1 = (v1 << 17) | (v1 >> 47); v1 ^= v2;
        v2 = (v2 << 32) | (v2 >> 32);
        v0 ^= b;
    }

    b = ((uint64_t)inlen) << 56;
    /* SipHash tail: intentional fallthrough (reference implementation) */
    switch (inlen & 7) {
    case 7: b |= ((uint64_t)in[6]) << 48; /* fall through */
    case 6: b |= ((uint64_t)in[5]) << 40; /* fall through */
    case 5: b |= ((uint64_t)in[4]) << 32; /* fall through */
    case 4: b |= ((uint64_t)in[3]) << 24; /* fall through */
    case 3: b |= ((uint64_t)in[2]) << 16; /* fall through */
    case 2: b |= ((uint64_t)in[1]) << 8;  /* fall through */
    case 1: b |= ((uint64_t)in[0]); break;
    case 0: break;
    }

    v3 ^= b;
    v0 += v1; v1 = (v1 << 13) | (v1 >> 51); v1 ^= v0;
    v0 = (v0 << 32) | (v0 >> 32);
    v2 += v3; v3 = (v3 << 16) | (v3 >> 48); v3 ^= v2;
    v0 += v3; v3 = (v3 << 21) | (v3 >> 43); v3 ^= v0;
    v2 += v1; v1 = (v1 << 17) | (v1 >> 47); v1 ^= v2;
    v2 = (v2 << 32) | (v2 >> 32);
    v0 ^= b;

    v2 ^= 0xff;
    v0 += v1; v1 = (v1 << 13) | (v1 >> 51); v1 ^= v0;
    v2 += v3; v3 = (v3 << 16) | (v3 >> 48); v3 ^= v2;
    v0 += v3; v3 = (v3 << 21) | (v3 >> 43); v3 ^= v0;
    v2 += v1; v1 = (v1 << 17) | (v1 >> 47); v1 ^= v2;
    v0 += v1; v1 = (v1 << 13) | (v1 >> 51); v1 ^= v0;
    v2 += v3; v3 = (v3 << 16) | (v3 >> 48); v3 ^= v2;
    v0 += v3; v3 = (v3 << 21) | (v3 >> 43); v3 ^= v0;
    v2 += v1; v1 = (v1 << 17) | (v1 >> 47); v1 ^= v2;

    return v0 ^ v1 ^ v2 ^ v3;
}

uint32_t dpi_flow_key_hash(const struct flow_key *key)
{
    uint32_t hash;

    if (key == NULL) {
        return 0;
    }

    if (key->src_ip.family == DPI_IP_FAMILY_IPV4) {
        /* IPv4 fast path: mix IP, ports, protocol and VLAN */
        hash = key->src_ip.v4;
        hash ^= key->dst_ip.v4;
        hash ^= ((uint32_t)key->src_port << 16) | key->dst_port;
        hash ^= ((uint32_t)key->protocol << 24) | key->vlan_id;

        /* Better mixing using multiply-shift */
        hash ^= hash >> 16;
        hash *= 0x85ebca6b;
        hash ^= hash >> 13;
        hash *= 0xc2b2ae35;
        hash ^= hash >> 16;
    } else {
        /* IPv6: SipHash for collision resistance */
        uint64_t hash64;
        uint32_t port_hash;

        /* Hash source and destination addresses */
        hash64 = siphash24(key->src_ip.v6, 16, 0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL);
        hash64 ^= siphash24(key->dst_ip.v6, 16, 0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL);

        /* Include ports, protocol, vlan - keep in lower 32 bits */
        port_hash = ((uint32_t)key->src_port << 16) | key->dst_port;
        port_hash ^= ((uint32_t)key->protocol << 8) | (key->vlan_id & 0xFF);

        hash = (uint32_t)(hash64 ^ port_hash);
    }

    return hash;
}

int dpi_flow_key_cmp(const struct flow_key *k1, const struct flow_key *k2)
{
    return memcmp(k1, k2, sizeof(struct flow_key));
}

/* ============================================================================
 * MD5 Implementation (RFC 1321)
 * ============================================================================ */

#define MD5_F(x, y, z) (((x) & (y)) | ((~x) & (z)))
#define MD5_G(x, y, z) (((x) & (z)) | ((y) & (~z)))
#define MD5_H(x, y, z) ((x) ^ (y) ^ (z))
#define MD5_I(x, y, z) ((y) ^ ((x) | (~z)))

#define MD5_ROTATE_LEFT(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define MD5_FF(a, b, c, d, x, s, ac) { \
    (a) += MD5_F((b), (c), (d)) + (x) + (ac); \
    (a) = MD5_ROTATE_LEFT((a), (s)); \
    (a) += (b); \
}

#define MD5_GG(a, b, c, d, x, s, ac) { \
    (a) += MD5_G((b), (c), (d)) + (x) + (ac); \
    (a) = MD5_ROTATE_LEFT((a), (s)); \
    (a) += (b); \
}

#define MD5_HH(a, b, c, d, x, s, ac) { \
    (a) += MD5_H((b), (c), (d)) + (x) + (ac); \
    (a) = MD5_ROTATE_LEFT((a), (s)); \
    (a) += (b); \
}

#define MD5_II(a, b, c, d, x, s, ac) { \
    (a) += MD5_I((b), (c), (d)) + (x) + (ac); \
    (a) = MD5_ROTATE_LEFT((a), (s)); \
    (a) += (b); \
}

static const uint8_t md5_padding[64] = {
    0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static void md5_transform(uint32_t state[4], const uint8_t block[64])
{
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t x[16];
    int i;

    /* Decode block into x */
    for (i = 0; i < 16; i++) {
        x[i] = ((uint32_t)block[i * 4]) |
               ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) |
               ((uint32_t)block[i * 4 + 3] << 24);
    }

    /* Round 1 */
    MD5_FF(a, b, c, d, x[0], 7, 0xd76aa478);
    MD5_FF(d, a, b, c, x[1], 12, 0xe8c7b756);
    MD5_FF(c, d, a, b, x[2], 17, 0x242070db);
    MD5_FF(b, c, d, a, x[3], 22, 0xc1bdceee);
    MD5_FF(a, b, c, d, x[4], 7, 0xf57c0faf);
    MD5_FF(d, a, b, c, x[5], 12, 0x4787c62a);
    MD5_FF(c, d, a, b, x[6], 17, 0xa8304613);
    MD5_FF(b, c, d, a, x[7], 22, 0xfd469501);
    MD5_FF(a, b, c, d, x[8], 7, 0x698098d8);
    MD5_FF(d, a, b, c, x[9], 12, 0x8b44f7af);
    MD5_FF(c, d, a, b, x[10], 17, 0xffff5bb1);
    MD5_FF(b, c, d, a, x[11], 22, 0x895cd7be);
    MD5_FF(a, b, c, d, x[12], 7, 0x6b901122);
    MD5_FF(d, a, b, c, x[13], 12, 0xfd987193);
    MD5_FF(c, d, a, b, x[14], 17, 0xa679438e);
    MD5_FF(b, c, d, a, x[15], 22, 0x49b40821);

    /* Round 2 */
    MD5_GG(a, b, c, d, x[1], 5, 0xf61e2562);
    MD5_GG(d, a, b, c, x[6], 9, 0xc040b340);
    MD5_GG(c, d, a, b, x[11], 14, 0x265e5a51);
    MD5_GG(b, c, d, a, x[0], 20, 0xe9b6c7aa);
    MD5_GG(a, b, c, d, x[5], 5, 0xd62f105d);
    MD5_GG(d, a, b, c, x[10], 9, 0x02441453);
    MD5_GG(c, d, a, b, x[15], 14, 0xd8a1e681);
    MD5_GG(b, c, d, a, x[4], 20, 0xe7d3fbc8);
    MD5_GG(a, b, c, d, x[9], 5, 0x21e1cde6);
    MD5_GG(d, a, b, c, x[14], 9, 0xc33707d6);
    MD5_GG(c, d, a, b, x[3], 14, 0xf4d50d87);
    MD5_GG(b, c, d, a, x[8], 20, 0x455a14ed);
    MD5_GG(a, b, c, d, x[13], 5, 0xa9e3e905);
    MD5_GG(d, a, b, c, x[2], 9, 0xfcefa3f8);
    MD5_GG(c, d, a, b, x[7], 14, 0x676f02d9);
    MD5_GG(b, c, d, a, x[12], 20, 0x8d2a4c8a);

    /* Round 3 */
    MD5_HH(a, b, c, d, x[5], 4, 0xfffa3942);
    MD5_HH(d, a, b, c, x[8], 11, 0x8771f681);
    MD5_HH(c, d, a, b, x[11], 16, 0x6d9d6122);
    MD5_HH(b, c, d, a, x[14], 23, 0xfde5380c);
    MD5_HH(a, b, c, d, x[1], 4, 0xa4beea44);
    MD5_HH(d, a, b, c, x[4], 11, 0x4bdecfa9);
    MD5_HH(c, d, a, b, x[7], 16, 0xf6bb4b60);
    MD5_HH(b, c, d, a, x[10], 23, 0xbebfbc70);
    MD5_HH(a, b, c, d, x[13], 4, 0x289b7ec6);
    MD5_HH(d, a, b, c, x[0], 11, 0xeaa127fa);
    MD5_HH(c, d, a, b, x[3], 16, 0xd4ef3085);
    MD5_HH(b, c, d, a, x[6], 23, 0x04881d05);
    MD5_HH(a, b, c, d, x[9], 4, 0xd9d4d039);
    MD5_HH(d, a, b, c, x[12], 11, 0xe6db99e5);
    MD5_HH(c, d, a, b, x[15], 16, 0x1fa27cf8);
    MD5_HH(b, c, d, a, x[2], 23, 0xc4ac5665);

    /* Round 4 */
    MD5_II(a, b, c, d, x[0], 6, 0xf4292244);
    MD5_II(d, a, b, c, x[7], 10, 0x432aff97);
    MD5_II(c, d, a, b, x[14], 15, 0xab9423a7);
    MD5_II(b, c, d, a, x[5], 21, 0xfc93a039);
    MD5_II(a, b, c, d, x[12], 6, 0x655b59c3);
    MD5_II(d, a, b, c, x[3], 10, 0x8f0ccc92);
    MD5_II(c, d, a, b, x[10], 15, 0xffeff47d);
    MD5_II(b, c, d, a, x[1], 21, 0x85845dd1);
    MD5_II(a, b, c, d, x[8], 6, 0x6fa87e4f);
    MD5_II(d, a, b, c, x[15], 10, 0xfe2ce6e0);
    MD5_II(c, d, a, b, x[6], 15, 0xa3014314);
    MD5_II(b, c, d, a, x[13], 21, 0x4e0811a1);
    MD5_II(a, b, c, d, x[4], 6, 0xf7537e82);
    MD5_II(d, a, b, c, x[11], 10, 0xbd3af235);
    MD5_II(c, d, a, b, x[2], 15, 0x2ad7d2bb);
    MD5_II(b, c, d, a, x[9], 21, 0xeb86d391);

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;

    /* Clear sensitive data */
    memset(x, 0, sizeof(x));
}

void dpi_md5_init(struct dpi_md5_ctx *ctx)
{
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xefcdab89;
    ctx->state[2] = 0x98badcfe;
    ctx->state[3] = 0x10325476;
    ctx->count[0] = ctx->count[1] = 0;
}

void dpi_md5_update(struct dpi_md5_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *ptr = data;
    size_t index = (ctx->count[0] >> 3) & 0x3F;
    size_t part_len;

    ctx->count[0] += (uint32_t)len << 3;
    if (ctx->count[0] < ((uint32_t)len << 3)) {
        ctx->count[1]++;
    }
    ctx->count[1] += (uint32_t)len >> 29;

    part_len = 64 - index;

    if (len >= part_len) {
        memcpy(&ctx->buffer[index], ptr, part_len);
        md5_transform(ctx->state, ctx->buffer);

        for (len -= part_len, ptr += part_len; len >= 64; ptr += 64, len -= 64) {
            md5_transform(ctx->state, ptr);
        }

        index = 0;
    }

    if (len > 0) {
        memcpy(&ctx->buffer[index], ptr, len);
    }
}

void dpi_md5_final(struct dpi_md5_ctx *ctx, uint8_t digest[DPI_MD5_DIGEST_SIZE])
{
    uint8_t bits[8];
    size_t index, pad_len;
    uint32_t i;

    /* Save bits count */
    for (i = 0; i < 4; i++) {
        bits[i] = (uint8_t)(ctx->count[0] >> (i * 8));
        bits[i + 4] = (uint8_t)(ctx->count[1] >> (i * 8));
    }

    /* Pad to 56 mod 64 */
    index = (ctx->count[0] >> 3) & 0x3F;
    pad_len = (index < 56) ? (56 - index) : (120 - index);
    dpi_md5_update(ctx, md5_padding, pad_len);

    /* Append length */
    dpi_md5_update(ctx, bits, 8);

    /* Output digest: little-endian bytes of state[0..3], in order */
    for (i = 0; i < 4; i++) {
        digest[i * 4] = (uint8_t)(ctx->state[i] & 0xFF);
        digest[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 8) & 0xFF);
        digest[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 16) & 0xFF);
        digest[i * 4 + 3] = (uint8_t)((ctx->state[i] >> 24) & 0xFF);
    }

    /* Clear sensitive data */
    memset(ctx, 0, sizeof(*ctx));
}

void dpi_md5(const void *data, size_t len, uint8_t digest[DPI_MD5_DIGEST_SIZE])
{
    struct dpi_md5_ctx ctx;
    dpi_md5_init(&ctx);
    dpi_md5_update(&ctx, data, len);
    dpi_md5_final(&ctx, digest);
}

/* ============================================================================
 * SHA256 Implementation (FIPS 180-2)
 * ============================================================================ */

#define SHA256_ROTATE_RIGHT(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SHA256_CH(x, y, z) (((x) & (y)) ^ ((~x) & (z)))
#define SHA256_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA256_SIGMA0(x) (SHA256_ROTATE_RIGHT(x, 2) ^ SHA256_ROTATE_RIGHT(x, 13) ^ SHA256_ROTATE_RIGHT(x, 22))
#define SHA256_SIGMA1(x) (SHA256_ROTATE_RIGHT(x, 6) ^ SHA256_ROTATE_RIGHT(x, 11) ^ SHA256_ROTATE_RIGHT(x, 25))
#define SHA256_sigma0(x) (SHA256_ROTATE_RIGHT(x, 7) ^ SHA256_ROTATE_RIGHT(x, 18) ^ ((x) >> 3))
#define SHA256_sigma1(x) (SHA256_ROTATE_RIGHT(x, 17) ^ SHA256_ROTATE_RIGHT(x, 19) ^ ((x) >> 10))

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    uint32_t W[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t T1, T2;
    int i;

    /* Prepare message schedule */
    for (i = 0; i < 16; i++) {
        W[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (i = 16; i < 64; i++) {
        W[i] = SHA256_sigma1(W[i - 2]) + W[i - 7] + SHA256_sigma0(W[i - 15]) + W[i - 16];
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0; i < 64; i++) {
        T1 = h + SHA256_SIGMA1(e) + SHA256_CH(e, f, g) + sha256_k[i] + W[i];
        T2 = SHA256_SIGMA0(a) + SHA256_MAJ(a, b, c);
        h = g; g = f; f = e; e = d + T1;
        d = c; c = b; b = a; a = T1 + T2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;

    /* Clear sensitive data */
    memset(W, 0, sizeof(W));
}

void dpi_sha256_init(struct dpi_sha256_ctx *ctx)
{
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
    ctx->count = 0;
}

void dpi_sha256_update(struct dpi_sha256_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *ptr = data;
    size_t index = ctx->count & 0x3F;
    size_t part_len;

    ctx->count += len;

    part_len = 64 - index;

    if (len >= part_len) {
        memcpy(&ctx->buffer[index], ptr, part_len);
        sha256_transform(ctx->state, ctx->buffer);

        for (len -= part_len, ptr += part_len; len >= 64; ptr += 64, len -= 64) {
            sha256_transform(ctx->state, ptr);
        }

        index = 0;
    }

    if (len > 0) {
        memcpy(&ctx->buffer[index], ptr, len);
    }
}

void dpi_sha256_final(struct dpi_sha256_ctx *ctx, uint8_t digest[DPI_SHA256_DIGEST_SIZE])
{
    uint8_t bits[8];
    size_t index, pad_len;
    uint32_t i;

    /* Save bits count (ctx->count tracks bytes, FIPS 180-2 length is bits) */
    {
        uint64_t bit_len = ctx->count << 3;

        for (i = 0; i < 8; i++) {
            bits[i] = (uint8_t)(bit_len >> (56 - i * 8));
        }
    }

    /* Pad to 56 mod 64 */
    index = ctx->count & 0x3F;
    pad_len = (index < 56) ? (56 - index) : (120 - index);
    dpi_sha256_update(ctx, md5_padding, pad_len);

    /* Append length */
    dpi_sha256_update(ctx, bits, 8);

    /* Output digest */
    for (i = 0; i < 8; i++) {
        digest[i * 4] = (uint8_t)((ctx->state[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFF);
    }

    /* Clear sensitive data */
    memset(ctx, 0, sizeof(*ctx));
}

void dpi_sha256(const void *data, size_t len, uint8_t digest[DPI_SHA256_DIGEST_SIZE])
{
    struct dpi_sha256_ctx ctx;
    dpi_sha256_init(&ctx);
    dpi_sha256_update(&ctx, data, len);
    dpi_sha256_final(&ctx, digest);
}

char *dpi_digest_to_hex(const uint8_t *digest, size_t digest_len, char *buf)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < digest_len; i++) {
        buf[i * 2] = hex[(digest[i] >> 4) & 0x0F];
        buf[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    buf[digest_len * 2] = '\0';

    return buf;
}