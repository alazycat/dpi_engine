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

uint32_t dpi_flow_key_hash(const struct flow_key *key)
{
    uint32_t hash;
    const uint32_t *ptr;
    size_t i;

    if (key == NULL) {
        return 0;
    }

    hash = 0;
    ptr = (const uint32_t *)key;

    /* Flow key is 16 bytes (after packing), so 4 uint32_t */
    for (i = 0; i < 4; i++) {
        hash ^= ptr[i];
        hash = (hash << 13) | (hash >> 19);
    }

    return hash;
}

int dpi_flow_key_cmp(const struct flow_key *k1, const struct flow_key *k2)
{
    return memcmp(k1, k2, sizeof(struct flow_key));
}