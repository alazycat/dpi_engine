/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * utils.h - Utility Functions Interface
 */

#ifndef UTILS_H
#define UTILS_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * String Utilities
 * ============================================================================ */

/**
 * @brief Safe string copy
 * @param dest Destination buffer
 * @param src Source string
 * @param size Destination buffer size
 * @return Pointer to destination
 */
char *dpi_strlcpy(char *dest, const char *src, size_t size);

/**
 * @brief Safe string concatenation
 * @param dest Destination buffer
 * @param src Source string
 * @param size Destination buffer size
 * @return Total length of the string (excluding null terminator)
 */
size_t dpi_strlcat(char *dest, const char *src, size_t size);

/**
 * @brief Case-insensitive string comparison
 */
int dpi_strcasecmp(const char *s1, const char *s2);

/**
 * @brief Case-insensitive string comparison with length limit
 */
int dpi_strncasecmp(const char *s1, const char *s2, size_t n);

/**
 * @brief Trim whitespace from both ends
 * @param str String to trim (modified in place)
 * @return Pointer to trimmed string
 */
char *dpi_trim(char *str);

/**
 * @brief Check if string starts with prefix
 */
bool dpi_str_starts_with(const char *str, const char *prefix);

/**
 * @brief Check if string ends with suffix
 */
bool dpi_str_ends_with(const char *str, const char *suffix);

/* ============================================================================
 * Memory Utilities
 * ============================================================================ */

/**
 * @brief Allocate zeroed memory
 * @param size Size to allocate
 * @return Pointer to allocated memory or NULL
 */
void *dpi_zmalloc(size_t size);

/**
 * @brief Allocate aligned memory
 * @param size Size to allocate
 * @param alignment Alignment (must be power of 2)
 * @return Pointer to allocated memory or NULL
 */
void *dpi_aligned_alloc(size_t size, size_t alignment);

/**
 * @brief Free aligned memory
 */
void dpi_aligned_free(void *ptr);

/**
 * @brief Memory compare with mask
 * @param s1 First buffer
 * @param s2 Second buffer
 * @param mask Mask buffer (1 means compare, 0 means skip)
 * @param n Number of bytes
 * @return 0 if equal, non-zero otherwise
 */
int dpi_memcmp_mask(const void *s1, const void *s2,
                    const void *mask, size_t n);

/* ============================================================================
 * Time Utilities
 * ============================================================================ */

/**
 * @brief Get current time in milliseconds
 * @return Current time in milliseconds since epoch
 */
uint64_t dpi_time_ms(void);

/**
 * @brief Get current time in microseconds
 * @return Current time in microseconds since epoch
 */
uint64_t dpi_time_us(void);

/**
 * @brief Get monotonic time in milliseconds
 * @return Monotonic time in milliseconds
 */
uint64_t dpi_mono_ms(void);

/**
 * @brief Format time to string
 * @param time Time value
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int dpi_time_format(time_t time, char *buf, size_t size);

/**
 * @brief Format duration to human readable string
 * @param seconds Duration in seconds
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int dpi_duration_format(uint32_t seconds, char *buf, size_t size);

/* ============================================================================
 * Network Utilities
 * ============================================================================ */

/**
 * @brief Convert IP address to string
 * @param ip IP address in network byte order
 * @param buf Output buffer
 * @param size Buffer size
 * @return Pointer to buffer or NULL
 */
char *dpi_ip_to_str(uint32_t ip, char *buf, size_t size);

/**
 * @brief Convert string to IP address
 * @param str IP address string (e.g., "192.168.1.1")
 * @param ip Output IP address in network byte order
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_str_to_ip(const char *str, uint32_t *ip);

/**
 * @brief Convert MAC address to string
 * @param mac MAC address (6 bytes)
 * @param buf Output buffer
 * @param size Buffer size
 * @return Pointer to buffer or NULL
 */
char *dpi_mac_to_str(const uint8_t *mac, char *buf, size_t size);

/**
 * @brief Convert string to MAC address
 * @param str MAC address string (e.g., "00:11:22:33:44:55")
 * @param mac Output MAC address (6 bytes)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_str_to_mac(const char *str, uint8_t *mac);

/**
 * @brief Calculate TCP/UDP checksum
 * @param data Pointer to data
 * @param len Data length
 * @param src_ip Source IP address
 * @param dst_ip Destination IP address
 * @param protocol IP protocol (6=TCP, 17=UDP)
 * @return Checksum value
 */
uint16_t dpi_checksum(const void *data, uint16_t len,
                       uint32_t src_ip, uint32_t dst_ip,
                       uint8_t protocol);

/* ============================================================================
 * Bit Utilities
 * ============================================================================ */

/**
 * @brief Count leading zeros
 */
int dpi_clz(uint32_t x);

/**
 * @brief Count trailing zeros
 */
int dpi_ctz(uint32_t x);

/**
 * @brief Count set bits
 */
int dpi_popcount(uint32_t x);

/**
 * @brief Find next power of 2
 */
uint32_t dpi_next_pow2(uint32_t x);

/* ============================================================================
 * CRC Utilities
 * ============================================================================ */

/**
 * @brief Calculate CRC32
 * @param data Data buffer
 * @param len Data length
 * @param init Initial CRC value (use 0xFFFFFFFF for first call)
 * @return CRC32 value
 */
uint32_t dpi_crc32(const void *data, size_t len, uint32_t init);

/**
 * @brief Calculate hash of flow key
 * @param key Flow key
 * @return Hash value
 */
uint32_t dpi_flow_key_hash(const struct flow_key *key);

/**
 * @brief Compare two flow keys
 * @param k1 First key
 * @param k2 Second key
 * @return 0 if equal, non-zero otherwise
 */
int dpi_flow_key_cmp(const struct flow_key *k1, const struct flow_key *k2);

/* ============================================================================
 * Error Utilities
 * ============================================================================ */

/**
 * @brief Get error string from error code
 * @param err Error code
 * @return Human-readable error string
 */
const char *dpi_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* UTILS_H */