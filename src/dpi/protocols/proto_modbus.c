/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * proto_modbus.c - Modbus Protocol Parser
 *
 * Modbus protocol reference: https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf
 */

#include <stdio.h>
#include <string.h>

#include "proto_parser.h"
#include "../../common/log.h"

/* ============================================================================
 * Modbus Protocol Constants
 * ============================================================================ */

#define MODBUS_PORT         502

/* Modbus function codes */
#define MODBUS_FC_READ_COILS            0x01   /* Read Coils */
#define MODBUS_FC_READ_DISCRETE_INPUTS  0x02   /* Read Discrete Inputs */
#define MODBUS_FC_READ_HOLDING_REGS     0x03   /* Read Holding Registers */
#define MODBUS_FC_READ_INPUT_REGS       0x04   /* Read Input Registers */
#define MODBUS_FC_WRITE_SINGLE_COIL     0x05   /* Write Single Coil */
#define MODBUS_FC_WRITE_SINGLE_REG      0x06   /* Write Single Register */
#define MODBUS_FC_WRITE_MULTIPLE_COILS  0x0F   /* Write Multiple Coils */
#define MODBUS_FC_WRITE_MULTIPLE_REGS   0x10   /* Write Multiple Registers */
#define MODBUS_FC_MASK_WRITE_REG        0x16   /* Mask Write Register */
#define MODBUS_FC_RW_MULTIPLE_REGS      0x17   /* Read/Write Multiple Registers */

/* Modbus exception codes */
#define MODBUS_EXC_ILLEGAL_FUNCTION     0x01
#define MODBUS_EXC_ILLEGAL_ADDRESS      0x02
#define MODBUS_EXC_ILLEGAL_VALUE        0x03
#define MODBUS_EXC_SLAVE_FAILURE        0x04

/* Modbus ADU header (TCP) */
#define MODBUS_ADU_HEADER_LEN   7  /* Transaction ID + Protocol ID + Length + Unit ID */
#define MODBUS_MIN_PKT_LEN      8  /* Header + Function code */

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Check for Modbus request packet
 */
static bool is_modbus_request(const uint8_t *data, uint32_t data_len)
{
    uint16_t protocol_id;
    uint16_t length;
    uint8_t function;

    if (data_len < MODBUS_MIN_PKT_LEN) {
        return false;
    }

    /* Parse Modbus TCP ADU header:
     * - Transaction ID (2 bytes, big endian)
     * - Protocol ID (2 bytes, must be 0 for Modbus)
     * - Length (2 bytes, big endian) - byte count after Unit ID
     * - Unit ID (1 byte)
     * - Function code (1 byte)
     * - Data (variable)
     */

    /* Protocol ID must be 0x0000 for Modbus TCP */
    protocol_id = (data[2] << 8) | data[3];
    if (protocol_id != 0x0000) {
        return false;
    }

    /* Length field - number of bytes following (Unit ID + Function + Data) */
    length = (data[4] << 8) | data[5];
    if (length == 0 || length > 253) {  /* Max Modbus data is 252 bytes */
        return false;
    }

    /* Validate packet length against length field */
    if (data_len < (uint32_t)(MODBUS_ADU_HEADER_LEN - 1 + length)) {
        return false;
    }

    /* Check function code */
    function = data[7];
    if (function == MODBUS_FC_READ_COILS ||
        function == MODBUS_FC_READ_DISCRETE_INPUTS ||
        function == MODBUS_FC_READ_HOLDING_REGS ||
        function == MODBUS_FC_READ_INPUT_REGS ||
        function == MODBUS_FC_WRITE_SINGLE_COIL ||
        function == MODBUS_FC_WRITE_SINGLE_REG ||
        function == MODBUS_FC_WRITE_MULTIPLE_COILS ||
        function == MODBUS_FC_WRITE_MULTIPLE_REGS ||
        function == MODBUS_FC_MASK_WRITE_REG ||
        function == MODBUS_FC_RW_MULTIPLE_REGS) {
        return true;
    }

    return false;
}

/**
 * @brief Check for Modbus response packet
 */
static bool is_modbus_response(const uint8_t *data, uint32_t data_len)
{
    uint16_t protocol_id;
    uint16_t length;
    uint8_t function;

    if (data_len < MODBUS_MIN_PKT_LEN) {
        return false;
    }

    /* Protocol ID must be 0x0000 */
    protocol_id = (data[2] << 8) | data[3];
    if (protocol_id != 0x0000) {
        return false;
    }

    /* Length field */
    length = (data[4] << 8) | data[5];
    if (length == 0 || length > 253) {
        return false;
    }

    /* Validate packet length */
    if (data_len < (uint32_t)(MODBUS_ADU_HEADER_LEN - 1 + length)) {
        return false;
    }

    /* Check function code (response) */
    function = data[7];

    /* Normal response: same function code as request */
    if (function == MODBUS_FC_READ_COILS ||
        function == MODBUS_FC_READ_DISCRETE_INPUTS ||
        function == MODBUS_FC_READ_HOLDING_REGS ||
        function == MODBUS_FC_READ_INPUT_REGS ||
        function == MODBUS_FC_WRITE_SINGLE_COIL ||
        function == MODBUS_FC_WRITE_SINGLE_REG ||
        function == MODBUS_FC_WRITE_MULTIPLE_COILS ||
        function == MODBUS_FC_WRITE_MULTIPLE_REGS) {
        return true;
    }

    /* Exception response: function code + 0x80 */
    uint8_t exc_function = function & 0x7F;
    if ((function & 0x80) &&
        (exc_function == MODBUS_FC_READ_COILS ||
         exc_function == MODBUS_FC_READ_HOLDING_REGS ||
         exc_function == MODBUS_FC_WRITE_SINGLE_REG ||
         exc_function == MODBUS_FC_WRITE_MULTIPLE_REGS)) {
        return true;
    }

    return false;
}

/* ============================================================================
 * Detection Function
 * ============================================================================ */

static int modbus_detect(const uint8_t *data, uint32_t data_len,
                          uint8_t direction, proto_detect_result_t *result)
{
    if (data == NULL || result == NULL || data_len < MODBUS_MIN_PKT_LEN) {
        return -1;
    }

    if (direction == 0) {  /* Client -> Server (Request) */
        if (is_modbus_request(data, data_len)) {
            result->detected = 1;
            result->confidence = 5;
            result->direction = direction;
            return 0;
        }
    } else {  /* Server -> Client (Response) */
        if (is_modbus_response(data, data_len)) {
            result->detected = 1;
            result->confidence = 4;
            result->direction = direction;
            return 0;
        }
    }

    return 1;
}

/* ============================================================================
 * Metadata Extraction
 * ============================================================================ */

static int modbus_extract(const uint8_t *data, uint32_t data_len,
                           uint8_t direction, proto_meta_t *meta)
{
    uint8_t function;
    uint8_t unit_id;

    if (data == NULL || meta == NULL || data_len < MODBUS_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    /* Extract Unit ID */
    unit_id = data[6];
    meta->data.modbus.unit_id = unit_id;

    /* Extract Function code */
    function = data[7];
    meta->data.modbus.function_code = function;

    /* Check for exception response */
    if (function & 0x80) {
        meta->data.modbus.exception = data[8];
        return DPI_SUCCESS;
    }

    /* Extract address and count based on function */
    if (direction == 0) {  /* Request */
        /* Read functions: starting address + quantity */
        if (function == MODBUS_FC_READ_COILS ||
            function == MODBUS_FC_READ_DISCRETE_INPUTS ||
            function == MODBUS_FC_READ_HOLDING_REGS ||
            function == MODBUS_FC_READ_INPUT_REGS) {
            if (data_len >= 12) {
                meta->data.modbus.start_addr = (data[8] << 8) | data[9];
                meta->data.modbus.reg_count = (data[10] << 8) | data[11];
            }
        }
        /* Write single: address + value */
        else if (function == MODBUS_FC_WRITE_SINGLE_COIL ||
                 function == MODBUS_FC_WRITE_SINGLE_REG) {
            if (data_len >= 12) {
                meta->data.modbus.start_addr = (data[8] << 8) | data[9];
                meta->data.modbus.reg_count = 1;
            }
        }
        /* Write multiple: starting address + quantity */
        else if (function == MODBUS_FC_WRITE_MULTIPLE_COILS ||
                 function == MODBUS_FC_WRITE_MULTIPLE_REGS) {
            if (data_len >= 12) {
                meta->data.modbus.start_addr = (data[8] << 8) | data[9];
                meta->data.modbus.reg_count = (data[10] << 8) | data[11];
            }
        }
    } else {  /* Response */
        /* Read response: byte count */
        if (function == MODBUS_FC_READ_COILS ||
            function == MODBUS_FC_READ_DISCRETE_INPUTS ||
            function == MODBUS_FC_READ_HOLDING_REGS ||
            function == MODBUS_FC_READ_INPUT_REGS) {
            if (data_len >= 9) {
                meta->data.modbus.reg_count = data[8];  /* Byte count in response */
            }
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Parser Registration
 * ============================================================================ */

const proto_parser_t proto_parser_modbus = {
    .protocol_id = PROTO_CUSTOM_MODBUS,
    .name = "Modbus",
    .description = "Modbus industrial protocol (TCP)",
    .default_port = MODBUS_PORT,
    .layer = 7,
    .detect = modbus_detect,
    .extract = modbus_extract,
    .get_name = NULL,
    .enabled = true,
    .priority = 20,
};