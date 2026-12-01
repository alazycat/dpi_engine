/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_modbus.c - Modbus/TCP Metadata Extraction Implementation
 *
 * Parses MBAP-framed Modbus PDUs incrementally. Frames that straddle
 * packet boundaries are accumulated in the state buffer; frames with a
 * non-zero MBAP protocol id or an out-of-range length are dropped and
 * the buffer resynchronizes at the next byte.
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>

#include "meta_modbus.h"
#include "common/log.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define MBAP_HDR_LEN     7   /* tid(2) pid(2) len(2) uid(1) */
#define MODBUS_PDU_MAX   253 /* max PDU size: fc(1) + data(252) */
#define MODBUS_FRAME_MAX (MBAP_HDR_LEN + MODBUS_PDU_MAX) /* 260 */
#define PENDING_CAP      ((uint16_t)sizeof(((meta_modbus_state_t *)0)->pending))

/* ============================================================================
 * Frame Decoding
 * ============================================================================ */

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static void modbus_parse_frame(meta_modbus_state_t *st, bool is_request)
{
    uint8_t uid = st->pending[6];
    uint8_t fc = st->pending[7];
    const uint8_t *data = st->pending + MBAP_HDR_LEN + 1; /* after uid+fc */
    uint16_t dlen = (uint16_t)(st->frame_need - MBAP_HDR_LEN - 1);
    bool exception = (!is_request) && ((fc & 0x80) != 0);

    st->transaction_id = rd_be16(st->pending);
    st->unit_id = uid;
    st->is_request = is_request ? 1 : 0;

    if (exception) {
        st->is_exception = 1;
        st->exception_code = (dlen >= 1) ? data[0] : 0;
        st->function_code = (uint8_t)(fc & 0x7F);
    } else {
        st->is_exception = 0;
        st->exception_code = 0;
        st->function_code = fc;

        /* Address/quantity fields carry request semantics only; decoding
         * them from a response frame would overwrite the request values
         * with response payload bytes. */
        if (is_request) {
            switch (fc) {
                case 0x01: /* Read Coils */
                case 0x02: /* Read Discrete Inputs */
                case 0x03: /* Read Holding Registers */
                case 0x04: /* Read Input Registers */
                case 0x0F: /* Write Multiple Coils */
                case 0x10: /* Write Multiple Registers */
                    if (dlen >= 4) {
                        st->start_addr = rd_be16(data);
                        st->quantity = rd_be16(data + 2);
                    }
                    break;
                case 0x05: /* Write Single Coil */
                case 0x06: /* Write Single Register */
                    if (dlen >= 4) {
                        st->start_addr = rd_be16(data);
                        st->quantity = rd_be16(data + 2); /* output value */
                    }
                    break;
                default:
                    /* Function codes without a fixed address/quantity
                     * prefix: keep the previous values, only record the
                     * code. */
                    break;
            }
        }
    }

    if (is_request) {
        st->request_count++;
    } else {
        st->response_count++;
    }
}

/* Consume frame_need bytes from the buffer, keeping any trailing bytes
 * (start of the next frame) at the buffer head. */
static void modbus_consume_frame(meta_modbus_state_t *st)
{
    uint16_t remaining = (uint16_t)(st->pending_len - st->frame_need);

    if (remaining > 0) {
        memmove(st->pending, st->pending + st->frame_need, remaining);
    }
    st->pending_len = remaining;
    st->frame_need = 0;
}

int meta_modbus_process_packet(const uint8_t *payload, uint16_t payload_len,
                               bool is_from_client, void *state)
{
    meta_modbus_state_t *st = (meta_modbus_state_t *)state;

    if (payload == NULL || st == NULL || payload_len == 0) {
        return -DPI_EINVAL;
    }

    for (uint16_t i = 0; i < payload_len; i++) {
        if (st->pending_len >= PENDING_CAP) {
            /* Buffer overrun without a complete frame: drop and try to
             * resynchronize at the next MBAP header boundary. */
            st->pending_len = 0;
            st->frame_need = 0;
            continue;
        }

        st->pending[st->pending_len++] = payload[i];

        if (st->frame_need == 0 && st->pending_len >= MBAP_HDR_LEN) {
            uint16_t pid = rd_be16(st->pending + 2);
            uint16_t len = rd_be16(st->pending + 4);

            if (pid != 0 || len < 2 || len - 1 > MODBUS_PDU_MAX) {
                /* Not a valid MBAP header: drop the first byte and slide
                 * the window (resynchronize on the fly). */
                memmove(st->pending, st->pending + 1, st->pending_len - 1);
                st->pending_len--;
                continue;
            }

            st->frame_need = (uint16_t)(6 + len);
        }

        if (st->frame_need > 0 && st->pending_len >= st->frame_need) {
            modbus_parse_frame(st, is_from_client);
            modbus_consume_frame(st);
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_modbus_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_modbus_state_t *out = (meta_modbus_state_t *)output;
    meta_modbus_state_t *st = (meta_modbus_state_t *)state;

    (void)ndpi_flow;

    if (out == NULL) return -DPI_EINVAL;

    memset(out, 0, sizeof(meta_modbus_state_t));

    if (st == NULL || st->response_count == 0) {
        /* Wait for a response frame: exceptions and response codes are
         * the security-relevant signals, and completing on the request
         * alone would stop the framework from feeding the response. */
        return -DPI_EINVAL;
    }

    memcpy(out, st, sizeof(meta_modbus_state_t));
    return DPI_SUCCESS;
}

int meta_modbus_to_json(const void *meta, char *buf, size_t size)
{
    const meta_modbus_state_t *st = (const meta_modbus_state_t *)meta;
    int n;

    if (st == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    n = snprintf(buf, size,
                 "{\"type\":\"Modbus\",\"transaction_id\":%u,\"unit_id\":%u,"
                 "\"function_code\":%u,\"function\":\"%s\","
                 "\"start_addr\":%u,\"quantity\":%u,"
                 "\"is_request\":%u,\"is_exception\":%u,"
                 "\"exception_code\":%u,\"exception\":\"%s\","
                 "\"requests\":%u,\"responses\":%u}",
                 st->transaction_id, st->unit_id,
                 st->function_code, meta_modbus_function_name(st->function_code),
                 st->start_addr, st->quantity,
                 st->is_request, st->is_exception,
                 st->exception_code, meta_modbus_exception_name(st->exception_code),
                 st->request_count, st->response_count);

    return n;
}

/* ============================================================================
 * Name Lookups
 * ============================================================================ */

const char *meta_modbus_function_name(uint8_t fc)
{
    switch (fc) {
        case 0x01: return "READ_COILS";
        case 0x02: return "READ_DISCRETE_INPUTS";
        case 0x03: return "READ_HOLDING_REGISTERS";
        case 0x04: return "READ_INPUT_REGISTERS";
        case 0x05: return "WRITE_SINGLE_COIL";
        case 0x06: return "WRITE_SINGLE_REGISTER";
        case 0x07: return "READ_EXCEPTION_STATUS";
        case 0x08: return "DIAGNOSTICS";
        case 0x0B: return "GET_COMM_EVENT_COUNTER";
        case 0x0C: return "GET_COMM_EVENT_LOG";
        case 0x0F: return "WRITE_MULTIPLE_COILS";
        case 0x10: return "WRITE_MULTIPLE_REGISTERS";
        case 0x11: return "REPORT_SERVER_ID";
        case 0x14: return "READ_FILE_RECORD";
        case 0x15: return "WRITE_FILE_RECORD";
        case 0x16: return "MASK_WRITE_REGISTER";
        case 0x17: return "READ_WRITE_MULTIPLE_REGISTERS";
        case 0x18: return "READ_FIFO_QUEUE";
        default:   return "UNKNOWN";
    }
}

const char *meta_modbus_exception_name(uint8_t code)
{
    switch (code) {
        case 0x01: return "ILLEGAL_FUNCTION";
        case 0x02: return "ILLEGAL_DATA_ADDRESS";
        case 0x03: return "ILLEGAL_DATA_VALUE";
        case 0x04: return "SERVER_DEVICE_FAILURE";
        case 0x05: return "ACKNOWLEDGE";
        case 0x06: return "SERVER_DEVICE_BUSY";
        case 0x08: return "MEMORY_PARITY_ERROR";
        case 0x0A: return "GATEWAY_PATH_UNAVAILABLE";
        case 0x0B: return "GATEWAY_TARGET_FAILED_TO_RESPOND";
        default:   return code == 0 ? "NONE" : "UNKNOWN";
    }
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t modbus_handler = {
    .protocol_id = NDPI_PROTOCOL_MODBUS,
    .metadata_type = META_TYPE_MODBUS,
    .name = "Modbus",
    .state_size = sizeof(meta_modbus_state_t),
    .process_packet = meta_modbus_process_packet,
    .extract = meta_modbus_extract,
    .to_json = meta_modbus_to_json,
};

const metadata_handler_t *meta_modbus_get_handler(void)
{
    return &modbus_handler;
}
