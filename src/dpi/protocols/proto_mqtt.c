/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * proto_mqtt.c - MQTT Protocol Parser
 *
 * MQTT protocol reference: https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html
 */

#include <stdio.h>
#include <string.h>

#include "proto_parser.h"
#include "../../common/log.h"

/* ============================================================================
 * MQTT Protocol Constants
 * ============================================================================ */

#define MQTT_PORT           1883
#define MQTT_SSL_PORT       8883

/* MQTT Control Packet Types (bits 7-4 of fixed header) */
#define MQTT_TYPE_CONNECT       1
#define MQTT_TYPE_CONNACK       2
#define MQTT_TYPE_PUBLISH       3
#define MQTT_TYPE_PUBACK        4
#define MQTT_TYPE_PUBREC        5
#define MQTT_TYPE_PUBREL        6
#define MQTT_TYPE_PUBCOMP       7
#define MQTT_TYPE_SUBSCRIBE     8
#define MQTT_TYPE_SUBACK        9
#define MQTT_TYPE_UNSUBSCRIBE   10
#define MQTT_TYPE_UNSUBACK      11
#define MQTT_TYPE_PINGREQ      12
#define MQTT_TYPE_PINGRESP      13
#define MQTT_TYPE_DISCONNECT    14
#define MQTT_TYPE_AUTH         15

/* QoS levels */
#define MQTT_QOS_0         0
#define MQTT_QOS_1         1
#define MQTT_QOS_2         2

/* MQTT header: 1 byte type + flags + remaining length (1-4 bytes) */
#define MQTT_MIN_PKT_LEN   2

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Decode remaining length field
 * @return Number of bytes used for remaining length, or -1 if invalid
 */
static int decode_remaining_length(const uint8_t *data, uint32_t data_len, uint32_t *remaining)
{
    uint32_t multiplier = 1;
    uint32_t value = 0;
    uint32_t i;

    if (data_len < 2) {
        return -1;
    }

    for (i = 1; i < data_len && i < 5; i++) {
        uint8_t byte = data[i];
        value += (byte & 0x7F) * multiplier;
        multiplier *= 128;

        if ((byte & 0x80) == 0) {
            *remaining = value;
            return (int)(i + 1);
        }
    }

    return -1;
}

/**
 * @brief Check for MQTT CONNECT packet
 */
static bool is_mqtt_connect(const uint8_t *data, uint32_t data_len, uint32_t remaining_len)
{
    /* CONNECT packet structure:
     * Fixed header: Type (1) + Flags + Remaining Length
     * Variable header: Protocol Name + Protocol Level + Connect Flags + Keep Alive + Client ID
     */

    if (remaining_len < 12) {
        return false;
    }

    /* Check protocol name: "MQTT" or "MQIsdp" (for MQTT 3.1) */
    uint32_t offset = 2;  /* Skip fixed header (minimal) */

    /* Protocol Name Length (2 bytes MSB first) */
    uint16_t name_len = (data[offset] << 8) | data[offset + 1];
    offset += 2;

    if (offset + name_len > data_len) {
        return false;
    }

    /* Check protocol name */
    if (name_len == 4 && memcmp(data + offset, "MQTT", 4) == 0) {
        /* MQTT v3.1.1 or v5.0 */
        return true;
    } else if (name_len == 6 && memcmp(data + offset, "MQIsdp", 6) == 0) {
        /* MQTT v3.1 (old name) */
        return true;
    }

    return false;
}

/**
 * @brief Check for MQTT packet type
 */
static bool is_mqtt_type(const uint8_t *data, uint32_t data_len)
{
    if (data_len < MQTT_MIN_PKT_LEN) {
        return false;
    }

    uint8_t type = (data[0] >> 4) & 0x0F;

    return type >= MQTT_TYPE_CONNECT && type <= MQTT_TYPE_AUTH;
}

/* ============================================================================
 * Detection Function
 * ============================================================================ */

static int mqtt_detect(const uint8_t *data, uint32_t data_len,
                        uint8_t direction, proto_detect_result_t *result)
{
    uint32_t remaining_len;

    if (data == NULL || result == NULL || data_len < MQTT_MIN_PKT_LEN) {
        return -1;
    }

    if (!is_mqtt_type(data, data_len)) {
        return 1;
    }

    uint8_t type = (data[0] >> 4) & 0x0F;

    /* Decode remaining length */
    if (decode_remaining_length(data, data_len, &remaining_len) < 0) {
        return 1;
    }

    if (direction == 0) {  /* Client -> Server */
        if (type == MQTT_TYPE_CONNECT) {
            if (is_mqtt_connect(data, data_len, remaining_len)) {
                result->detected = 1;
                result->confidence = 5;
                result->direction = direction;
                return 0;
            }
        } else if (type == MQTT_TYPE_PUBLISH ||
                   type == MQTT_TYPE_SUBSCRIBE ||
                   type == MQTT_TYPE_UNSUBSCRIBE ||
                   type == MQTT_TYPE_PINGREQ) {
            result->detected = 1;
            result->confidence = 3;
            result->direction = direction;
            return 0;
        }
    } else {  /* Server -> Client */
        if (type == MQTT_TYPE_CONNACK ||
            type == MQTT_TYPE_PUBACK ||
            type == MQTT_TYPE_PUBREC ||
            type == MQTT_TYPE_PUBREL ||
            type == MQTT_TYPE_PUBCOMP ||
            type == MQTT_TYPE_SUBACK ||
            type == MQTT_TYPE_UNSUBACK ||
            type == MQTT_TYPE_PINGRESP) {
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

static int mqtt_extract(const uint8_t *data, uint32_t data_len,
                         uint8_t direction, proto_meta_t *meta)
{
    uint8_t type;
    uint32_t remaining_len;
    int header_len;

    if (data == NULL || meta == NULL || data_len < MQTT_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    type = (data[0] >> 4) & 0x0F;
    meta->data.mqtt.msg_type = type;

    /* Decode remaining length */
    header_len = decode_remaining_length(data, data_len, &remaining_len);
    if (header_len < 0) {
        return -DPI_E_DPI_PROTO;
    }

    /* Extract message-specific data */
    if (type == MQTT_TYPE_CONNECT) {
        /* Parse CONNECT for client ID */
        uint32_t offset = header_len;

        /* Skip protocol name */
        if (offset + 2 > data_len) {
            return DPI_SUCCESS;
        }
        uint16_t name_len = (data[offset] << 8) | data[offset + 1];
        offset += 2 + name_len;

        /* Skip protocol level (1) + connect flags (1) + keep alive (2) */
        offset += 4;
        if (offset + 2 > data_len) {
            return DPI_SUCCESS;
        }

        /* Client ID */
        uint16_t client_id_len = (data[offset] << 8) | data[offset + 1];
        offset += 2;

        if (offset + client_id_len <= data_len && client_id_len < sizeof(meta->data.mqtt.client_id)) {
            memcpy(meta->data.mqtt.client_id, data + offset, client_id_len);
            meta->data.mqtt.client_id[client_id_len] = '\0';
        }
    } else if (type == MQTT_TYPE_PUBLISH) {
        /* Parse PUBLISH for topic */
        uint32_t offset = header_len;

        /* Topic length */
        if (offset + 2 > data_len) {
            return DPI_SUCCESS;
        }

        uint16_t topic_len = (data[offset] << 8) | data[offset + 1];
        offset += 2;

        /* Extract topic */
        if (offset + topic_len <= data_len && topic_len < sizeof(meta->data.mqtt.topic)) {
            memcpy(meta->data.mqtt.topic, data + offset, topic_len);
            meta->data.mqtt.topic[topic_len] = '\0';
        }

        /* QoS from flags */
        meta->data.mqtt.qos = (data[0] >> 1) & 0x03;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Parser Registration
 * ============================================================================ */

const proto_parser_t proto_parser_mqtt = {
    .protocol_id = PROTO_CUSTOM_MQTT,
    .name = "MQTT",
    .description = "MQTT messaging protocol",
    .default_port = MQTT_PORT,
    .layer = 7,
    .detect = mqtt_detect,
    .extract = mqtt_extract,
    .get_name = NULL,
    .enabled = true,
    .priority = 25,
};