/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_mqtt.c - MQTT Metadata Extraction Implementation
 *
 * Parses MQTT fixed headers (type/flags + remaining-length varint) and
 * decodes CONNECT (client id, username, protocol level) and PUBLISH
 * (topic, QoS) incrementally. Frames straddling packet boundaries are
 * accumulated in the state buffer; frames exceeding the buffer capacity
 * are dropped whole since a binary MQTT stream cannot be resynchronized
 * mid-frame.
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>

#include "meta_mqtt.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define MQTT_TYPE_CONNECT    1
#define MQTT_TYPE_PUBLISH    3
#define PENDING_CAP          ((uint16_t)sizeof(((meta_mqtt_state_t *)0)->pending))

/* ============================================================================
 * Frame Decoding Helpers
 * ============================================================================ */

/* Bounded cursor over the current frame payload. */
typedef struct mqtt_cursor {
    const uint8_t *p;
    uint16_t left;
} mqtt_cursor_t;

static uint16_t cur_be16(mqtt_cursor_t *c, bool *ok)
{
    uint16_t v;

    if (c->left < 2) {
        *ok = false;
        return 0;
    }
    v = (uint16_t)((uint16_t)c->p[0] << 8 | c->p[1]);
    c->p += 2;
    c->left -= 2;
    return v;
}

/* Copy a 2-byte-length-prefixed string into dst (truncated to dst_size). */
static void cur_str16(mqtt_cursor_t *c, char *dst, size_t dst_size, bool *ok)
{
    uint16_t len = cur_be16(c, ok);

    if (!*ok) return;

    if (len > c->left) {
        *ok = false;
        return;
    }

    if (dst != NULL && dst_size > 0) {
        size_t copy_len = (size_t)len < dst_size - 1 ? (size_t)len : dst_size - 1;
        memcpy(dst, c->p, copy_len);
        dst[copy_len] = '\0';
    }
    c->p += len;
    c->left -= len;
}

/* Read the remaining-length varint starting at pending[1].
 * Returns its byte count via *varint_len, or 0 if incomplete. */
static uint32_t mqtt_read_varint(const uint8_t *p, uint16_t avail,
                                 uint16_t *varint_len)
{
    uint32_t value = 0;
    uint16_t i;

    for (i = 0; i < 4 && i < avail; i++) {
        uint8_t b = p[i];

        value |= (uint32_t)(b & 0x7F) << (7 * i);
        if ((b & 0x80) == 0) {
            *varint_len = (uint16_t)(i + 1);
            return value;
        }
    }
    return 0; /* incomplete or malformed */
}

static void mqtt_parse_frame(meta_mqtt_state_t *st)
{
    uint8_t type = (uint8_t)(st->pending[0] >> 4);
    uint8_t flags = (uint8_t)(st->pending[0] & 0x0F);
    uint16_t varint_len = 0;
    mqtt_cursor_t c;
    bool ok = true;

    st->message_type = type;

    if (type != MQTT_TYPE_CONNECT && type != MQTT_TYPE_PUBLISH) {
        return;
    }

    (void)mqtt_read_varint(st->pending + 1, st->pending_len - 1, &varint_len);

    c.p = st->pending + 1 + varint_len; /* variable header start */
    c.left = (uint16_t)(st->pending_len - 1 - varint_len);

    if (type == MQTT_TYPE_CONNECT) {
        uint16_t name_len = cur_be16(&c, &ok);
        uint8_t level, conn_flags;

        if (!ok || name_len > c.left) return;
        c.p += name_len;
        c.left -= name_len;

        if (c.left < 4) return;
        level = c.p[0];       /* protocol level (3/4/5) */
        conn_flags = c.p[1];  /* connect flags */
        c.p += 4;             /* + keep-alive (2 bytes) */
        c.left -= 4;

        st->protocol_version = level;
        st->is_anonymous = (conn_flags & 0x80) ? 0 : 1;

        /* Payload order per spec: client id, will topic, will message,
         * username, password. */
        cur_str16(&c, st->client_id, sizeof(st->client_id), &ok);
        if (!ok) return;
        if (conn_flags & 0x04) { /* will topic + will message */
            cur_str16(&c, NULL, 0, &ok);
            if (!ok) return;
            cur_str16(&c, NULL, 0, &ok);
            if (!ok) return;
        }
        if (conn_flags & 0x80) { /* username */
            cur_str16(&c, st->username, sizeof(st->username), &ok);
            if (!ok) return;
        }
        if (conn_flags & 0x40) { /* password (after username) */
            cur_str16(&c, NULL, 0, &ok);
        }
    } else { /* PUBLISH */
        uint16_t qos = (uint16_t)((flags >> 1) & 0x03);

        st->qos = (uint8_t)qos;
        st->publish_count++;

        cur_str16(&c, st->topic, sizeof(st->topic), &ok);
        if (!ok) {
            st->topic[0] = '\0';
        }
    }
}

/* Consume frame_need bytes, keeping trailing bytes of the next frame. */
static void mqtt_consume_frame(meta_mqtt_state_t *st)
{
    uint16_t remaining = (uint16_t)(st->pending_len - st->frame_need);

    if (remaining > 0) {
        memmove(st->pending, st->pending + st->frame_need, remaining);
    }
    st->pending_len = remaining;
    st->frame_need = 0;
}

int meta_mqtt_process_packet(const uint8_t *payload, uint16_t payload_len,
                             bool is_from_client, void *state)
{
    meta_mqtt_state_t *st = (meta_mqtt_state_t *)state;
    uint16_t i;

    (void)is_from_client;

    if (payload == NULL || st == NULL || payload_len == 0) {
        return -DPI_EINVAL;
    }

    for (i = 0; i < payload_len; i++) {
        uint8_t b = payload[i];

        if (st->frame_need > 0) {
            if (st->pending_len >= PENDING_CAP) {
                /* Oversized frame: drop whole buffer, give up on it. */
                st->pending_len = 0;
                st->frame_need = 0;
                continue;
            }
            st->pending[st->pending_len++] = b;

            if (st->pending_len >= st->frame_need) {
                mqtt_parse_frame(st);
                mqtt_consume_frame(st);
            }
            continue;
        }

        /* Awaiting frame start: byte 0 is the fixed header. */
        if (st->pending_len == 0) {
            uint8_t type = (uint8_t)(b >> 4);

            if (type == 0 || type > 15) {
                continue; /* not a valid MQTT packet type, skip byte */
            }
            st->pending[st->pending_len++] = b;
            continue;
        }

        /* Inside the remaining-length varint. */
        {
            uint16_t varint_len = 0;
            uint32_t remaining;

            st->pending[st->pending_len++] = b;
            remaining = mqtt_read_varint(st->pending + 1,
                                         (uint16_t)(st->pending_len - 1),
                                         &varint_len);
            if (varint_len == 0) {
                if (st->pending_len > 5) { /* varint max 4 bytes */
                    st->pending_len = 0;   /* malformed, restart frame */
                }
                continue;
            }

            st->frame_need = (uint16_t)(1 + varint_len + remaining);
            if (st->frame_need > PENDING_CAP || st->frame_need < (uint16_t)(1 + varint_len)) {
                /* Oversized (or overflowing) frame: drop and resync. */
                st->pending_len = 0;
                st->frame_need = 0;
                continue;
            }

            /* The frame may already be complete (remaining length 0). */
            if (st->pending_len >= st->frame_need) {
                mqtt_parse_frame(st);
                mqtt_consume_frame(st);
            }
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_mqtt_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_mqtt_state_t *out = (meta_mqtt_state_t *)output;
    meta_mqtt_state_t *st = (meta_mqtt_state_t *)state;

    (void)ndpi_flow;

    if (out == NULL) return -DPI_EINVAL;

    memset(out, 0, sizeof(meta_mqtt_state_t));

    if (st == NULL || st->message_type == 0) {
        /* No complete frame observed yet; retry on later packets. */
        return -DPI_EINVAL;
    }

    memcpy(out, st, sizeof(meta_mqtt_state_t));
    return DPI_SUCCESS;
}

int meta_mqtt_to_json(const void *meta, char *buf, size_t size)
{
    const meta_mqtt_state_t *st = (const meta_mqtt_state_t *)meta;
    char cid_esc[256], user_esc[128], topic_esc[512];
    int n;

    if (st == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(st->client_id, cid_esc, sizeof(cid_esc));
    dpi_json_escape(st->username, user_esc, sizeof(user_esc));
    dpi_json_escape(st->topic, topic_esc, sizeof(topic_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"MQTT\",\"message_type\":%u,\"message\":\"%s\","
                 "\"protocol_version\":%u,\"client_id\":\"%s\","
                 "\"username\":\"%s\",\"is_anonymous\":%u,"
                 "\"topic\":\"%s\",\"qos\":%u,\"publishes\":%u}",
                 st->message_type, meta_mqtt_packet_type_name(st->message_type),
                 st->protocol_version, cid_esc, user_esc,
                 st->is_anonymous, topic_esc, st->qos, st->publish_count);

    return n;
}

/* ============================================================================
 * Name Lookup
 * ============================================================================ */

const char *meta_mqtt_packet_type_name(uint8_t type)
{
    switch (type) {
        case 1:  return "CONNECT";
        case 2:  return "CONNACK";
        case 3:  return "PUBLISH";
        case 4:  return "PUBACK";
        case 5:  return "PUBREC";
        case 6:  return "PUBREL";
        case 7:  return "PUBCOMP";
        case 8:  return "SUBSCRIBE";
        case 9:  return "SUBACK";
        case 10: return "UNSUBSCRIBE";
        case 11: return "UNSUBACK";
        case 12: return "PINGREQ";
        case 13: return "PINGRESP";
        case 14: return "DISCONNECT";
        case 15: return "AUTH";
        default: return "UNKNOWN";
    }
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t mqtt_handler = {
    .protocol_id = NDPI_PROTOCOL_MQTT,
    .metadata_type = META_TYPE_MQTT,
    .name = "MQTT",
    .state_size = sizeof(meta_mqtt_state_t),
    .process_packet = meta_mqtt_process_packet,
    .extract = meta_mqtt_extract,
    .to_json = meta_mqtt_to_json,
};

const metadata_handler_t *meta_mqtt_get_handler(void)
{
    return &mqtt_handler;
}
