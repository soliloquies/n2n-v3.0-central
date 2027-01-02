/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_WIRE_H
#define CENTRAL_WIRE_H
#include "central_guard.h"
#include "central_authz.h"

#define CENTRAL_WIRE_HEADER 8u
#define CENTRAL_INITIAL_MTU 1200u
#define CENTRAL_WIRE_PAYLOAD (CENTRAL_INITIAL_MTU+14u)
#define CENTRAL_WIRE_MAX (CENTRAL_WIRE_HEADER+CENTRAL_WIRE_PAYLOAD)

typedef enum {
    CENTRAL_MSG_REGISTER=1, CENTRAL_MSG_ASSIGN=2, CENTRAL_MSG_DATA=3,
    CENTRAL_MSG_PING=4, CENTRAL_MSG_PONG=5, CENTRAL_MSG_ERROR=6,
    CENTRAL_MSG_P2P_HELLO=7, CENTRAL_MSG_P2P_GRANT=8, CENTRAL_MSG_P2P_STATUS=9, CENTRAL_MSG_P2P_HOSTS=10, CENTRAL_MSG_HOST_INFO=11, CENTRAL_MSG_UPDATE_JOB=12, CENTRAL_MSG_UPDATE_REPORT=13, CENTRAL_MSG_UPDATE_REQUEST=14, CENTRAL_MSG_UPDATE_CHUNK=15
} central_msg_type;
typedef struct {
    central_msg_type type;
    const uint8_t *payload;
    size_t length;
} central_message;
typedef struct {
    uint8_t data[CENTRAL_WIRE_MAX];
    size_t used;
    int failed;
} central_wire_stream;
typedef struct {
    uint8_t ip[4],mac[6];
    unsigned prefix;
    char community[CENTRAL_NAME_MAX+1u];
} central_assignment;

/* Protocol is inside authenticated TLS/DTLS only. Framing is not security.
 * REGISTER carries only adapter kind; never client-selected IP/MAC/community. */
size_t central_wire_encode(central_msg_type type,const uint8_t *data,size_t len,
                           uint8_t *out,size_t cap);
int central_wire_datagram(const uint8_t *data,size_t len,central_message *out);
typedef int (*central_wire_receive)(void *context,const central_message *msg);
/* Feed decrypted TCP stream. Callback payload is valid only during callback.
 * Sticky failure on malformed frame or rejected callback; close connection. */
int central_wire_feed(central_wire_stream *s,const uint8_t *data,size_t len,
                      central_wire_receive receive,void *context);
size_t central_wire_assignment(const central_authz *snapshot,size_t edge_index,
                               uint8_t *out,size_t cap);
int central_wire_decode_assignment(const central_message *msg,central_assignment *out);
#endif
