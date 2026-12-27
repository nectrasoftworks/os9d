#ifndef OS9D_TRANSPORT_H
#define OS9D_TRANSPORT_H

#include <stdint.h>
#include <MacTypes.h>

typedef enum {
    NET_IDLE = 0,
    NET_WAIT_RETRY,
    NET_CONNECTING,
    NET_CONNECTED
} NetState;

OSStatus net_init(uint32_t host_ip, uint16_t port);
void     net_shutdown(void);

/* Advance connection state machine (non-blocking). Returns current state. */
NetState net_poll(void);

/* Current state helper */
NetState net_state(void);

/* Force disconnect and schedule reconnect (e.g. protocol error). */
void     net_drop(void);

/* Non-blocking recv. Returns bytes read (>0), 0 if would block, <0 on error/EOF. */
int32_t  net_recv(uint8_t *buf, uint32_t max_len);

/* Non-blocking send. Returns bytes sent (>0), 0 if would block, <0 on error. */
int32_t  net_send(const uint8_t *buf, uint32_t len);

#endif /* OS9D_TRANSPORT_H */
