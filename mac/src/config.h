#ifndef OS9D_CONFIG_H
#define OS9D_CONFIG_H

/* Network defaults (QEMU SLIRP host gateway) */
#define OS9D_DEFAULT_HOST_IP    0x0A000202UL  /* 10.0.2.2 */
#define OS9D_DEFAULT_PORT       9090

/* Reconnect backoff bounds (in ticks; 60 ticks = 1 second) */
#define OS9D_RETRY_MIN_TICKS    120   /* 2 s */
#define OS9D_RETRY_MAX_TICKS    900   /* 15 s */
#define OS9D_CONNECT_TIMEOUT    600   /* 10 s */

/* Cooperative event loop tuning */
#define OS9D_IDLE_SLEEP_TICKS   1     /* ~16 ms when idle (low ping latency) */
#define OS9D_BUSY_SLEEP_TICKS   0     /* yield immediately when active */
#define OS9D_BURST_MAX_ITERS    64    /* max tight-loop I/O iterations before yielding */
#define OS9D_BURST_MAX_TICKS    3     /* ~50 ms max burst slice to stay cooperative */

/* Stalled transfer safety timeout (ticks) */
#define OS9D_PUT_TIMEOUT_TICKS  (30 * 60) /* 30 s inactivity aborts stuck PUT */

/* Fixed static buffer sizing (32 KB payload, ZERO-COPY TX/RX sharing) */
#define OS9D_HDR_SIZE           8
#define OS9D_MAX_PAYLOAD        32768
#define OS9D_FRAME_BUF_SIZE     (OS9D_HDR_SIZE + OS9D_MAX_PAYLOAD)

/* Maximum concurrent async EXEC (ToolServer DoScript) requests */
#define OS9D_MAX_EXEC_SLOTS     4
#define OS9D_DEFAULT_EXEC_TO    60    /* seconds */

/* Optional config file names (plain text: host=..., port=...) */
#define OS9D_CONF_NAME          ((ConstStr255Param)"\pos9d.conf")

#endif /* OS9D_CONFIG_H */
