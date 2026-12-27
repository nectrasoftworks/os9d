#ifndef OS9D_HANDLERS_H
#define OS9D_HANDLERS_H

#include <stdint.h>
#include <MacTypes.h>
#include <Processes.h>

/* Zero-copy TX queue interface provided by main.c (single static 32 KB buffer) */
Boolean  tx_is_busy(void);
uint8_t *tx_payload_buf(void);
void     tx_commit(uint8_t op, uint8_t flags, uint16_t seq, uint32_t len);
void     tx_send_frame(uint8_t op, uint8_t flags, uint16_t seq,
                       const uint8_t *payload, uint32_t len);
void     tx_send_ok(uint8_t op, uint16_t seq);
void     tx_send_err(uint8_t op, uint16_t seq, int32_t code, const char *msg);

/* Reset any in-flight file transfers / async state on disconnect */
void     handlers_reset(void);

/* Poll incremental tasks (streaming LS, streaming GET, PUT/EXEC timeouts).
 * Returns true if work was performed (keeps burst loop hot). */
Boolean  handlers_poll(void);

/* Dispatch a complete incoming request frame */
void     handlers_dispatch(uint8_t op, uint8_t flags, uint16_t seq,
                           const uint8_t *payload, uint32_t len);

/* Individual module entry points */
void     handle_core(uint8_t op, uint8_t flags, uint16_t seq,
                     const uint8_t *payload, uint32_t len);
void     handle_fs(uint8_t op, uint8_t flags, uint16_t seq,
                   const uint8_t *payload, uint32_t len);
void     handle_proc(uint8_t op, uint8_t flags, uint16_t seq,
                     const uint8_t *payload, uint32_t len);
void     handle_exec(uint8_t op, uint8_t flags, uint16_t seq,
                     const uint8_t *payload, uint32_t len);
void     handle_input(uint8_t op, uint8_t flags, uint16_t seq,
                      const uint8_t *payload, uint32_t len);
void     handle_screen(uint8_t op, uint8_t flags, uint16_t seq,
                       const uint8_t *payload, uint32_t len);

void     fs_reset(void);
Boolean  fs_poll(void);
void     exec_init(void);
void     exec_reset(void);
Boolean  exec_poll(void);
void     proc_reset(void);
Boolean  proc_poll(void);
void     input_reset(void);
Boolean  input_poll(void);
void     input_trigger_key(uint8_t vk, uint8_t ch, uint8_t mods);
void     input_trigger_click(short x, short y);
void     screen_reset(void);
Boolean  screen_poll(void);
void     exec_handle_winbounds(uint8_t op, uint8_t flags, uint16_t seq,
                               const uint8_t *payload, uint32_t len);
int32_t  exec_submit_shell(const uint8_t *cmd, uint16_t cmdLen, uint16_t timeoutS);
Boolean  proc_resolve_psn(const uint8_t *payload, uint32_t len,
                          ProcessSerialNumber *out);
void     shell_init(void);
void     shell_reset(void);
Boolean  shell_poll(void);
void     shell_on_exec_done(int32_t status, const uint8_t *outBuf, uint32_t outLen,
                            const uint8_t *errBuf, uint32_t errLen, const char *errMsg);
void     handle_shell(uint8_t op, uint8_t flags, uint16_t seq,
                      const uint8_t *payload, uint32_t len);

#endif /* OS9D_HANDLERS_H */
