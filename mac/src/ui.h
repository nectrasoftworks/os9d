#ifndef OS9D_UI_H
#define OS9D_UI_H

#include <Events.h>
#include <MacTypes.h>

void ui_init(void);
void ui_shutdown(void);
void ui_set_status(const char *status);
void ui_log(const char *line);
void ui_log_op(uint8_t op, uint32_t len);
void ui_handle_event(const EventRecord *evt, Boolean *wantQuit);

#endif /* OS9D_UI_H */
