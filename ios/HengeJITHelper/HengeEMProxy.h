// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef HENGE_EMPROXY_H
#define HENGE_EMPROXY_H
#include <stdbool.h>

// The helper's existing serial work queue owns the session. No cross-process state.
typedef struct {
    bool owned;
    bool ready;
    const char *note;
} HengeEMProxySession;

HengeEMProxySession henge_emproxy_begin(void);
void henge_emproxy_end(HengeEMProxySession session);
#endif
