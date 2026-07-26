/* Stepping sets of NFA nodes. Shared by the NFA simulation, which computes
 * them on the fly, and the subset construction, which tabulates them. */
#ifndef RX_SETS_H
#define RX_SETS_H

#include "internal.h"

typedef struct { int *v; int n; uint8_t acc; } stateset;

typedef struct {
    const nfa *a;
    kind k;
    uint32_t *mark, gen; /* visited stamps: clearing is just gen++ */
    int *stack, *seeds;
} walker;

void walker_init(walker *w, const nfa *a, kind k);
void walker_free(walker *w);
void walker_start(walker *w, bool boundary, bool sort, stateset *out);
/* Returns true if consuming c completes a match outright (a $ before \n). */
bool walker_step(walker *w, const stateset *in, unsigned c, bool sort, stateset *out);

#endif
