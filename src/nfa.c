/*
 * Thompson construction, and direct simulation of the result.
 *
 * The simulation is the engine of last resort: it needs no preprocessing and
 * memory proportional to the pattern, so it handles patterns whose DFA would
 * be exponentially large, still in O(pattern * text).
 */
#include "internal.h"
#include "sets.h"

#include <stdlib.h>
#include <string.h>

enum { MAX_INST = 30000, MAX_FUEL = 300000 };

typedef struct { nfa *a; int cap, fuel; bool rev, full; } builder;

static int emit(builder *b, itype t, int out, int out1) {
    nfa *a = b->a;
    if (a->n >= MAX_INST) { b->full = true; return 0; }
    if (a->n == b->cap) a->v = xgrow(a->v, (size_t)(b->cap = b->cap * 2 + 16) * sizeof *a->v);
    a->v[a->n] = (inst){.type = t, .out = out, .out1 = out1};
    return a->n++;
}

/*
 * Compile x so that it continues at `next`; returns its entry point. Working
 * backwards from the continuation means no patch lists are needed. Fuel bounds
 * the work, not just the output: (){999}{999}{999} emits nothing at all but
 * would otherwise take a billion steps to do so.
 */
static int build(builder *b, const node *x, int next) {
    if (b->full || --b->fuel < 0) { b->full = true; return 0; }
    switch (x->type) {
    case N_EMPTY: return next;
    case N_SET: {
        int i = emit(b, I_SET, next, -1);
        if (!b->full) b->a->v[i].set = x->set;
        return i;
    }
    case N_BOL: return emit(b, b->rev ? I_EOL : I_BOL, next, -1);
    case N_EOL: return emit(b, b->rev ? I_BOL : I_EOL, next, -1);
    case N_CAT: {
        const node *first = b->rev ? x->b : x->a, *second = b->rev ? x->a : x->b;
        return build(b, first, build(b, second, next));
    }
    case N_ALT: {
        int l = build(b, x->a, next), r = build(b, x->b, next);
        return emit(b, I_SPLIT, l, r);
    }
    case N_REP: {
        int t = next;
        if (x->max < 0) {
            t = emit(b, I_SPLIT, -1, next);
            int body = build(b, x->a, t);
            if (!b->full) b->a->v[t].out = body;
        } else {
            for (int i = x->min; i < x->max && !b->full; i++)
                t = emit(b, I_SPLIT, build(b, x->a, t), next);
        }
        for (int i = 0; i < x->min && !b->full; i++) t = build(b, x->a, t);
        return t;
    }
    }
    return next;
}

bool nfa_build(const node *root, bool reverse, nfa *out) {
    *out = (nfa){0};
    builder b = {.a = out, .fuel = MAX_FUEL, .rev = reverse};
    out->start = build(&b, root, emit(&b, I_MATCH, -1, -1));
    if (b.full) nfa_free(out);
    return !b.full;
}
void nfa_free(nfa *a) {
    free(a->v);
    *a = (nfa){0};
}

/* ---- state sets ---- */

void walker_init(walker *w, const nfa *a, kind k) {
    w->a = a;
    w->k = k;
    w->mark = xalloc((size_t)a->n * sizeof *w->mark);
    w->stack = xalloc(((size_t)a->n * 2 + 2) * sizeof *w->stack);
    w->seeds = xalloc(((size_t)a->n + 1) * sizeof *w->seeds);
    w->gen = 0;
}
void walker_free(walker *w) {
    free(w->mark);
    free(w->stack);
    free(w->seeds);
}

/* Follow empty transitions from the seeds. Collects byte-consuming nodes into
 * out if given; returns whether a match is reachable. */
static bool closure(walker *w, int nseeds, bool bol, bool eol, stateset *out) {
    bool match = false;
    int top = 0;
    uint32_t gen = ++w->gen;
    for (int i = nseeds; i-- > 0;) w->stack[top++] = w->seeds[i];
    while (top) {
        int i = w->stack[--top];
        if (w->mark[i] == gen) continue;
        w->mark[i] = gen;
        const inst *x = &w->a->v[i];
        switch (x->type) {
        case I_SET: if (out) out->v[out->n++] = i; break;
        case I_SPLIT:
            w->stack[top++] = x->out1;
            w->stack[top++] = x->out;
            break;
        case I_BOL: if (bol) w->stack[top++] = x->out; break;
        case I_EOL: if (eol) w->stack[top++] = x->out; break;
        case I_MATCH: match = true; break;
        }
    }
    return match;
}

static int cmp_int(const void *a, const void *b) {
    return (*(const int *)a > *(const int *)b) - (*(const int *)a < *(const int *)b);
}

static void finish(walker *w, int nseeds, bool bol, bool sort, stateset *out) {
    out->n = 0;
    out->acc = 0;
    if (closure(w, nseeds, bol, false, out)) out->acc = A_ACCEPT | A_ACCEPT_EOL;
    else if (closure(w, nseeds, bol, true, NULL)) out->acc = A_ACCEPT_EOL;
    /* Order carries no meaning under leftmost-longest, so sorting gives each
     * set one canonical form and fewer duplicate DFA states. */
    if (sort && out->n > 1) qsort(out->v, (size_t)out->n, sizeof *out->v, cmp_int);
}

void walker_start(walker *w, bool boundary, bool sort, stateset *out) {
    w->seeds[0] = w->a->start;
    finish(w, 1, boundary, sort, out);
}

bool walker_step(walker *w, const stateset *in, unsigned c, bool sort, stateset *out) {
    if (w->k == K_SCAN && c == '\n') {
        if (in->acc & A_ACCEPT_EOL) return true;
        walker_start(w, true, sort, out);
        return false;
    }
    int n = 0;
    for (int i = 0; i < in->n; i++) {
        const inst *x = &w->a->v[in->v[i]];
        if (cs_has(&x->set, c)) w->seeds[n++] = x->out;
    }
    if (w->k != K_LONGEST) w->seeds[n++] = w->a->start; /* a match may start here */
    finish(w, n, false, sort, out);
    return false;
}

const uint8_t *nfa_run(const nfa *a, kind k, const uint8_t *p, const uint8_t *end, unsigned at) {
    walker w;
    walker_init(&w, a, k);
    stateset s[2];
    for (int i = 0; i < 2; i++) s[i].v = xalloc((size_t)a->n * sizeof(int));
    int cur = 0;
    const uint8_t *last = NULL;
    walker_start(&w, at & AT_START, false, &s[0]);
    for (;;) {
        if (s[cur].acc & A_ACCEPT) {
            last = p;
            if (k == K_SCAN) break;
        }
        if (p == end) {
            if ((at & AT_END) && (s[cur].acc & A_ACCEPT_EOL)) last = p;
            break;
        }
        if (k == K_LONGEST && s[cur].n == 0) break;
        unsigned c = k == K_REVERSE ? *--p : *p++;
        if (walker_step(&w, &s[cur], c, false, &s[!cur])) {
            last = p;
            break;
        }
        cur = !cur;
    }
    free(s[0].v);
    free(s[1].v);
    walker_free(&w);
    return last;
}
