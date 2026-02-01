#ifndef RX_INTERNAL_H
#define RX_INTERNAL_H

#include "rejit.h"
#include <stdint.h>

void *xalloc(size_t n);            /* zeroed; aborts when out of memory */
void *xgrow(void *p, size_t n);

/* A set of bytes. */
typedef struct { uint64_t w[4]; } cset;
static inline void cs_add(cset *s, unsigned c) { s->w[c >> 6] |= UINT64_C(1) << (c & 63); }
static inline void cs_del(cset *s, unsigned c) { s->w[c >> 6] &= ~(UINT64_C(1) << (c & 63)); }
static inline bool cs_has(const cset *s, unsigned c) { return s->w[c >> 6] >> (c & 63) & 1; }

/* ---- syntax tree ---- */
typedef enum { N_EMPTY, N_SET, N_CAT, N_ALT, N_REP, N_BOL, N_EOL } ntype;
typedef struct node {
    ntype type;
    struct node *a, *b;
    int min, max;        /* N_REP; max -1 means unbounded */
    cset set;            /* N_SET */
    struct node *all;    /* allocation list */
} node;
typedef struct { node *root, *all; } ast;
bool parse(const char *pat, size_t n, unsigned flags, ast *out, rx_error *err);
void ast_free(ast *t);

/* ---- NFA ---- */
typedef enum { I_SET, I_SPLIT, I_BOL, I_EOL, I_MATCH } itype;
typedef struct { itype type; int out, out1; cset set; } inst;
typedef struct { inst *v; int n, start; } nfa;
/* reverse builds the automaton for the mirrored language, swapping ^ and $. */
bool nfa_build(const node *root, bool reverse, nfa *out);
void nfa_free(nfa *a);

/* What an automaton is used for determines how it restarts and stops. */
typedef enum {
    K_SCAN,   /* forward, unanchored, line-aware; stop at the first accept */
    K_LONGEST,/* forward, anchored at the start; report the last accept */
    K_REVERSE /* backward, unanchored; report the last (= leftmost) accept */
} kind;

/* Bits of the `at` argument taken by every matcher. */
enum { AT_START = 1 /* p is a line boundary */, AT_END = 2 /* end is one */ };

/* All engines share this shape. Scans from p towards end (downwards for
 * K_REVERSE) and returns the reported position or NULL. */
typedef const uint8_t *(*match_fn)(const uint8_t *p, const uint8_t *end, unsigned at);

const uint8_t *nfa_run(const nfa *a, kind k, const uint8_t *p, const uint8_t *end, unsigned at);

/* ---- DFA ---- */
enum { A_ACCEPT = 1, A_ACCEPT_EOL = 2 /* accepts if at a line end */ };
typedef struct {
    kind k;
    int n, ncls;
    uint8_t cls[256];  /* byte -> equivalence class */
    uint16_t *trans;   /* n * ncls */
    uint8_t *acc;      /* A_* per state */
    int start[2];      /* [1]: at a line boundary */
    int dead;          /* state that can never accept, or -1 */
    int raw_states;
} dfa;
bool dfa_build(const nfa *a, kind k, dfa *out); /* false: too many states */
void dfa_minimize(dfa *d);
void dfa_free(dfa *d);
const uint8_t *dfa_run(const dfa *d, const uint8_t *p, const uint8_t *end, unsigned at);
static inline int dfa_next(const dfa *d, int s, unsigned byte) {
    return d->trans[(size_t)s * (size_t)d->ncls + d->cls[byte]];
}

/* ---- JIT ---- */
typedef struct { void *mem; size_t map, len; } code;
bool jit_compile(const dfa *d, code *out); /* false: unsupported or too big */
void jit_free(code *c);
static inline match_fn jit_entry(const code *c) {
    union { void *p; match_fn f; } u = {c->mem}; /* ISO C has no direct cast */
    return u.f;
}

#endif
