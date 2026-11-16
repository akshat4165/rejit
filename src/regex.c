/* Public API: engine selection and the find / line-scan drivers. */
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *xalloc(size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p) { fputs("rejit: out of memory\n", stderr); abort(); }
    return p;
}
void *xgrow(void *q, size_t n) {
    void *p = realloc(q, n);
    if (!p) { fputs("rejit: out of memory\n", stderr); abort(); }
    return p;
}

/* Each automaton independently runs on the best engine it fits. */
typedef struct {
    kind k;
    const nfa *a;
    dfa d;
    code c;
    match_fn fn;
    bool has_dfa;
} matcher;

struct rx {
    nfa fwd, rev;
    matcher scan, longest, reverse;
    rx_info info;
};

static void matcher_init(rx *r, matcher *m, kind k, const nfa *a, unsigned flags) {
    m->k = k;
    m->a = a;
    if (flags & RX_NO_DFA || !dfa_build(a, k, &m->d)) return;
    m->has_dfa = true;
    dfa_minimize(&m->d);
    r->info.dfa_states += m->d.raw_states;
    r->info.min_states += m->d.n;
    if (flags & RX_NO_JIT || !jit_compile(&m->d, &m->c)) return;
    m->fn = jit_entry(&m->c);
    r->info.code_bytes += m->c.len;
}
/* clang's UBSan checks indirect calls against a type tag it places in front of
 * each function. Generated code has no such tag, so the check must be off. */
#if defined(__clang__)
__attribute__((no_sanitize("function")))
#endif
static const uint8_t *run(const matcher *m, const uint8_t *p, const uint8_t *end, unsigned at) {
    if (m->fn) return m->fn(p, end, at);
    if (m->has_dfa) return dfa_run(&m->d, p, end, at);
    return nfa_run(m->a, m->k, p, end, at);
}

rx *rx_compile(const char *pat, size_t n, unsigned flags, rx_error *err) {
    ast t;
    if (!parse(pat, n, flags, &t, err)) return NULL;
    rx *r = xalloc(sizeof *r);
    bool ok = nfa_build(t.root, false, &r->fwd) && nfa_build(t.root, true, &r->rev);
    ast_free(&t);
    if (!ok) {
        if (err) *err = (rx_error){"pattern too large", 0};
        rx_free(r);
        return NULL;
    }
    matcher_init(r, &r->scan, K_SCAN, &r->fwd, flags);
    matcher_init(r, &r->longest, K_LONGEST, &r->fwd, flags);
    matcher_init(r, &r->reverse, K_REVERSE, &r->rev, flags);
    r->info.nfa_nodes = r->fwd.n;
    r->info.byte_classes = r->scan.has_dfa ? r->scan.d.ncls : 0;
    r->info.engine = r->scan.fn ? "jit" : r->scan.has_dfa ? "dfa" : "nfa";
    return r;
}

void rx_free(rx *r) {
    if (!r) return;
    matcher *m[] = {&r->scan, &r->longest, &r->reverse};
    for (int i = 0; i < 3; i++) {
        dfa_free(&m[i]->d);
        jit_free(&m[i]->c);
    }
    nfa_free(&r->fwd);
    nfa_free(&r->rev);
    free(r);
}

/*
 * Two passes. Running the mirrored pattern backwards over the text accepts at
 * every position where some match starts; the last one seen is the leftmost.
 * An anchored forward run from there then finds the longest end.
 */
bool rx_find(const rx *r, const char *text, size_t n, size_t from, size_t *start, size_t *end) {
    static const char none[1];
    if (from > n) return false;
    if (!text) text = none;
    const uint8_t *t = (const uint8_t *)text;
    const uint8_t *s = run(&r->reverse, t + n, t + from, AT_START | (from == 0 ? AT_END : 0u));
    if (!s) return false;
    const uint8_t *e = run(&r->longest, s, t + n, AT_END | (s == t ? AT_START : 0u));
    if (!e) return false; /* unreachable: the passes agree on the language */
    *start = (size_t)(s - t);
    *end = (size_t)(e - t);
    return true;
}

bool rx_next_line(const rx *r, const char *p, const char *end, const char **ls, const char **le) {
    if (p >= end) return false;
    /* If the buffer ends in '\n' there is no unterminated last line, so its
     * end must not count as the end of one. */
    unsigned at = AT_START | (end[-1] != '\n' ? AT_END : 0u);
    const char *hit = (const char *)run(&r->scan, (const uint8_t *)p, (const uint8_t *)end, at);
    if (!hit) return false;
    /* The byte before hit is in the matching line, or is its newline. */
    const char *q = hit == p ? p : hit - 1;
    const char *nl = memchr(q, '\n', (size_t)(end - q));
    *le = nl ? nl : end;
    while (q > p && q[-1] != '\n') q--;
    *ls = q;
    return true;
}

void rx_get_info(const rx *r, rx_info *out) { *out = r->info; }
const void *rx_code(const rx *r, size_t *n) {
    *n = r->scan.c.len;
    return r->scan.c.mem;
}
