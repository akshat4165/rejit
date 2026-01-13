/*
 * rejit - regular expressions compiled to native machine code.
 *
 * Matching time is linear in the input for every pattern; there is no
 * backtracking. Semantics are POSIX leftmost-longest. Matching is line
 * oriented and works on bytes: no pattern element ever matches '\n'.
 *
 * A compiled rx is immutable and may be used from many threads at once.
 */
#ifndef REJIT_H
#define REJIT_H

#include <stdbool.h>
#include <stddef.h>

typedef struct rx rx;

enum {
    RX_ICASE = 1,  /* ASCII case-insensitive */
    RX_NO_JIT = 2, /* stop at the DFA table (testing, benchmarks) */
    RX_NO_DFA = 4  /* simulate the NFA directly */
};

typedef struct { const char *msg; size_t pos; } rx_error;

typedef struct {
    const char *engine; /* "jit", "dfa" or "nfa" */
    int nfa_nodes;
    int dfa_states;     /* before minimisation, all automata */
    int min_states;     /* after */
    int byte_classes;
    size_t code_bytes;
} rx_info;

/* Returns NULL and fills *err (if given) when the pattern is invalid. */
rx *rx_compile(const char *pat, size_t n, unsigned flags, rx_error *err);
void rx_free(rx *r);

/* Leftmost-longest match at or after `from`, as offsets into text. ^ and $
 * match only at the ends of text. */
bool rx_find(const rx *r, const char *text, size_t n, size_t from, size_t *start, size_t *end);

/* Find the first matching line of [p, end). p must be the start of a line.
 * The whole buffer is scanned in one pass, without splitting it into lines.
 * *ls and *le delimit the line, excluding its newline. */
bool rx_next_line(const rx *r, const char *p, const char *end, const char **ls, const char **le);

void rx_get_info(const rx *r, rx_info *out);
/* The generated line-scanning code, for disassembly. NULL if not jitted. */
const void *rx_code(const rx *r, size_t *n);

#endif
