/* Recursive-descent parser: pattern text -> syntax tree. */
#include "internal.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_DEPTH = 250, MAX_REPEAT = 1000 };

typedef struct {
    const char *s;
    size_t n, i;
    unsigned flags;
    int depth;
    node *all;
    rx_error err;
} parser;

static node *fail(parser *p, const char *msg) {
    if (!p->err.msg) p->err = (rx_error){msg, p->i};
    return NULL;
}
static bool more(const parser *p) { return p->i < p->n; }
static unsigned char peek(const parser *p) { return (unsigned char)p->s[p->i]; }
static bool eat(parser *p, char c) {
    if (!more(p) || p->s[p->i] != c) return false;
    p->i++;
    return true;
}
static node *mk(parser *p, ntype t, node *a, node *b) {
    node *x = xalloc(sizeof *x);
    x->type = t;
    x->a = a;
    x->b = b;
    x->all = p->all;
    p->all = x;
    return x;
}
static node *mk_set(parser *p, cset s, bool negate) {
    if (p->flags & RX_ICASE)
        for (unsigned c = 'a'; c <= 'z'; c++) {
            if (cs_has(&s, c)) cs_add(&s, c - 32);
            else if (cs_has(&s, c - 32)) cs_add(&s, c);
        }
    if (negate) for (int i = 0; i < 4; i++) s.w[i] = ~s.w[i];
    cs_del(&s, '\n');
    node *x = mk(p, N_SET, NULL, NULL);
    x->set = s;
    return x;
}

static void add_class(cset *s, int (*is)(int), bool negate) {
    for (unsigned c = 0; c < 256; c++)
        if ((c < 128 && is((int)c)) != negate) cs_add(s, c);
}
static int is_word(int c) { return isalnum(c) || c == '_'; }

/* Parse what follows a backslash. Adds to *s; *single is the byte if the
 * escape denotes exactly one, else -1. */
static bool escape(parser *p, cset *s, int *single) {
    if (!more(p)) { fail(p, "trailing backslash"); return false; }
    char c = p->s[p->i++];
    *single = -1;
    switch (c) {
    case 'd': add_class(s, isdigit, false); return true;
    case 'D': add_class(s, isdigit, true); return true;
    case 'w': add_class(s, is_word, false); return true;
    case 'W': add_class(s, is_word, true); return true;
    case 's': add_class(s, isspace, false); return true;
    case 'S': add_class(s, isspace, true); return true;
    case 't': *single = '\t'; break;
    case 'r': *single = '\r'; break;
    case 'f': *single = '\f'; break;
    case 'v': *single = '\v'; break;
    case 'n': fail(p, "patterns cannot match a newline"); return false;
    case 'x': {
        int v = 0;
        for (int k = 0; k < 2; k++) {
            if (!more(p) || !isxdigit(peek(p))) { fail(p, "\\x needs two hex digits"); return false; }
            int h = tolower(p->s[p->i++]);
            v = v * 16 + (h <= '9' ? h - '0' : h - 'a' + 10);
        }
        if (v == '\n') { fail(p, "patterns cannot match a newline"); return false; }
        *single = v;
        break;
    }
    default:
        /* Catch \b, \1 and friends instead of quietly matching 'b' or '1'. */
        if (isalnum((unsigned char)c)) { fail(p, "unsupported escape"); return false; }
        *single = (unsigned char)c;
    }
    cs_add(s, (unsigned)*single);
    return true;
}

static bool posix_class(parser *p, cset *s) {
    static const struct { const char *name; int (*is)(int); } t[] = {
        {"alpha", isalpha}, {"digit", isdigit}, {"alnum", isalnum}, {"upper", isupper},
        {"lower", islower}, {"space", isspace}, {"blank", isblank}, {"punct", ispunct},
        {"print", isprint}, {"graph", isgraph}, {"cntrl", iscntrl}, {"xdigit", isxdigit}};
    for (size_t k = 0; k < sizeof t / sizeof *t; k++) {
        size_t l = strlen(t[k].name);
        if (p->n - p->i >= l + 2 && !memcmp(p->s + p->i, t[k].name, l) &&
            !memcmp(p->s + p->i + l, ":]", 2)) {
            p->i += l + 2;
            add_class(s, t[k].is, false);
            return true;
        }
    }
    fail(p, "unknown character class");
    return false;
}

static node *bracket(parser *p) {
    cset s = {{0}};
    bool negate = eat(p, '^'), first = true;
    for (;; first = false) {
        if (!more(p)) return fail(p, "missing ]");
        if (!first && eat(p, ']')) break;
        int lo = -1, hi;
        if (p->n - p->i >= 2 && p->s[p->i] == '[' && p->s[p->i + 1] == ':') {
            p->i += 2;
            if (!posix_class(p, &s)) return NULL;
            continue;
        }
        if (eat(p, '\\')) {
            if (!escape(p, &s, &lo)) return NULL;
            if (lo < 0) continue; /* \d and the like cannot start a range */
        } else {
            lo = (unsigned char)p->s[p->i++];
            cs_add(&s, (unsigned)lo);
        }
        if (p->n - p->i >= 2 && p->s[p->i] == '-' && p->s[p->i + 1] != ']') {
            p->i++;
            if (eat(p, '\\')) {
                cset ignore = {{0}};
                if (!escape(p, &ignore, &hi)) return NULL;
            } else {
                hi = (unsigned char)p->s[p->i++];
            }
            if (hi < lo) return fail(p, "invalid range");
            for (int c = lo; c <= hi; c++) cs_add(&s, (unsigned)c);
        }
    }
    return mk_set(p, s, negate);
}

static node *alternation(parser *p);

static node *atom(parser *p) {
    unsigned char c = peek(p);
    p->i++;
    cset s = {{0}};
    int single;
    switch (c) {
    case '(': {
        if (p->n - p->i >= 1 && peek(p) == '?') {
            if (p->n - p->i < 2 || p->s[p->i + 1] != ':') return fail(p, "unsupported group");
            p->i += 2;
        }
        if (++p->depth > MAX_DEPTH) return fail(p, "nesting too deep");
        node *x = alternation(p);
        p->depth--;
        if (x && !eat(p, ')')) return fail(p, "missing )");
        return x;
    }
    case '[': return bracket(p);
    case '.': return mk_set(p, s, true);
    case '^': return mk(p, N_BOL, NULL, NULL);
    case '$': return mk(p, N_EOL, NULL, NULL);
    case '\\': return escape(p, &s, &single) ? mk_set(p, s, false) : NULL;
    case '*': case '+': case '?':
        p->i--;
        return fail(p, "nothing to repeat");
    case '\n': return fail(p, "patterns cannot match a newline");
    default: cs_add(&s, c); return mk_set(p, s, false);
    }
}

static int number(parser *p) {
    int v = 0;
    while (more(p) && isdigit(peek(p))) {
        v = v * 10 + (p->s[p->i++] - '0');
        if (v > MAX_REPEAT) v = MAX_REPEAT + 1;
    }
    return v;
}

static node *repeat(parser *p) {
    node *x = atom(p);
    for (int levels = 0; x && more(p); levels++) {
        int min, max;
        if (eat(p, '*')) { min = 0; max = -1; }
        else if (eat(p, '+')) { min = 1; max = -1; }
        else if (eat(p, '?')) { min = 0; max = 1; }
        else if (peek(p) == '{' && p->i + 1 < p->n && isdigit((unsigned char)p->s[p->i + 1])) {
            p->i++;
            min = max = number(p);
            if (eat(p, ',')) max = more(p) && isdigit(peek(p)) ? number(p) : -1;
            if (!eat(p, '}')) return fail(p, "malformed {m,n}");
            if (min > MAX_REPEAT || max > MAX_REPEAT) return fail(p, "repeat count over 1000");
            if (max >= 0 && max < min) return fail(p, "{m,n} with n < m");
        } else break;
        if (levels > MAX_DEPTH) return fail(p, "nesting too deep");
        if (more(p) && peek(p) == '?') return fail(p, "non-greedy repeats are not supported");
        x = mk(p, N_REP, x, NULL);
        x->min = min;
        x->max = max;
    }
    return x;
}

/* Balanced concatenation and alternation trees keep every later recursive walk
 * logarithmic in pattern length instead of linear. */
static node *balance(parser *p, ntype t, node **v, size_t n) {
    if (n == 0) return mk(p, N_EMPTY, NULL, NULL);
    if (n == 1) return v[0];
    return mk(p, t, balance(p, t, v, n / 2), balance(p, t, v + n / 2, n - n / 2));
}
typedef struct { node **v; size_t n, cap; } list;
static void push(list *l, node *x) {
    if (l->n == l->cap) l->v = xgrow(l->v, (l->cap = l->cap * 2 + 8) * sizeof *l->v);
    l->v[l->n++] = x;
}

static node *concatenation(parser *p) {
    list l = {0};
    node *r = NULL;
    while (more(p) && peek(p) != '|' && peek(p) != ')') {
        node *x = repeat(p);
        if (!x) goto out;
        push(&l, x);
    }
    r = balance(p, N_CAT, l.v, l.n);
out:
    free(l.v);
    return r;
}

static node *alternation(parser *p) {
    list l = {0};
    node *r = NULL;
    do {
        node *x = concatenation(p);
        if (!x) goto out;
        push(&l, x);
    } while (eat(p, '|'));
    r = balance(p, N_ALT, l.v, l.n);
out:
    free(l.v);
    return r;
}

bool parse(const char *pat, size_t n, unsigned flags, ast *out, rx_error *err) {
    parser p = {.s = pat, .n = n, .flags = flags};
    out->root = alternation(&p);
    if (out->root && more(&p)) {
        fail(&p, "unmatched )");
        out->root = NULL;
    }
    out->all = p.all;
    if (out->root) return true;
    ast_free(out);
    if (err) *err = p.err;
    return false;
}

void ast_free(ast *t) {
    for (node *x = t->all, *next; x; x = next) {
        next = x->all;
        free(x);
    }
    t->all = t->root = NULL;
}
