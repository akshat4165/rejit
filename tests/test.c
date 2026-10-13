/*
 * Tests. The centrepiece is differential fuzzing: random patterns on random
 * text, run through all three engines and compared with an oracle that is
 * written directly from the definition of regular expressions and shares only
 * the parser with the real implementation.
 */
#include "internal.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(c, ...)                                                    \
    do {                                                                 \
        if (!(c)) {                                                      \
            fprintf(stderr, "%s:%d: %s: ", __FILE__, __LINE__, #c);      \
            fprintf(stderr, __VA_ARGS__);                                \
            fputc('\n', stderr);                                         \
            abort();                                                     \
        }                                                                \
    } while (0)

static uint64_t seed = 88172645463325252u;
static unsigned rnd(unsigned n) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return (unsigned)(seed >> 20) % n;
}

/* ---- oracle ----
 * ends(x, S): given the set S of positions where x may begin, the set of
 * positions where it may end. Sets are bitmasks, so texts are < 64 bytes. */
typedef struct { const char *t; int n; } subject;
static uint64_t ends(const node *x, uint64_t s, const subject *u) {
    if (!s) return 0;
    switch (x->type) {
    case N_EMPTY: return s;
    case N_BOL: return s & 1;
    case N_EOL: return s & UINT64_C(1) << u->n;
    case N_CAT: return ends(x->b, ends(x->a, s, u), u);
    case N_ALT: return ends(x->a, s, u) | ends(x->b, s, u);
    case N_SET: {
        uint64_t r = 0;
        for (int i = 0; i < u->n; i++)
            if (s >> i & 1 && cs_has(&x->set, (unsigned char)u->t[i])) r |= UINT64_C(2) << i;
        return r;
    }
    case N_REP: {
        for (int i = 0; i < x->min; i++) s = ends(x->a, s, u);
        uint64_t all = s;
        for (int i = x->min; s && (x->max < 0 || i < x->max); i++) {
            s = ends(x->a, s, u) & ~all; /* positions not reached before */
            all |= s;
        }
        return all;
    }
    }
    return 0;
}
static bool oracle_find(const node *root, const char *t, int n, int from, int *s, int *e) {
    subject u = {t, n};
    for (int i = from; i <= n; i++) {
        uint64_t r = ends(root, UINT64_C(1) << i, &u);
        if (!r) continue;
        *s = i;
        for (*e = n; !(r >> *e & 1);) --*e;
        return true;
    }
    return false;
}

static const unsigned modes[] = {0, RX_NO_JIT, RX_NO_DFA};
static const char *mode_name[] = {"jit", "dfa", "nfa"};

/* ---- fuzzing ---- */

static void gen(char *out, size_t cap, int depth) {
    size_t l = strlen(out);
    if (cap - l < 40) return;
    static const char *atoms[] = {"a", "b", "c", "ab", ".", "[ab]", "[^a]", "[b-c]", "\\w", "\\W",
                                  "^", "$", "()", "-", "[^-b]", "\\d", "A", "aab"};
    static const char *reps[] = {"*", "+", "?", "{2}", "{1,3}", "{0,2}", "{2,}", "{0}"};
    int parts = 1 + (int)rnd(3);
    for (int i = 0; i < parts; i++) {
        if (i && rnd(3) == 0) strcat(out, "|");
        if (depth > 0 && rnd(2)) {
            strcat(out, "(");
            gen(out, cap - 10, depth - 1);
            strcat(out, ")");
        } else {
            strcat(out, atoms[rnd(sizeof atoms / sizeof *atoms)]);
        }
        if (rnd(3) == 0) strcat(out, reps[rnd(sizeof reps / sizeof *reps)]);
    }
}

static void check_find(rx *const r[3], const node *root, const char *pat, const char *t, int n) {
    for (int from = 0; from <= n; from += 1 + (int)rnd(12)) {
        int s = -1, e = -1;
        bool want = oracle_find(root, t, n, from, &s, &e);
        for (int m = 0; m < 3; m++) {
            size_t gs = 0, ge = 0;
            bool got = rx_find(r[m], t, (size_t)n, (size_t)from, &gs, &ge);
            CHECK(got == want && (!got || ((int)gs == s && (int)ge == e)),
                  "%s: /%s/ on \"%.*s\" from %d: got %d [%zu,%zu) want %d [%d,%d)", mode_name[m],
                  pat, n, t, from, got, gs, ge, want, s, e);
        }
    }
}

/* Walk all matching lines and compare with testing each line on its own. */
static void check_lines(rx *const r[3], const node *root, const char *pat, const char *t, int n) {
    for (int m = 0; m < 3; m++) {
        const char *p = t, *end = t + n, *ls, *le;
        bool more = rx_next_line(r[m], p, end, &ls, &le);
        for (const char *line = t; line < end;) {
            const char *nl = memchr(line, '\n', (size_t)(end - line)), *stop = nl ? nl : end;
            int s, e;
            if (oracle_find(root, line, (int)(stop - line), 0, &s, &e)) {
                CHECK(more && ls == line && le == stop, "%s: /%s/ missed or misplaced a line", mode_name[m], pat);
                more = le < end && rx_next_line(r[m], le + 1, end, &ls, &le);
            } else {
                CHECK(!more || ls > line, "%s: /%s/ reported a non-matching line", mode_name[m], pat);
            }
            line = stop + 1;
        }
        CHECK(!more, "%s: /%s/ extra line", mode_name[m], pat);
    }
}

static void fuzz(int rounds) {
    /* Text ends exactly at an unreadable page and begins right after one, so
     * generated code that reads a single byte out of bounds crashes. */
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char *map = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(map != MAP_FAILED, "mmap");
    mprotect(map, page, PROT_NONE);
    mprotect(map + 2 * page, page, PROT_NONE);
    char *lo = map + page, *hi = map + 2 * page;
    long done = 0;
    for (int i = 0; i < rounds; i++) {
        char pat[400] = "";
        gen(pat, sizeof pat, 3);
        unsigned icase = rnd(4) == 0 ? RX_ICASE : 0;
        ast t;
        rx_error err = {0};
        CHECK(parse(pat, strlen(pat), icase, &t, &err), "/%s/: %s", pat, err.msg);
        rx *r[3];
        for (int m = 0; m < 3; m++)
            if (!(r[m] = rx_compile(pat, strlen(pat), icase | modes[m], &err)))
                CHECK(!strcmp(err.msg, "pattern too large"), "/%s/: %s", pat, err.msg);
        for (int k = 0; k < 12 && r[0]; k++) {
            int n = (int)rnd(61);
            unsigned skew = 2 + rnd(30); /* sometimes long runs, for the SIMD path */
            char *s = rnd(2) ? hi - n : lo, c = 'a';
            for (int j = 0; j < n; j++) s[j] = c = rnd(skew) < 2 ? "abcABC-19 "[rnd(10)] : c;
            check_find(r, t.root, pat, s, n);
            for (int j = 0; j < n; j++) if (rnd(8) == 0) s[j] = '\n';
            check_lines(r, t.root, pat, s, n);
            done++;
        }
        for (int m = 0; m < 3; m++) rx_free(r[m]);
        ast_free(&t);
    }
    munmap(map, 3 * page);
    printf("  fuzz: %ld texts x 3 engines agree with the oracle\n", done);
}

/* ---- directed tests ---- */

static void table(void) {
    static const struct { const char *p, *t; int s, e; } c[] = {
        {"abc", "xxabcxx", 2, 5}, {"a|ab|abc", "abcd", 0, 3}, /* longest, not first */
        {"", "abc", 0, 0}, {"x*", "aaa", 0, 0}, {"$", "abc", 3, 3}, {"^$", "", 0, 0},
        {"^b", "ab", -1, -1}, {"a$", "aab", -1, -1}, {"abcde|c", "abcde", 0, 5},
        {"[0-9]{1,3}(\\.[0-9]{1,3}){3}", "ip 192.168.0.1!", 3, 14},
        {"(a|b)*abb", "babababb", 0, 8}, {"[]a]+", "x]a]", 1, 4}, {"[^]a]", "]ab", 2, 3},
        {"[a-]+", "x-a-", 1, 4}, {"a{,3}", "a{,3}", 0, 5}, {"x{", "x{", 0, 2},
        {"\\x41\\.", "zA.", 1, 3}, {"[[:digit:][:upper:]]+", "ab12CD", 2, 6},
        {"[\\d_]+", "a1_2", 1, 4}, {"(^a|b)c", "bcac", 0, 2}, {"(^|,)x", "a,x", 1, 3},
        {"\xc3\xa9+", "caf\xc3\xa9", 3, 5}, {"(a*)*b", "aaab", 0, 4}, {"(a*)+", "b", 0, 0},
        {"(|a)+$", "aa", 0, 2}, {"a.c", "a\nc abc", 4, 7}};
    for (size_t i = 0; i < sizeof c / sizeof *c; i++)
        for (int m = 0; m < 3; m++) {
            rx_error err = {0};
            rx *r = rx_compile(c[i].p, strlen(c[i].p), modes[m], &err);
            CHECK(r, "/%s/: %s", c[i].p, err.msg);
            size_t s, e;
            bool got = rx_find(r, c[i].t, strlen(c[i].t), 0, &s, &e);
            CHECK(got == (c[i].s >= 0) && (!got || ((int)s == c[i].s && (int)e == c[i].e)),
                  "%s /%s/ on \"%s\"", mode_name[m], c[i].p, c[i].t);
            rx_free(r);
        }
    puts("  directed cases ok");
}

static void bad_patterns(void) {
    static const char *bad[] = {"(", ")", "a)", "[", "[a", "[]", "*", "a|*", "(*)", "a{3,2}", "a{1001}",
                                "a{2", "\\", "\\b", "\\1", "a*?", "(?=x)", "[z-a]", "[[:foo:]]",
                                "\\n", "\\x4", "\\x0a", "(a{1000}){1000}",
                                "((((((){999}){999}){999}){999}){999}){999}"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        rx_error e = {0};
        CHECK(!rx_compile(bad[i], strlen(bad[i]), 0, &e) && e.msg, "/%s/ accepted", bad[i]);
    }
    char deep[2000];
    memset(deep, '(', sizeof deep);
    CHECK(!rx_compile(deep, sizeof deep, 0, NULL), "deep nesting accepted");
    /* Arbitrary bytes must be accepted or rejected, never crash. */
    for (int i = 0; i < 20000; i++) {
        char p[24];
        size_t n = rnd(sizeof p);
        for (size_t j = 0; j < n; j++)
            p[j] = rnd(3) ? "()[]{}|*+?\\^$.-:,12ab"[rnd(21)] : (char)rnd(256);
        rx_free(rx_compile(p, n, RX_NO_JIT, NULL));
    }
    puts("  malformed patterns rejected");
}

static void blowup(void) {
    /* Backtracking engines need 2^40 steps here. */
    char p[200] = "", t[41];
    for (int i = 0; i < 40; i++) strcat(p, "a?");
    for (int i = 0; i < 40; i++) strcat(p, "a");
    memset(t, 'a', 40);
    rx *r = rx_compile(p, strlen(p), 0, NULL);
    size_t s, e;
    CHECK(r && rx_find(r, t, 40, 0, &s, &e) && s == 0 && e == 40, "a?^n a^n");
    rx_free(r);
    /* This DFA needs over a million states; expect the NFA to take over. */
    const char *big = "(a|b)*a(a|b){20}";
    r = rx_compile(big, strlen(big), 0, NULL);
    rx_info info;
    rx_get_info(r, &info);
    CHECK(!strcmp(info.engine, "nfa"), "engine %s", info.engine);
    CHECK(rx_find(r, "bbabbbbbbbbbbbbbbbbbbbbb", 24, 0, &s, &e) && s == 0 && e == 23, "nfa fallback");
    rx_free(r);
    puts("  exponential patterns stay linear");
}

static void minimal(void) {
    /* Known answer: (a|b)*abb needs exactly 4 states, plus dead and with the
     * two start states coinciding. */
    rx_error err;
    ast t;
    nfa a;
    dfa d;
    CHECK(parse("(a|b)*abb", 9, 0, &t, &err) && nfa_build(t.root, false, &a), "build");
    CHECK(dfa_build(&a, K_LONGEST, &d), "dfa");
    dfa_minimize(&d);
    CHECK(d.n == 5 && d.dead >= 0, "%d states", d.n);
    int again = d.n;
    dfa_minimize(&d);
    CHECK(d.n == again, "not a fixed point");
    dfa_free(&d);
    nfa_free(&a);
    ast_free(&t);
    puts("  minimisation gives the textbook automaton");
}

static void *hammer(void *arg) {
    const rx *r = arg;
    for (int i = 0; i < 20000; i++) {
        size_t s, e;
        CHECK(rx_find(r, "key=value; other=thing", 22, 0, &s, &e) && s == 0 && e == 9, "threads");
    }
    return NULL;
}
static void threads(void) {
    rx *r = rx_compile("[a-z]+=[a-z]+", 13, 0, NULL);
    pthread_t t[4];
    for (int i = 0; i < 4; i++) pthread_create(&t[i], NULL, hammer, r);
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
    rx_free(r);
    puts("  shared across threads");
}

int main(int argc, char **argv) {
    if (argc > 2) seed ^= strtoull(argv[2], NULL, 10) * UINT64_C(0x9e3779b97f4a7c15);
    rx *r = rx_compile("a", 1, 0, NULL);
    rx_info info;
    rx_get_info(r, &info);
    printf("rejit tests (default engine: %s)\n", info.engine);
#if defined(__aarch64__) || defined(__x86_64__)
    CHECK(!strcmp(info.engine, "jit"), "the JIT should be active on this machine");
#endif
    rx_free(r);
    table();
    bad_patterns();
    minimal();
    blowup();
    threads();
    fuzz(argc > 1 ? atoi(argv[1]) : 6000);
    return 0;
}
