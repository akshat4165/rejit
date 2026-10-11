/* Counts matching lines in a synthetic server log with each engine and with
 * the C library's regexec(). bench [MEGABYTES] */
#include "rejit.h"

#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static unsigned rnd(void) {
    static unsigned long long s = 1234567;
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    return (unsigned)(s >> 16);
}

static size_t make_log(char *p, size_t cap) {
    static const char *lvl[] = {"INFO", "INFO", "INFO", "DEBUG", "WARN", "ERROR"};
    static const char *path[] = {"/index.html", "/api/v1/users", "/api/v1/orders", "/static/app.js", "/login"};
    size_t n = 0;
    while (cap - n > 256)
        n += (size_t)snprintf(p + n, cap - n,
            "2024-%02u-%02u %02u:%02u:%02u %s worker-%u request from 10.%u.%u.%u GET %s status=%u time=%ums\n",
            1 + rnd() % 12, 1 + rnd() % 28, rnd() % 24, rnd() % 60, rnd() % 60, lvl[rnd() % 6],
            rnd() % 32, rnd() % 256, rnd() % 256, rnd() % 256, path[rnd() % 5],
            rnd() % 50 ? 200u : 503u, rnd() % 3000);
    return n;
}

static size_t count(const rx *r, const char *p, const char *end) {
    size_t n = 0;
    const char *ls, *le;
    for (; p < end && rx_next_line(r, p, end, &ls, &le); p = le + 1) n++;
    return n;
}

int main(int argc, char **argv) {
    size_t mb = argc > 1 ? strtoul(argv[1], NULL, 10) : 64, cap = mb << 20;
    char *log = malloc(cap + 1);
    if (!log) return 1;
    size_t n = make_log(log, cap);
    static const char *pats[] = {"zebra", "status=503", "ERROR.*login", "10\\.1[0-9]{2}\\.[0-9]+\\.7 ",
                                 "(GET|POST) /api/v[0-9]+/orders status=5[0-9]{2}", "time=2[0-9]{3}ms$",
                                 "[a-z]+-(1|3)[0-9] request"};
    printf("%zu MB log; throughput in MB/s\n%-50s %8s %8s %8s %8s\n", mb, "pattern", "jit", "dfa", "nfa",
           "regexec");
    for (size_t i = 0; i < sizeof pats / sizeof *pats; i++) {
        printf("%-50s", pats[i]);
        size_t want = 0;
        for (int m = 0; m < 3; m++) {
            unsigned f[] = {0, RX_NO_JIT, RX_NO_DFA};
            size_t len = m == 2 ? n / 32 : n; /* the slow engines get a sample */
            while (log[len - 1] != '\n') len--;
            rx *r = rx_compile(pats[i], strlen(pats[i]), f[m], NULL);
            double best = 1e9;
            for (int k = 0; k < 3; k++) {
                double t = now();
                size_t c = count(r, log, log + len);
                t = now() - t;
                if (t < best) best = t;
                if (m == 0) want = c;
                else if (m == 1 && c != want) { puts("engines disagree"); return 1; }
            }
            rx_free(r);
            printf(" %8.0f", (double)len / best / 1e6);
            fflush(stdout);
        }
        regex_t re;
        regcomp(&re, pats[i], REG_EXTENDED | REG_NOSUB);
        size_t len = n / 32;
        while (log[len - 1] != '\n') len--;
        char *copy = malloc(len);
        if (!copy) return 1;
        memcpy(copy, log, len);
        double t = now();
        size_t c = 0;
        for (char *p = copy; p < copy + len;) {
            char *nl = memchr(p, '\n', (size_t)(copy + len - p));
            *nl = 0;
            c += regexec(&re, p, 0, NULL, 0) == 0;
            p = nl + 1;
        }
        printf(" %8.0f\n", (double)len / (now() - t) / 1e6);
        if (c > want) return 1;
        free(copy);
        regfree(&re);
    }
    free(log);
    return 0;
}
