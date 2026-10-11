/* A grep built on rejit. */
#include "rejit.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static bool count_only, invert, number, only, show_name;

static int usage(void) {
    fputs("usage: rjgrep [-cinov] [--engine=jit|dfa|nfa] [--info] [--emit=FILE] PATTERN [FILE...]\n"
          "  -c count   -i ignore case   -n line numbers   -o only matches   -v invert\n"
          "  --info       describe the compiled automaton\n"
          "  --emit=FILE  write the generated machine code, for a disassembler\n", stderr);
    return 2;
}

static void prefix(const char *name, size_t line) {
    if (show_name) printf("%s:", name);
    if (number) printf("%zu:", line);
}
static size_t newlines(const char *p, const char *end) {
    size_t n = 0;
    while (p < end && (p = memchr(p, '\n', (size_t)(end - p)))) n++, p++;
    return n;
}

/* Print, or just count, every line in [p, end). */
static size_t emit_lines(const char *name, const char *p, const char *end, size_t *line) {
    size_t n = 0;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p)), *stop = nl ? nl : end;
        if (!count_only) {
            prefix(name, *line);
            fwrite(p, 1, (size_t)(stop - p), stdout);
            putchar('\n');
        }
        ++*line;
        n++;
        p = stop + 1;
    }
    return n;
}

static void emit_matches(const rx *r, const char *name, const char *ls, const char *le, size_t line) {
    size_t n = (size_t)(le - ls), at = 0, s, e;
    while (at <= n && rx_find(r, ls, n, at, &s, &e)) {
        if (e > s) {
            prefix(name, line);
            fwrite(ls + s, 1, e - s, stdout);
            putchar('\n');
        }
        at = e > s ? e : e + 1;
    }
}

static size_t search(const rx *r, const char *name, const char *p, const char *end) {
    size_t hits = 0, line = 1;
    const char *ls, *le;
    while (p < end) {
        bool found = rx_next_line(r, p, end, &ls, &le);
        if (!found) ls = le = end;
        if (invert) hits += emit_lines(name, p, ls, &line);
        else if (number) line += newlines(p, ls);
        if (!found) break;
        if (!invert) {
            hits++;
            if (only && !count_only) emit_matches(r, name, ls, le, line);
            else if (!count_only) { size_t l = line; emit_lines(name, ls, le == ls ? ls + 1 : le, &l); }
        }
        line++;
        p = le + 1;
    }
    if (count_only) {
        if (show_name) printf("%s:", name);
        printf("%zu\n", hits);
    }
    return hits;
}

/* Map regular files; read pipes and everything else into memory. */
static bool slurp(int fd, char **p, size_t *n, bool *mapped) {
    struct stat sb;
    *p = NULL;
    *n = 0;
    *mapped = false;
    if (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) && sb.st_size > 0) {
        void *m = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m != MAP_FAILED) {
            *p = m;
            *n = (size_t)sb.st_size;
            return *mapped = true;
        }
    }
    for (size_t cap = 0;;) {
        if (*n == cap) {
            char *q = realloc(*p, cap = cap * 2 + 65536);
            if (!q) return false;
            *p = q;
        }
        ssize_t k = read(fd, *p + *n, cap - *n);
        if (k <= 0) return k == 0;
        *n += (size_t)k;
    }
}

int main(int argc, char **argv) {
    unsigned flags = 0;
    bool info = false;
    const char *emit = NULL;
    int i = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--")) { i++; break; }
        if (!strcmp(a, "--info")) info = true;
        else if (!strncmp(a, "--emit=", 7)) emit = a + 7;
        else if (!strcmp(a, "--engine=jit")) flags &= ~(unsigned)(RX_NO_JIT | RX_NO_DFA);
        else if (!strcmp(a, "--engine=dfa")) flags |= RX_NO_JIT;
        else if (!strcmp(a, "--engine=nfa")) flags |= RX_NO_DFA;
        else for (a++; *a; a++) switch (*a) {
            case 'c': count_only = true; break;
            case 'i': flags |= RX_ICASE; break;
            case 'n': number = true; break;
            case 'o': only = true; break;
            case 'v': invert = true; break;
            default: return usage();
            }
    }
    if (i >= argc) return usage();
    const char *pat = argv[i++];
    rx_error err;
    rx *r = rx_compile(pat, strlen(pat), flags, &err);
    if (!r) {
        fprintf(stderr, "rjgrep: %s\n  %s\n  %*s^\n", err.msg, pat, (int)err.pos, "");
        return 2;
    }
    if (info) {
        rx_info x;
        rx_get_info(r, &x);
        fprintf(stderr, "engine %s, %d NFA nodes, %d byte classes, %d DFA states (%d minimised), "
                "%zu bytes of code\n", x.engine, x.nfa_nodes, x.byte_classes, x.dfa_states,
                x.min_states, x.code_bytes);
    }
    int status = 1;
    if (emit) {
        size_t n;
        const void *code = rx_code(r, &n);
        FILE *f = fopen(emit, "wb");
        if (!f || !code || fwrite(code, 1, n, f) != n || fclose(f)) { perror("rjgrep: emit"); return 2; }
        status = 0;
    }
    show_name = argc - i > 1;
    if (i == argc && !emit && !info) argv[--i] = "-";
    for (; i < argc; i++) {
        int fd = strcmp(argv[i], "-") ? open(argv[i], O_RDONLY) : 0;
        char *p;
        size_t n;
        bool mapped;
        if (fd < 0 || !slurp(fd, &p, &n, &mapped)) {
            perror(argv[i]);
            status = 2;
            continue;
        }
        if (search(r, argv[i], p, p + n) && status == 1) status = 0;
        if (mapped) munmap(p, n);
        else free(p);
        if (fd) close(fd);
    }
    rx_free(r);
    return status;
}
