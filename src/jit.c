/*
 * DFA -> machine code, for AArch64 and x86-64.
 *
 * Each DFA state becomes a block of code; the program counter is the state.
 * The transition function of a state is a balanced tree of byte comparisons,
 * and a state that mostly loops to itself gets a SIMD loop that skips 16 bytes
 * at a time to the next byte that can leave it.
 *
 * The first half of this file is the per-architecture macro assembler; the
 * second half is the code generator, which is architecture independent.
 */
#include "internal.h"

#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__aarch64__) || defined(__x86_64__)

#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#endif

typedef struct { uint32_t pos; int label; uint8_t type; } fixup;

typedef struct {
    uint8_t *buf;
    size_t n, cap;
    int64_t *label; /* offset, or -1 while unbound */
    int nlabel, caplabel;
    fixup *fix;
    int nfix, capfix;
} masm;

static int new_label(masm *m) {
    if (m->nlabel == m->caplabel)
        m->label = xgrow(m->label, (size_t)(m->caplabel = m->caplabel * 2 + 64) * sizeof *m->label);
    m->label[m->nlabel] = -1;
    return m->nlabel++;
}
static void bind(masm *m, int l) { m->label[l] = (int64_t)m->n; }
static void put(masm *m, const void *p, size_t n) {
    if (m->cap - m->n < n) m->buf = xgrow(m->buf, m->cap = m->cap * 2 + 4096);
    memcpy(m->buf + m->n, p, n);
    m->n += n;
}
static void refer(masm *m, int label, uint8_t type) {
    if (m->nfix == m->capfix)
        m->fix = xgrow(m->fix, (size_t)(m->capfix = m->capfix * 2 + 64) * sizeof *m->fix);
    m->fix[m->nfix++] = (fixup){(uint32_t)m->n, label, type};
}

/* ======================= AArch64 ======================= */
#if defined(__aarch64__)
/* x0 = p   x1 = end   w2 = at   x3 = last   w4 = byte   x5 = scratch */

enum { F_B26, F_B19 };
enum { EQ = 0, HS = 2, LO = 3 };

static void op(masm *m, uint32_t w) { put(m, &w, 4); }
static void b(masm *m, int l) { refer(m, l, F_B26); op(m, 0x14000000); }
static void bcc(masm *m, uint32_t cc, int l) { refer(m, l, F_B19); op(m, 0x54000000 | cc); }

static bool resolve(uint8_t *at, uint8_t type, int64_t d) {
    uint32_t w;
    memcpy(&w, at, 4);
    d /= 4;
    int64_t lim = type == F_B26 ? 1 << 25 : 1 << 18;
    if (d < -lim || d >= lim) return false; /* out of branch range */
    if (type == F_B26) w |= (uint32_t)d & 0x3ffffff;
    else w |= ((uint32_t)d & 0x7ffff) << 5;
    memcpy(at, &w, 4);
    return true;
}

static void m_entry(masm *m, int start0, int start1) {
    op(m, 0xaa1f03e3); /* mov  x3, xzr */
    op(m, 0x36000042); /* tbz  w2, #0, .+8 */
    b(m, start1);
    b(m, start0);
}
static void m_mark(masm *m) { op(m, 0xaa0003e3); } /* mov x3, x0 */
static void m_ret_p(masm *m) { op(m, 0xd65f03c0); } /* ret (p is already x0) */
static void m_ret_last(masm *m) {
    op(m, 0xaa0303e0); /* mov  x0, x3 */
    op(m, 0xd65f03c0); /* ret */
}
static void m_ret_at_end(masm *m) {
    op(m, 0x36080042); /* tbz  w2, #1, .+8 */
    m_ret_p(m);
    m_ret_last(m);
}
static void m_jump(masm *m, int l) { b(m, l); }
static void m_jump_if_end(masm *m, int l) {
    op(m, 0xeb01001f); /* cmp  x0, x1 */
    bcc(m, EQ, l);
}
static void m_load(masm *m, bool reverse) {
    op(m, reverse ? 0x385ffc04   /* ldrb w4, [x0, #-1]! */
                  : 0x38401404); /* ldrb w4, [x0], #1 */
}
static void m_jump_if_ge(masm *m, unsigned c, int l) {
    op(m, 0x7100009f | c << 10); /* cmp  w4, #c */
    bcc(m, HS, l);
}
static void m_skip(masm *m, const uint8_t *exits, int n) {
    int loop = new_label(m), found = new_label(m), done = new_label(m);
    for (uint32_t i = 0; i < (uint32_t)n; i++) /* movi v(1+i).16b, #byte */
        op(m, 0x4f00e400 | (uint32_t)(exits[i] >> 5) << 16 | (exits[i] & 31u) << 5 | (1 + i));
    bind(m, loop);
    op(m, 0xcb000025); /* sub  x5, x1, x0 */
    op(m, 0xf10040bf); /* cmp  x5, #16 */
    bcc(m, LO, done);
    op(m, 0x3dc00000); /* ldr  q0, [x0] */
    for (uint32_t i = 0; i < (uint32_t)n; i++) {
        op(m, 0x6e208c00 | (1 + i) << 16 | (i ? 5 : 4)); /* cmeq v4|v5, v0, v(1+i) */
        if (i) op(m, 0x4ea51c84);                        /* orr  v4, v4, v5 */
    }
    op(m, 0x0f0c8484); /* shrn v4.8b, v4.8h, #4: 4 bits per input byte */
    op(m, 0x9e660085); /* fmov x5, d4 */
    refer(m, found, F_B19);
    op(m, 0xb5000005); /* cbnz x5, found */
    op(m, 0x91004000); /* add  x0, x0, #16 */
    b(m, loop);
    bind(m, found);
    op(m, 0xdac000a5); /* rbit x5, x5 */
    op(m, 0xdac010a5); /* clz  x5, x5 */
    op(m, 0x8b450800); /* add  x0, x0, x5, lsr #2 */
    bind(m, done);
}
static void m_finish(masm *m) { (void)m; }

/* ======================= x86-64 (System V) ======================= */
#else
/* rdi = p   rsi = end   edx = at   rax = last   cl = byte   r8 = scratch */

#define OP(m, ...) put(m, (const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}))
enum { JAE = 0x83, JE = 0x84, JNE = 0x85, JA = 0x87 };

static void rel32(masm *m, int l) { refer(m, l, 0); OP(m, 0, 0, 0, 0); }
static void jcc(masm *m, uint8_t cc, int l) { OP(m, 0x0f, cc); rel32(m, l); }
static void m_jump(masm *m, int l) { OP(m, 0xe9); rel32(m, l); }

static bool resolve(uint8_t *at, uint8_t type, int64_t d) {
    (void)type;
    int32_t v = (int32_t)(d - 4); /* relative to the end of the field */
    memcpy(at, &v, 4);
    return true;
}

static void m_entry(masm *m, int start0, int start1) {
    OP(m, 0x31, 0xc0);       /* xor  eax, eax */
    OP(m, 0xf6, 0xc2, 0x01); /* test dl, 1 */
    jcc(m, JNE, start1);
    m_jump(m, start0);
}
static void m_mark(masm *m) { OP(m, 0x48, 0x89, 0xf8); } /* mov rax, rdi */
static void m_ret_p(masm *m) { m_mark(m); OP(m, 0xc3); }
static void m_ret_last(masm *m) { OP(m, 0xc3); }
static void m_ret_at_end(masm *m) {
    OP(m, 0xf6, 0xc2, 0x02);       /* test dl, 2 */
    OP(m, 0x48, 0x0f, 0x45, 0xc7); /* cmovnz rax, rdi */
    OP(m, 0xc3);
}
static void m_jump_if_end(masm *m, int l) {
    OP(m, 0x48, 0x39, 0xf7); /* cmp  rdi, rsi */
    jcc(m, JE, l);
}
static void m_load(masm *m, bool reverse) {
    if (reverse) OP(m, 0x48, 0xff, 0xcf);  /* dec  rdi */
    OP(m, 0x0f, 0xb6, 0x0f);               /* movzx ecx, byte [rdi] */
    if (!reverse) OP(m, 0x48, 0xff, 0xc7); /* inc  rdi */
}
static void m_jump_if_ge(masm *m, unsigned c, int l) {
    OP(m, 0x80, 0xf9, (uint8_t)c); /* cmp  cl, c */
    jcc(m, JAE, l);
}
/* Vectors of a repeated byte live after the code; label i is byte i. */
static int pool_label(masm *m, uint8_t byte) {
    /* The first 256 labels are reserved for the pool. -2: referenced. */
    if (m->label[byte] == -1) m->label[byte] = -2;
    return byte;
}
static void m_skip(masm *m, const uint8_t *exits, int n) {
    int loop = new_label(m), found = new_label(m), done = new_label(m);
    bind(m, loop);
    OP(m, 0x4c, 0x8d, 0x47, 0x10); /* lea  r8, [rdi+16] */
    OP(m, 0x49, 0x39, 0xf0);       /* cmp  r8, rsi */
    jcc(m, JA, done);
    OP(m, 0xf3, 0x0f, 0x6f, 0x07); /* movdqu xmm0, [rdi] */
    for (int i = 0; i < n; i++) {
        OP(m, 0x66, 0x0f, 0x6f, i ? 0xd0 : 0xc8); /* movdqa xmm1|2, xmm0 */
        OP(m, 0x66, 0x0f, 0x74, i ? 0x15 : 0x0d); /* pcmpeqb xmm1|2, [rip+pool] */
        rel32(m, pool_label(m, exits[i]));
        if (i) OP(m, 0x66, 0x0f, 0xeb, 0xca);     /* por  xmm1, xmm2 */
    }
    OP(m, 0x66, 0x44, 0x0f, 0xd7, 0xc1); /* pmovmskb r8d, xmm1 */
    OP(m, 0x45, 0x85, 0xc0);             /* test r8d, r8d */
    jcc(m, JNE, found);
    OP(m, 0x48, 0x83, 0xc7, 0x10);       /* add  rdi, 16 */
    m_jump(m, loop);
    bind(m, found);
    OP(m, 0x45, 0x0f, 0xbc, 0xc0);       /* bsf  r8d, r8d */
    OP(m, 0x4c, 0x01, 0xc7);             /* add  rdi, r8 */
    bind(m, done);
}
static void m_finish(masm *m) {
    while (m->n % 16) OP(m, 0xcc); /* pcmpeqb needs aligned operands */
    for (int i = 0; i < 256; i++) {
        if (m->label[i] != -2) continue;
        uint8_t v[16];
        memset(v, i, sizeof v);
        bind(m, i);
        put(m, v, sizeof v);
    }
}
#endif

/* ======================= code generator ======================= */

typedef struct { int lo, target; } span; /* bytes lo .. next span's lo - 1 */

static int spans(const dfa *d, int s, span out[256]) {
    int n = 0;
    for (int c = 0; c < 256; c++) {
        int t = dfa_next(d, s, (unsigned)c);
        if (!n || out[n - 1].target != t) out[n++] = (span){c, t};
    }
    return n;
}

/* Binary search over the spans, unrolled into compare-and-branch. */
static void dispatch(masm *m, const span *v, int n, const int *state_label) {
    while (n > 1) {
        int mid = n / 2, right = new_label(m);
        if (n - mid == 1) {
            m_jump_if_ge(m, (unsigned)v[mid].lo, state_label[v[mid].target]);
        } else {
            m_jump_if_ge(m, (unsigned)v[mid].lo, right);
            dispatch(m, v, mid, state_label);
            bind(m, right);
            v += mid;
            n -= mid;
            continue;
        }
        n = mid;
    }
    m_jump(m, state_label[v[0].target]);
}

/* Bytes that leave state s, if there are between 1 and 3; else 0. */
static int exit_bytes(const dfa *d, int s, uint8_t out[3]) {
    int n = 0;
    for (int c = 0; c < 256; c++) {
        if (dfa_next(d, s, (unsigned)c) == s) continue;
        if (n == 3) return 0;
        out[n++] = (uint8_t)c;
    }
    return n;
}

static void generate(masm *m, const dfa *d) {
    for (int i = 0; i < 256; i++) new_label(m); /* constant pool, see above */
    int *lab = xalloc((size_t)d->n * sizeof *lab);
    int ret_last = new_label(m), ret_at_end = new_label(m);
    for (int s = 0; s < d->n; s++) lab[s] = s == d->dead ? ret_last : new_label(m);

    m_entry(m, lab[d->start[0]], lab[d->start[1]]);
    for (int s = 0; s < d->n; s++) {
        if (s == d->dead) continue;
        bind(m, lab[s]);
        if (d->k == K_SCAN && d->acc[s] & A_ACCEPT) {
            m_ret_p(m);
            continue;
        }
        uint8_t exits[3];
        int ne = d->k == K_REVERSE ? 0 : exit_bytes(d, s, exits);
        if (ne) m_skip(m, exits, ne);
        /* After the skip: every position passed over was accepting too, so
         * recording only the final one is enough. */
        if (d->acc[s] & A_ACCEPT) m_mark(m);
        m_jump_if_end(m, d->acc[s] == A_ACCEPT_EOL ? ret_at_end : ret_last);
        m_load(m, d->k == K_REVERSE);
        span v[256];
        dispatch(m, v, spans(d, s, v), lab);
    }
    bind(m, ret_last);
    m_ret_last(m);
    bind(m, ret_at_end);
    m_ret_at_end(m);
    m_finish(m);
    free(lab);
}

/* Memory is never writable and executable at once: Apple silicon switches a
 * per-thread permission, elsewhere the mapping changes from RW to RX. */
static bool publish(const uint8_t *buf, size_t n, code *out) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE), map = (n + page - 1) / page * page;
#if defined(__APPLE__) && defined(__aarch64__)
    void *mem = mmap(NULL, map, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    if (mem == MAP_FAILED) return false;
    pthread_jit_write_protect_np(0);
    memcpy(mem, buf, n);
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(mem, n);
#else
    void *mem = mmap(NULL, map, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) return false;
    memcpy(mem, buf, n);
    if (mprotect(mem, map, PROT_READ | PROT_EXEC) != 0) {
        munmap(mem, map);
        return false;
    }
    __builtin___clear_cache((char *)mem, (char *)mem + n);
#endif
    *out = (code){mem, map, n};
    return true;
}

bool jit_compile(const dfa *d, code *out) {
    enum { MAX_JIT_STATES = 2000 }; /* beyond this, code outgrows the caches */
    if (d->n > MAX_JIT_STATES) return false;
    masm m = {0};
    generate(&m, d);
    bool ok = true;
    for (int i = 0; i < m.nfix && ok; i++)
        ok = resolve(m.buf + m.fix[i].pos, m.fix[i].type,
                     m.label[m.fix[i].label] - (int64_t)m.fix[i].pos);
    if (ok) ok = publish(m.buf, m.n, out);
    free(m.buf);
    free(m.label);
    free(m.fix);
    return ok;
}

#else /* other architectures fall back to the DFA table */
bool jit_compile(const dfa *d, code *out) {
    (void)d;
    (void)out;
    return false;
}
#endif

void jit_free(code *c) {
    if (c->mem) munmap(c->mem, c->map);
    *c = (code){0};
}
