/* Subset construction over byte equivalence classes, Hopcroft minimisation,
 * and the table-driven matcher. */
#include "internal.h"
#include "sets.h"

#include <stdlib.h>
#include <string.h>

enum { MAX_STATES = 6000, MAX_SET_WORDS = 8 << 20 };

/* Bytes that no set in the pattern distinguishes behave identically, so the
 * table needs one column per class rather than 256. */
static int byte_classes(const nfa *a, uint8_t cls[256], uint8_t rep[256]) {
    int n = 1;
    memset(cls, 0, 256);
    for (int i = -1; i < a->n && n < 256; i++) {
        cset s = {{0}};
        if (i < 0) cs_add(&s, '\n');
        else if (a->v[i].type == I_SET) s = a->v[i].set;
        else continue;
        int split[256], total[256] = {0}, in[256] = {0};
        for (unsigned c = 0; c < 256; c++) {
            total[cls[c]]++;
            in[cls[c]] += cs_has(&s, c);
        }
        int old = n;
        for (int k = 0; k < old; k++) split[k] = in[k] && in[k] < total[k] ? n++ : k;
        for (unsigned c = 0; c < 256; c++)
            if (cs_has(&s, c)) cls[c] = (uint8_t)split[cls[c]];
    }
    for (unsigned c = 256; c-- > 0;) rep[cls[c]] = (uint8_t)c;
    return n;
}

typedef struct {
    stateset *st;
    int n, cap;
    int *tab, tabcap; /* open-addressing index: set -> state */
    size_t words;
} pool;

static uint64_t set_hash(const stateset *s) {
    uint64_t h = s->acc + UINT64_C(0x9e3779b97f4a7c15);
    for (int i = 0; i < s->n; i++) h = (h ^ (uint64_t)s->v[i]) * UINT64_C(0xff51afd7ed558ccd), h ^= h >> 32;
    return h;
}

/* Return the id of set s, adding it if new; -1 when over budget. */
static int intern(pool *p, const stateset *s) {
    size_t mask = (size_t)p->tabcap - 1, i = set_hash(s) & mask;
    for (; p->tab[i] >= 0; i = (i + 1) & mask) {
        const stateset *t = &p->st[p->tab[i]];
        if (t->n == s->n && t->acc == s->acc &&
            (!s->n || !memcmp(t->v, s->v, (size_t)s->n * sizeof *s->v)))
            return p->tab[i];
    }
    p->words += (size_t)s->n;
    if (p->n >= MAX_STATES || p->words > MAX_SET_WORDS) return -1;
    if (p->n == p->cap) p->st = xgrow(p->st, (size_t)(p->cap = p->cap * 2 + 16) * sizeof *p->st);
    stateset *t = &p->st[p->n];
    *t = (stateset){xalloc((size_t)s->n * sizeof *s->v), s->n, s->acc};
    if (s->n) memcpy(t->v, s->v, (size_t)s->n * sizeof *s->v);
    return p->tab[i] = p->n++;
}

static void find_dead(dfa *d) {
    d->dead = -1;
    for (int s = 0; s < d->n && d->dead < 0; s++) {
        bool stuck = !d->acc[s];
        for (int c = 0; c < d->ncls && stuck; c++) stuck = d->trans[s * d->ncls + c] == s;
        if (stuck) d->dead = s;
    }
}

bool dfa_build(const nfa *a, kind k, dfa *d) {
    memset(d, 0, sizeof *d);
    d->k = k;
    uint8_t rep[256];
    d->ncls = byte_classes(a, d->cls, rep);

    walker w;
    walker_init(&w, a, k);
    stateset tmp = {xalloc((size_t)a->n * sizeof(int)), 0, 0};
    pool p = {.tabcap = 4 * 4096};
    p.tab = xalloc((size_t)p.tabcap * sizeof *p.tab);
    for (int i = 0; i < p.tabcap; i++) p.tab[i] = -1;

    stateset fin = {NULL, 0, A_ACCEPT | A_ACCEPT_EOL};
    int match = k == K_SCAN ? intern(&p, &fin) : -1;
    walker_start(&w, false, true, &tmp);
    d->start[0] = intern(&p, &tmp);
    walker_start(&w, true, true, &tmp);
    d->start[1] = intern(&p, &tmp);

    int cap = 0;
    bool ok = true;
    for (int s = 0; s < p.n && ok; s++) { /* p.n grows as states are found */
        if (s == cap) {
            cap = cap * 2 + 64;
            d->trans = xgrow(d->trans, (size_t)cap * (size_t)d->ncls * sizeof *d->trans);
        }
        for (int c = 0; c < d->ncls && ok; c++) {
            int t = s; /* a scan stops on accept, so what follows is moot */
            if (!(k == K_SCAN && p.st[s].acc & A_ACCEPT))
                t = walker_step(&w, &p.st[s], rep[c], true, &tmp) ? match : intern(&p, &tmp);
            if (t < 0) ok = false;
            else d->trans[s * d->ncls + c] = (uint16_t)t;
        }
    }
    d->n = d->raw_states = p.n;
    d->acc = xalloc((size_t)p.n);
    for (int s = 0; s < p.n; s++) {
        d->acc[s] = p.st[s].acc;
        free(p.st[s].v);
    }
    free(p.st);
    free(p.tab);
    free(tmp.v);
    walker_free(&w);
    if (ok) find_dead(d);
    else dfa_free(d);
    return ok;
}

void dfa_free(dfa *d) {
    free(d->trans);
    free(d->acc);
    d->trans = NULL;
    d->acc = NULL;
}

/*
 * Hopcroft's algorithm, O(classes * n log n). Blocks are ranges of `elem`;
 * splitting swaps the affected states to the front of their block's range.
 */
void dfa_minimize(dfa *d) {
    int n = d->n, k = d->ncls, nb = 0;
    size_t N = (size_t)n;
    int *elem = xalloc(N * sizeof(int)), *loc = xalloc(N * sizeof(int));
    int *blk = xalloc(N * sizeof(int)), *beg = xalloc(N * sizeof(int));
    int *end = xalloc(N * sizeof(int)), *hit = xalloc(N * sizeof(int));
    int *work = xalloc(N * sizeof(int)), *touched = xalloc(N * sizeof(int));
    int *snap = xalloc(N * sizeof(int)), nwork = 0;
    bool *queued = xalloc(N * sizeof(bool));

    /* Predecessors of every state for every class, counting-sorted. */
    int *head = xalloc((N * (size_t)k + 1) * sizeof(int)), *pred = xalloc(N * (size_t)k * sizeof(int));
    for (int s = 0; s < n; s++)
        for (int c = 0; c < k; c++) head[d->trans[s * k + c] * k + c + 1]++;
    for (int i = 0; i < n * k; i++) head[i + 1] += head[i];
    int *fill = xalloc(N * (size_t)k * sizeof(int));
    for (int s = 0; s < n; s++)
        for (int c = 0; c < k; c++) {
            int x = d->trans[s * k + c] * k + c;
            pred[head[x] + fill[x]++] = s;
        }
    free(fill);

    /* Initial partition: by acceptance. */
    int pos = 0;
    for (int a = 0; a < 4; a++) {
        int b0 = pos;
        for (int s = 0; s < n; s++)
            if (d->acc[s] == a) { blk[s] = nb; loc[s] = pos; elem[pos++] = s; }
        if (pos == b0) continue;
        beg[nb] = b0;
        end[nb] = pos;
        queued[nb] = true;
        work[nwork++] = nb++;
    }

    while (nwork) {
        int B = work[--nwork];
        queued[B] = false;
        /* B may itself split below; work from a copy of its members. */
        int m = end[B] - beg[B];
        memcpy(snap, elem + beg[B], (size_t)m * sizeof(int));
        for (int c = 0; c < k; c++) {
            int nt = 0;
            for (int i = 0; i < m; i++)
                for (int j = head[snap[i] * k + c]; j < head[snap[i] * k + c + 1]; j++) {
                    int s = pred[j], b = blk[s], to = beg[b] + hit[b];
                    if (hit[b]++ == 0) touched[nt++] = b;
                    int o = elem[to];
                    elem[loc[s]] = o;
                    loc[o] = loc[s];
                    elem[to] = s;
                    loc[s] = to;
                }
            while (nt) {
                int b = touched[--nt], cut = beg[b] + hit[b];
                hit[b] = 0;
                if (cut == end[b]) continue; /* every member moved: no split */
                int fresh = nb++;
                /* The smaller half becomes the new block. If b is not queued,
                 * queueing only that half is what gives the log factor. */
                if (cut - beg[b] <= end[b] - cut) {
                    beg[fresh] = beg[b];
                    end[fresh] = beg[b] = cut;
                } else {
                    beg[fresh] = cut;
                    end[fresh] = end[b];
                    end[b] = cut;
                }
                for (int i = beg[fresh]; i < end[fresh]; i++) blk[elem[i]] = fresh;
                queued[fresh] = true;
                work[nwork++] = fresh;
            }
        }
    }

    uint16_t *trans = xalloc((size_t)nb * (size_t)k * sizeof *trans);
    uint8_t *acc = xalloc((size_t)nb);
    for (int b = 0; b < nb; b++) {
        int s = elem[beg[b]];
        acc[b] = d->acc[s];
        for (int c = 0; c < k; c++) trans[b * k + c] = (uint16_t)blk[d->trans[s * k + c]];
    }
    dfa_free(d);
    d->trans = trans;
    d->acc = acc;
    d->n = nb;
    d->start[0] = blk[d->start[0]];
    d->start[1] = blk[d->start[1]];
    find_dead(d);
    free(elem); free(loc); free(blk); free(beg); free(end); free(hit);
    free(work); free(touched); free(snap); free(queued); free(head); free(pred);
}

const uint8_t *dfa_run(const dfa *d, const uint8_t *p, const uint8_t *end, unsigned at) {
    int s = d->start[at & AT_START];
    const uint8_t *last = NULL;
    for (;;) {
        if (d->acc[s] & A_ACCEPT) {
            last = p;
            if (d->k == K_SCAN) return p;
        }
        if (p == end) return (at & AT_END) && (d->acc[s] & A_ACCEPT_EOL) ? p : last;
        if (s == d->dead) return last;
        s = dfa_next(d, s, d->k == K_REVERSE ? *--p : *p++);
    }
}
