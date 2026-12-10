# rejit

[![ci](https://github.com/akshat4165/rejit/actions/workflows/ci.yml/badge.svg)](https://github.com/akshat4165/rejit/actions/workflows/ci.yml)

A regular expression engine in C11 that compiles each pattern to native ARM64 or x86-64 machine code. The assembler, the automata and the SIMD scanning are all written from scratch with no dependencies.

- **Fast.** 1.4 to 42 GB/s on the benchmark below, 4 to 120 times its own table-driven engine.
- **No catastrophic backtracking.** Matching a line is linear for every pattern, so a hostile regex cannot hang your program.
- **Always works.** Patterns too large for native code fall back to a table, then to direct simulation, with identical results.
- **Verified.** Three engines are fuzzed against an independent reference on 72,000 random inputs per run.

![Searching a 400,000 line log](docs/grep.png)

## Where it fits

| Use case | Why this design suits it |
|---|---|
| **Log search and incident response** | One pattern over gigabytes of text is exactly where compile-once, run-native pays off. The scanner processes the whole buffer without splitting it into lines first. |
| **User-supplied patterns**: search boxes, alert rules, filters | Backtracking engines can be frozen by a pattern like `(a+)+$` (a ReDoS attack). Here the worst case is bounded. |
| **Intrusion detection and content filtering** | Predictable per-byte cost matters more than features such as backreferences. |
| **Learning how JIT compilers work** | A complete pipeline from text to machine code in about 1,300 lines. |

## Quick start

```sh
make                                       # needs only a C compiler
build/rjgrep -n 'status=5[0-9]{2}' access.log
build/rjgrep -io 'error: [a-z ]+' app.log  # ignore case, print only matches
make disasm PATTERN='ab+c'                 # look at the generated code
```

As a library, link `build/librejit.a` and include [`rejit.h`](include/rejit.h):

```c
#include "rejit.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    const char *pat = "[0-9]{1,3}(\\.[0-9]{1,3}){3}";
    const char *text = "refused 10.0.4.17, retrying 10.0.4.18";
    rx_error err;
    rx *re = rx_compile(pat, strlen(pat), 0, &err);
    if (!re) return fprintf(stderr, "%s at %zu\n", err.msg, err.pos), 1;

    size_t from = 0, s, e;
    while (rx_find(re, text, strlen(text), from, &s, &e)) {
        printf("%.*s\n", (int)(e - s), text + s);
        from = e;
    }
    rx_free(re);
    return 0;
}
```

A compiled pattern is immutable and can be shared between threads.

## How it works

```mermaid
flowchart LR
    P[Pattern] --> A[Syntax tree]
    A --> N[Thompson NFA]
    N --> D[DFA<br/>subset construction]
    D --> H[Hopcroft<br/>minimisation]
    H --> J[Native code<br/>ARM64 / x86-64]
    N -. too many states .-> S[NFA simulation]
    H -. too big, or other CPU .-> T[Table lookup]
```

Each DFA state becomes a block of code, so the program counter *is* the current state. This is the start of the real output for `ERR(OR)?`:

![Disassembly of generated code](docs/asm.png)

Addresses `10` to `44` are the SIMD loop. While searching, almost every byte leaves the start state unchanged; only `E` (`0x45`) matters. The code compares 16 bytes at once and jumps straight to the first `E`.

| File | Responsibility |
|---|---|
| [`parse.c`](src/parse.c) | Pattern text to syntax tree |
| [`nfa.c`](src/nfa.c) | Thompson construction and simulation |
| [`dfa.c`](src/dfa.c) | Byte classes, subset construction, Hopcroft minimisation, table engine |
| [`jit.c`](src/jit.c) | Two small macro assemblers and one shared code generator |
| [`regex.c`](src/regex.c) | Engine selection and the search drivers |

Some decisions worth reading the code for:

- **Finding where a match starts.** A forward DFA only knows where matches end. Running the *mirrored* pattern backwards marks every start in a single pass, and a forward run from the leftmost one finds the longest end.
- **Never writable and executable together.** Generated code is written, then sealed, using `MAP_JIT` on Apple silicon and `mprotect` elsewhere.
- **Bounded compilation.** `(((){999}){999}){999}` describes nothing but could take a billion steps to compile. The builder has a work budget as well as a size limit.

## Testing

![Test suite output](docs/tests.png)

- **Differential fuzzing.** Random patterns run through all three engines and a reference matcher written directly from the mathematical definition. All must agree on every match position.
- **Guard pages.** Fuzzed text is placed right against unmapped memory, so generated code that reads one byte too far crashes the test.
- **Real tool comparison.** `rjgrep` output is compared with the system's `grep -E` across eight patterns and six option sets.
- CI covers x86-64 Linux (gcc and clang) and ARM64 macOS, plus AddressSanitizer, UndefinedBehaviorSanitizer and ThreadSanitizer.

## Performance

![Benchmark output](docs/bench.png)

Counting matching lines in a 64 MB synthetic log, one run of `make bench` on an Apple M2 laptop. `regexec` is the macOS C library, called once per line. The two slow engines (`nfa` and `regexec`) are measured on a 2 MB sample. Speed depends on how often the SIMD loop is interrupted: `zebra` never matches and rarely sees a `z`, while `10\.1...` stops at nearly every digit 1.

## Supported syntax

`.` `[a-z]` `[^x]` `[[:alpha:]]` `\d \w \s` (and `\D \W \S`) `\xHH` `*` `+` `?` `{m,n}` `|` `( )` `(?: )` `^` `$`, with POSIX leftmost-longest semantics.

Not supported, and rejected with an error: backreferences and lookaround (they cannot be matched in linear time this way), non-greedy repeats, and capture groups (parentheses only group). Matching works on bytes, so `.` matches one byte of a multi-byte UTF-8 character.

Printing every match on a line (`-o`) restarts the search after each one, so a very long line with many matches costs more than linear time.

Terminal images on this page are rendered from captured output of real runs.

## License

[MIT](LICENSE)
