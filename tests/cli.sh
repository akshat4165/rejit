#!/bin/sh
# End-to-end checks of rjgrep, comparing with the system grep -E.
set -eu
G=$1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
awk 'BEGIN { srand(7); for (i = 0; i < 4000; i++) {
    n = int(rand() * 9); s = ""
    for (j = 0; j < n; j++) s = s substr("foo bar err=42 Error x9 -- 10.0.0.1 ", 1 + int(rand() * 34), 5)
    print s } printf "last line, no newline err=7" }' > "$T/in"

for pat in 'err=[0-9]+' '^foo' 'x9$' '^$' '(foo|bar).*(Err|err)' '[0-9]+\.[0-9]+' 'zzz' 'o{2} ?b'; do
    for opt in '' -c -n -v -i -vn; do
        LC_ALL=C grep -E $opt "$pat" "$T/in" > "$T/want" || true
        "$G" $opt "$pat" "$T/in" > "$T/got" || true
        cmp -s "$T/want" "$T/got" || { echo "rjgrep $opt '$pat' differs from grep"; exit 1; }
    done
done
[ "$(printf 'a1b22\nx\n' | "$G" -o '[0-9]+')" = "$(printf '1\n22')" ]
[ "$(printf '' | "$G" -c '^$' || true)" = 0 ]
if "$G" nomatch "$T/in" > /dev/null; then echo "exit status should be 1"; exit 1; fi
if "$G" '(' "$T/in" 2> /dev/null; then echo "bad pattern accepted"; exit 1; fi
echo "  command line agrees with grep -E"
