CC      ?= cc
CFLAGS  ?= -O2 -g
WARN     = -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wvla
B       ?= build
ALL_CFLAGS = -std=c11 -D_GNU_SOURCE -D_DARWIN_C_SOURCE -Iinclude -Isrc $(WARN) $(CFLAGS) $(SAN) -pthread -MMD -MP
LIB_OBJ = $(patsubst src/%.c,$(B)/%.o,$(wildcard src/*.c))

all: $(B)/librejit.a $(B)/test $(B)/bench $(B)/rjgrep

$(B)/librejit.a: $(LIB_OBJ)
	$(AR) rcs $@ $^
$(B)/%.o: src/%.c | $(B)
	$(CC) $(ALL_CFLAGS) -c $< -o $@
$(B)/%: tests/%.c $(B)/librejit.a
	$(CC) $(ALL_CFLAGS) $< $(B)/librejit.a -o $@
$(B)/%: tools/%.c $(B)/librejit.a
	$(CC) $(ALL_CFLAGS) $< $(B)/librejit.a -o $@
$(B):
	mkdir -p $@

test: all
	$(B)/test
	sh tests/cli.sh $(B)/rjgrep
asan:
	$(MAKE) test B=build-asan CFLAGS="-O1 -g -fno-omit-frame-pointer" SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
tsan:
	$(MAKE) test B=build-tsan CFLAGS="-O1 -g" SAN="-fsanitize=thread"
bench: all
	$(B)/bench
# Show the machine code for a pattern: make disasm PATTERN='ab+c'
PATTERN ?= ERR(OR)?
disasm: $(B)/rjgrep
	@$(B)/rjgrep --info --emit=$(B)/code.bin '$(PATTERN)'
	@echo '.incbin "$(B)/code.bin"' > $(B)/code.s
	@$(CC) -c $(B)/code.s -o $(B)/code.o
	@objdump -d --no-show-raw-insn $(B)/code.o
clean:
	rm -rf build build-*

-include $(wildcard $(B)/*.d)
.PHONY: all test asan tsan bench disasm clean
