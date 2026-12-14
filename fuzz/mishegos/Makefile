# Builds the Varcha mishegos workers. See README.md.
# MISHEGOS is a mishegos checkout. Only its worker headers are used.
MISHEGOS ?= $(error set MISHEGOS to a mishegos checkout, e.g. make MISHEGOS=/path/to/mishegos)
VARCHA := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
OUT ?= $(VARCHA)/target/mishegos
CARGO_TARGET ?= $(OUT)/cargo
LIB := $(CARGO_TARGET)/release/libvarcha.a
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra
INCLUDES := -I$(VARCHA)/bindings/c/include -I$(MISHEGOS)/src/worker -I$(MISHEGOS)/src/include
# The static library carries the whole engine. Its symbols stay local to
# each worker object.
LINK := $(LIB) -Wl,-z,defs -Wl,--exclude-libs,ALL -lpthread -ldl -lm

.PHONY: all lib clean
all: $(OUT)/varcha.so $(OUT)/varcha-strict.so $(OUT)/workers.spec

# Optimised, with debug assertions and overflow checks as in the fuzzer's
# release profile, so arithmetic faults print a panic on stderr.
lib:
	cd $(VARCHA) && CARGO_TARGET_DIR=$(CARGO_TARGET) \
	  CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
	  CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
	  cargo build --release --locked -p varcha-c

$(LIB): lib

$(OUT)/varcha.so: varcha.c $(LIB) | $(OUT)
	$(CC) $(CFLAGS) -fPIC -shared $(INCLUDES) -o $@ $< $(LINK)

$(OUT)/varcha-strict.so: varcha.c $(LIB) | $(OUT)
	$(CC) $(CFLAGS) -fPIC -shared -DVARCHA_STRICT=1 $(INCLUDES) -o $@ $< $(LINK)

# Every worker of the mishegos checkout followed by the two Varcha workers.
$(OUT)/workers.spec: $(OUT)/varcha.so $(OUT)/varcha-strict.so
	grep -v '^#' $(MISHEGOS)/workers.spec | sed 's|^\./|$(MISHEGOS)/|' > $@
	echo $(OUT)/varcha.so >> $@
	echo $(OUT)/varcha-strict.so >> $@

$(OUT):
	mkdir -p $@

clean:
	rm -f $(OUT)/varcha.so $(OUT)/varcha-strict.so $(OUT)/workers.spec
