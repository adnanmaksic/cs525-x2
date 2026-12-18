# tlscheck - CS 425 X2
#
# make          build tlscheck
# make clean    remove it
#
# On a Mac, Homebrew's OpenSSL is not on the default search path, so point
# the compiler at $(brew --prefix openssl@3). Anywhere else the system
# headers (libssl-dev / openssl-devel) are used. Override with
# make OPENSSL_PREFIX=/some/where.

CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra
LDLIBS  = -lssl -lcrypto

ifeq ($(shell uname -s),Darwin)
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null)
endif
ifneq ($(OPENSSL_PREFIX),)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS  += -L$(OPENSSL_PREFIX)/lib
endif

all: tlscheck

tlscheck: tlscheck.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

# Local tests only: they never contact the X2 measurement targets.
tests/unit: tests/unit.c tlscheck.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

test: tlscheck tests/unit
	bash tests/run-tests.sh

clean:
	rm -f tlscheck tests/unit

.PHONY: all clean test
