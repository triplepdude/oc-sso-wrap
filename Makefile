# oc-sso-wrap -- OpenConnect launcher for vpn.example.edu
#
# Build:   make
# Install: sudo make install   (to /usr/local/bin)
# Remove:  sudo make uninstall

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin

BIN  = oc-sso-wrap
SRC  = oc-sso-wrap.c

.PHONY: all clean install uninstall

all: $(BIN)

$(BIN): $(SRC)
	$(CC) $(CFLAGS) -o $@ $<

install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/$(BIN)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BIN)

clean:
	rm -f $(BIN)
