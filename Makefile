# oc-sso-wrap -- OpenConnect launcher for AnyConnect SAML SSO VPNs
#
# Build:   make SERVER=vpn.example.edu GROUP=MY_SSO_GROUP SERVERCERT=pin-sha256:...
#          (all three optional; without SERVER you must pass -s at run time)
# Install: sudo make install   (to /usr/local/bin)
# Remove:  sudo make uninstall

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin

BIN  = oc-sso-wrap
SRC  = oc-sso-wrap.c

# Site-specific defaults, baked into the binary at build time so they never
# have to be committed. Leave empty to require them on the command line.
SERVER     ?=
GROUP      ?=
SERVERCERT ?=
DEFS = -DDEFAULT_SERVER='"$(SERVER)"' -DDEFAULT_GROUP='"$(GROUP)"' \
       -DDEFAULT_SERVERCERT='"$(SERVERCERT)"'

.PHONY: all clean install uninstall FORCE

all: $(BIN)

$(BIN): $(SRC) FORCE
	$(CC) $(CFLAGS) $(DEFS) -o $@ $(SRC)

# Always rebuild so a changed SERVER/GROUP/SERVERCERT takes effect.
FORCE:

install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/$(BIN)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BIN)

clean:
	rm -f $(BIN)
