CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -fPIE
LDFLAGS ?= -pie
LIBS     = -lpam
DESTDIR ?=
LIBEXEC ?= /usr/libexec

OUT = gnome-mobile-pam-helper

all: $(OUT)

$(OUT): src/gnome-mobile-pam-helper.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LIBS)

# Installed setuid root so PAM can read the shadow database.
install: $(OUT)
	install -d $(DESTDIR)$(LIBEXEC)
	install -m 4755 -o root -g root $(OUT) $(DESTDIR)$(LIBEXEC)/$(OUT)

clean:
	rm -f $(OUT)
