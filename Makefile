# SPDX-License-Identifier: GPL-2.0-or-later
IPSECDIR ?= /usr/lib/ipsec
PLUGIN = libstrongswan-xauth-fortitoken.so
CPPFLAGS += -D_GNU_SOURCE -include $(SWAN)/config.h \
            -isystem $(SWAN)/src/libstrongswan -isystem $(SWAN)/src/libcharon
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wno-unused-parameter
LDLIBS += -L$(IPSECDIR) -lcharon -lstrongswan

$(PLUGIN): fortitoken.c $(SWAN)/config.h Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared $(LDFLAGS) -Wl,-z,defs,-z,relro,-z,now -o $@ $< $(LDLIBS)

test: test.c $(PLUGIN)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -rdynamic -o $@ $< $(LDLIBS)

.PHONY: check clean
check: test
	LD_LIBRARY_PATH=$(IPSECDIR) ./test

clean:
	rm -f $(PLUGIN) test
