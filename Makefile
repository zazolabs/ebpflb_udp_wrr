# Copyright (C) 2025 Alexander Atanasov, <alex@zazolabs.com> GPL-2.0

EXEC = ebpflb_udp_wrr
BIN = bin
VERSION := $(shell cat VERSION)
TARBALL = $(EXEC)-$(VERSION).tar.xz
TARFILES =  VERSION README.md src  Makefile libbpf bin LICENSE # lib

prefix ?= /usr/local
exec_prefix ?= ${prefix}
sbindir     ?= ${exec_prefix}/sbin
sysconfdir  ?= ${prefix}/etc
init_script = etc/init.d/gtp-guard.init
conf_file   = etc/gtp-guard/gtp-guard.conf

CC        ?= gcc
LDFLAGS   = -lpthread -lcrypt -ggdb -lm -lz -lresolv -lelf
SUBDIRS   = src # lib
LIBBPF    = libbpf
OBJDIR    = $(LIBBPF)/src

all: $(OBJDIR)/libbpf.a
	@set -e; \
	for i in $(SUBDIRS); do \
	$(MAKE) -C $$i || exit 1; done && \
	mkdir $(BIN) 2> /dev/null || true && cp src/ebpflb_udp_wrr $(BIN)
	@echo "Make complete"

$(OBJDIR)/libbpf.a:
	@$(MAKE) -C $(LIBBPF)/src BUILD_STATIC_ONLY=y NO_PKG_CONFIG=y
	@ln -sf ../include/uapi $(OBJDIR)

strip: $(BIN)/ebpflb_udp_wrr
	strip $(BIN)/ebpflb_udp_wrr

clean:
	@$(MAKE) -C $(LIBBPF)/src clean
	@rm -f $(OBJDIR)/uapi
	@set -e; \
	for i in $(SUBDIRS); do \
	$(MAKE) -C $$i clean; done
	@rm -vf $(BIN)/$(EXEC)
	@echo ""
	@echo "Make complete"

uninstall:
	rm -f $(sbindir)/$(EXEC)

install:
	install -d $(sbindir)
	install -m 700 $(BIN)/$(EXEC) $(sbindir)/$(EXEC)-$(VERSION)
	ln -sf $(sbindir)/$(EXEC)-$(VERSION) $(sbindir)/$(EXEC)

tarball: clean
	@mkdir $(EXEC)-$(VERSION)
	@cp -a $(TARFILES) $(EXEC)-$(VERSION)
	@tar -cJf $(TARBALL) $(EXEC)-$(VERSION)
	@rm -rf $(EXEC)-$(VERSION)
	@echo $(TARBALL)
