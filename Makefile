#
# MattX - The Modern Single System Image (SSI) Cluster
# 
# Copyright (c) 2026 by Matthias Rechenburg
# All rights reserved.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#
# Commercial licensing options are available upon request.
#

# --- Kernel Module Build Config ---
ccflags-y += -Wno-error=date-time

# One version number for everything: the VERSION file. $(src) is set in the kbuild pass, empty outside of it.
MATTX_VERSION := $(shell sed -n 's/^MattX Version: *//p' $(or $(src),.)/VERSION)
ccflags-y += -DMATTX_VERSION='"$(MATTX_VERSION)"'
# The stub the module starts. Packages install it elsewhere: make MATTX_STUB_PATH=/usr/libexec/mattx/mattx-stub
ifneq ($(MATTX_STUB_PATH),)
ccflags-y += -DMATTX_STUB_PATH='"$(MATTX_STUB_PATH)"'
endif

# 7.0.x: pte_uffd_wp() was renamed to pte_uffd() (backported into Ubuntu 7.0.0-48 while the version stays 7.0):
# probe the headers of the kernel we build against, never guess by version. $(srctree) is the REAL source tree of
# kbuild (Ubuntu splits it from the -generic build dir). Override: make MATTX_PTE_UFFD=new (or old).
MATTX_KREL := $(or $(KERNELRELEASE),$(shell uname -r))
MATTX_KDIR_PROBE := /lib/modules/$(MATTX_KREL)/build
MATTX_UFFD_FILES := $(srctree)/include/asm-generic/pgtable_uffd.h $(srctree)/arch/x86/include/asm/pgtable.h \
                    $(MATTX_KDIR_PROBE)/include/asm-generic/pgtable_uffd.h $(MATTX_KDIR_PROBE)/arch/x86/include/asm/pgtable.h \
                    $(MATTX_KDIR_PROBE)/source/include/asm-generic/pgtable_uffd.h $(MATTX_KDIR_PROBE)/source/arch/x86/include/asm/pgtable.h
MATTX_UFFD_NEW := $(shell grep -sw pte_uffd $(MATTX_UFFD_FILES) 2>/dev/null | head -n 1)
MATTX_UFFD_OLD := $(shell grep -sw pte_uffd_wp $(MATTX_UFFD_FILES) 2>/dev/null | head -n 1)
ifeq ($(MATTX_PTE_UFFD),new)
ccflags-y += -DMATTX_HAVE_PTE_UFFD
else ifeq ($(MATTX_PTE_UFFD),old)
else ifneq ($(MATTX_UFFD_NEW),)
ccflags-y += -DMATTX_HAVE_PTE_UFFD
else ifeq ($(MATTX_UFFD_OLD),)
# neither name found in the headers we can read: kernels 7.x are past the rename
ifeq ($(firstword $(subst ., ,$(MATTX_KREL))),7)
$(info MattX: pte_uffd/pte_uffd_wp not found in the kernel headers, assuming the new name pte_uffd (MATTX_PTE_UFFD=old to override))
ccflags-y += -DMATTX_HAVE_PTE_UFFD
endif
endif
obj-m += mattx.o
mattx-objs := mattx_main.o mattx_comm.o mattx_sched.o mattx_migr.o mattx_proc.o mattx_hooks.o mattx_import.o mattx_guest.o mattx_fileio.o mattx_gpoll.o mattx_epmove.o mattx_efdmove.o mattx_sockmove.o

# Build for another kernel than the running one: make KVER=<release> [KDIR=<build dir>] module
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
PWD := $(shell pwd)

# --- User-Space Build Config ---
CFLAGS_USER := -fPIE -pie -Wall -O2 $(shell pkg-config --cflags libnl-3.0 libnl-genl-3.0)
LDFLAGS_USER := $(shell pkg-config --libs libnl-3.0 libnl-genl-3.0)

TEST_TOOLS := migtest migtest2 migtest3 migtest4 servertestpoll servertestselect dfsatest epolltest threadtest \
    threadtest2 threadtest_nofork dsmtest dsmstresstest dsmstresstest-debug dsmimagetest dsmimagetest-v1 \
    dsmreadwritetest pipestorm mmaptest preadtest rebindtest recvflagstest thrsocktest pollwormhole epollmove \
    dupmove efdmove sockmove shmdtmove shmctlmove identmove cwdmove contmove namemove optmove ctlmove limmove \
    prctlmove fstatfsmove protmove libmove dirmove statmove pathmove shmmove shmnsmove restartmove capmove \
    abortmove

all: module daemon stub $(TEST_TOOLS)

tools: $(TEST_TOOLS)

module:
	$(MAKE) -C $(KDIR) M=$(PWD) modules
	# mattxfs
	cd mattxfs && $(MAKE) && cd -

daemon: sbin/mattx_discd.c
	gcc $(CFLAGS_USER) -o sbin/mattx-discd sbin/mattx_discd.c $(LDFLAGS_USER) -lpthread

stub: bin/mattx_stub.c
	gcc $(CFLAGS_USER) -o bin/mattx-stub bin/mattx_stub.c $(LDFLAGS_USER)

migtest: bin/migtest.c
	gcc -o bin/migtest bin/migtest.c

migtest2: bin/migtest2.c
	gcc -o bin/migtest2 bin/migtest2.c

migtest3: bin/migtest3.c
	gcc -o bin/migtest3 bin/migtest3.c

migtest4: bin/migtest4.c
	gcc -o bin/migtest4 bin/migtest4.c

servertestpoll: bin/servertestpoll.c
	gcc -o bin/servertestpoll bin/servertestpoll.c

servertestselect: bin/servertestselect.c
	gcc -o bin/servertestselect bin/servertestselect.c

dfsatest: bin/dfsatest.c
	gcc -o bin/dfsatest bin/dfsatest.c

epollmove: bin/epollmove.c
	gcc -O2 -Wall -Wextra -o bin/epollmove bin/epollmove.c

dupmove: bin/dupmove.c
	gcc -O2 -Wall -Wextra -o bin/dupmove bin/dupmove.c

optmove: bin/optmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/optmove bin/optmove.c

ctlmove: bin/ctlmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/ctlmove bin/ctlmove.c

limmove: bin/limmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/limmove bin/limmove.c

prctlmove: bin/prctlmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/prctlmove bin/prctlmove.c

fstatfsmove: bin/fstatfsmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/fstatfsmove bin/fstatfsmove.c

protmove: bin/protmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/protmove bin/protmove.c

libmove: bin/libmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/libmove bin/libmove.c -ldl

dirmove: bin/dirmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/dirmove bin/dirmove.c

statmove: bin/statmove.c
	gcc -O2 -Wall -Wextra -o bin/statmove bin/statmove.c

pathmove: bin/pathmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/pathmove bin/pathmove.c

shmmove: bin/shmmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/shmmove bin/shmmove.c

capmove: bin/capmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/capmove bin/capmove.c

abortmove: bin/abortmove.c
	gcc -O2 -Wall -Wextra -o bin/abortmove bin/abortmove.c

restartmove: bin/restartmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/restartmove bin/restartmove.c

shmnsmove: bin/shmnsmove.c
	gcc -O2 -Wall -Wextra -o bin/shmnsmove bin/shmnsmove.c

namemove: bin/namemove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/namemove bin/namemove.c

contmove: bin/contmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/contmove bin/contmove.c

cwdmove: bin/cwdmove.c
	gcc -O2 -Wall -Wextra -pthread -o bin/cwdmove bin/cwdmove.c

identmove: bin/identmove.c
	gcc -O2 -Wall -Wextra -o bin/identmove bin/identmove.c

sockmove: bin/sockmove.c
	gcc -O2 -Wall -Wextra -o bin/sockmove bin/sockmove.c -lpthread

shmctlmove: bin/shmctlmove.c
	gcc -O2 -Wall -Wextra -o bin/shmctlmove bin/shmctlmove.c

shmdtmove: bin/shmdtmove.c
	gcc -O2 -Wall -Wextra -o bin/shmdtmove bin/shmdtmove.c

efdmove: bin/efdmove.c
	gcc -O2 -Wall -Wextra -o bin/efdmove bin/efdmove.c -lpthread

pollwormhole: bin/pollwormhole.c
	gcc -O2 -Wall -Wextra -o bin/pollwormhole bin/pollwormhole.c

epolltest: bin/epolltest.c
	gcc -o bin/epolltest bin/epolltest.c

threadtest: bin/threadtest.c
	gcc -o bin/threadtest bin/threadtest.c -lpthread -lgcc_s

threadtest2: bin/threadtest2.c
	gcc -o bin/threadtest2 bin/threadtest2.c -lpthread -lgcc_s

threadtest_nofork: bin/threadtest_nofork.c
	gcc -o bin/threadtest_nofork bin/threadtest_nofork.c -lpthread -lgcc_s

dsmtest: bin/dsmtest.c
	gcc -o bin/dsmtest bin/dsmtest.c

dsmstresstest: bin/dsmstresstest.c
	gcc -o bin/dsmstresstest bin/dsmstresstest.c

dsmstresstest-debug: bin/dsmstresstest-debug.c
	gcc -g -o bin/dsmstresstest-debug bin/dsmstresstest-debug.c

dsmimagetest: bin/dsmimagetest.c
	gcc -o bin/dsmimagetest bin/dsmimagetest.c

dsmreadwritetest: bin/dsmreadwritetest.c
	gcc -Wall -O2 -o bin/dsmreadwritetest bin/dsmreadwritetest.c

dsmimagetest-v1: bin/dsmimagetest-v1.c
	gcc -o bin/dsmimagetest-v1 bin/dsmimagetest-v1.c

pipestorm: bin/pipestorm.c
	gcc -O2 -pthread -o bin/pipestorm bin/pipestorm.c

mmaptest: bin/mmaptest.c
	gcc -O2 -Wall -pthread -o bin/mmaptest bin/mmaptest.c

preadtest: bin/preadtest.c
	gcc -O2 -Wall -pthread -o bin/preadtest bin/preadtest.c

rebindtest: bin/rebindtest.c
	gcc -O2 -Wall -pthread -o bin/rebindtest bin/rebindtest.c

recvflagstest: bin/recvflagstest.c
	gcc -O2 -Wall -o bin/recvflagstest bin/recvflagstest.c

thrsocktest: bin/thrsocktest.c
	gcc -O2 -Wall -pthread -o bin/thrsocktest bin/thrsocktest.c


module-clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	$(MAKE) -C $(KDIR) M=$(PWD)/mattxfs clean
	rm -f mattxfs/Module.symvers

clean:
	rm -rf build dist
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f bin/migtest bin/migtest2 bin/migtest3 bin/migtest4 bin/servertestpoll bin/servertestselect bin/mattx-stub sbin/mattx-discd bin/dfsatest bin/epolltest bin/threadtest bin/threadtest2 bin/threadtest_nofork bin/dsmtest bin/dsmstresstest bin/dsmstresstest-debug bin/dsmimagetest bin/dsmreadwritetest bin/dsmimagetest-v1 bin/pipestorm bin/mmaptest bin/preadtest bin/rebindtest bin/recvflagstest bin/thrsocktest bin/pollwormhole bin/epollmove bin/dupmove bin/efdmove bin/sockmove bin/shmdtmove bin/shmctlmove bin/identmove bin/cwdmove bin/contmove bin/namemove bin/optmove bin/ctlmove bin/limmove bin/prctlmove bin/fstatfsmove bin/protmove bin/libmove bin/dirmove bin/statmove bin/pathmove bin/shmmove bin/shmnsmove bin/restartmove bin/capmove bin/abortmove
	rm -f mattxfs/Module.symvers

# --- Staged install for the packages (distribution paths, never /usr/local; no sudo) ---
DESTDIR ?=
BINDIR ?= /usr/bin
SBINDIR ?= /usr/sbin
LIBEXECDIR ?= /usr/libexec
UNITDIR ?= /usr/lib/systemd/system
SYSCONFDIR ?= /etc
MATTX_LIBEXEC = $(LIBEXECDIR)/mattx
# the DKMS version carries the package release, so that an upgrade never removes what it has just added
PKGREL ?= 1
DKMS_SRC = /usr/src/mattx-$(MATTX_VERSION)-$(PKGREL)
DKMS_FILES = Makefile VERSION LICENSE mattxfs/Makefile mattxfs/mattxfs.c $(wildcard *.c *.h)

install-files: daemon stub
	install -D -m 755 bin/mattx-stub $(DESTDIR)$(MATTX_LIBEXEC)/mattx-stub
	install -D -m 755 sbin/mattx-discd $(DESTDIR)$(SBINDIR)/mattx-discd
	install -D -m 755 bin/mattx-admin $(DESTDIR)$(BINDIR)/mattx-admin
	install -D -m 644 etc/mattx.conf $(DESTDIR)$(SYSCONFDIR)/mattx.conf
	install -D -m 755 init/mattx $(DESTDIR)$(MATTX_LIBEXEC)/mattx-service
	sed -i -e 's|^MATTX_MOD_DIR=.*|MATTX_MOD_DIR=""|' \
	    -e 's|^MATTX_DAEMON_PATH=.*|MATTX_DAEMON_PATH="$(SBINDIR)/mattx-discd"|' \
	    -e 's|^MATTX_CONF_PATH=.*|MATTX_CONF_PATH="$(SYSCONFDIR)/mattx.conf"|' $(DESTDIR)$(MATTX_LIBEXEC)/mattx-service
	install -D -m 644 init/mattx.service $(DESTDIR)$(UNITDIR)/mattx.service
	sed -i -e 's|/usr/local/etc/init.d/mattx |$(MATTX_LIBEXEC)/mattx-service |' $(DESTDIR)$(UNITDIR)/mattx.service

install-tests: $(TEST_TOOLS)
	install -d $(DESTDIR)$(MATTX_LIBEXEC)/tests
	install -m 755 $(addprefix bin/,$(TEST_TOOLS)) $(DESTDIR)$(MATTX_LIBEXEC)/tests/

install-dkms:
	for f in $(DKMS_FILES); do install -D -m 644 $$f $(DESTDIR)$(DKMS_SRC)/$$f || exit 1; done
	sed -e 's|@VERSION@|$(MATTX_VERSION)-$(PKGREL)|' -e 's|@STUB@|$(MATTX_LIBEXEC)/mattx-stub|' \
	    packaging/dkms.conf.in > $(DESTDIR)$(DKMS_SRC)/dkms.conf
	chmod 644 $(DESTDIR)$(DKMS_SRC)/dkms.conf

# --- Packages: the results are in dist/ ---
deb:
	packaging/build-deb.sh $(MATTX_VERSION) $(PKGREL)

rpm:
	packaging/build-rpm.sh $(MATTX_VERSION) $(PKGREL)

install:
	sudo rm -f /usr/local/bin/migtest
	sudo rm -f /usr/local/bin/migtest2
	sudo rm -f /usr/local/bin/migtest3
	sudo rm -f /usr/local/bin/migtest4
	sudo rm -f /usr/local/bin/servertestpoll
	sudo rm -f /usr/local/bin/servertestselect
	sudo rm -f /usr/local/bin/mattx-stub
	sudo rm -f /usr/local/bin/threadtest
	sudo rm -f /usr/local/bin/threadtest2
	sudo rm -f /usr/local/bin/threadtest_nofork
	sudo rm -f /usr/local/sbin/mattx-discd
	sudo rm -f /usr/local/bin/mattx-admin
	sudo rm -f /usr/local/bin/dfsatest
	sudo rm -f /usr/local/bin/dsmtest
	sudo rm -f /usr/local/bin/dsmstresstest
	sudo rm -f /usr/local/bin/dsmstresstest-debug
	sudo rm -f /usr/local/bin/dsmimagetest
	sudo rm -f /usr/local/bin/dsmimagetest-v1
	sudo rm -f /usr/local/bin/dsmreadwritetest
	sudo rm -f /usr/local/bin/pipestorm
	sudo rm -f /usr/local/bin/mmaptest
	sudo rm -f /usr/local/bin/preadtest
	sudo rm -f /usr/local/bin/rebindtest
	sudo rm -f /usr/local/bin/recvflagstest
	sudo rm -f /usr/local/bin/thrsocktest
	sudo rm -f /usr/local/bin/pollwormhole
	sudo rm -f /usr/local/bin/epollmove
	sudo rm -f /usr/local/bin/dupmove
	sudo rm -f /usr/local/bin/efdmove
	sudo rm -f /usr/local/bin/sockmove
	sudo rm -f /usr/local/bin/identmove
	sudo rm -f /usr/local/bin/cwdmove
	sudo rm -f /usr/local/bin/contmove
	sudo rm -f /usr/local/bin/namemove
	sudo rm -f /usr/local/bin/optmove
	sudo rm -f /usr/local/bin/ctlmove
	sudo rm -f /usr/local/bin/limmove
	sudo rm -f /usr/local/bin/prctlmove
	sudo rm -f /usr/local/bin/fstatfsmove
	sudo rm -f /usr/local/bin/protmove
	sudo rm -f /usr/local/bin/libmove
	sudo rm -f /usr/local/bin/dirmove
	sudo rm -f /usr/local/bin/statmove
	sudo rm -f /usr/local/bin/pathmove
	sudo rm -f /usr/local/bin/shmmove
	sudo rm -f /usr/local/bin/shmnsmove
	sudo rm -f /usr/local/bin/restartmove
	sudo rm -f /usr/local/bin/capmove
	sudo rm -f /usr/local/bin/abortmove
	sudo rm -f /usr/local/bin/shmdtmove
	sudo rm -f /usr/local/bin/shmctlmove
	sudo rm -f /etc/mattx.conf
	sudo rm -f /etc/systemd/system/mattx.service
	sudo cp -f bin/migtest /usr/local/bin/migtest
	sudo cp -f bin/migtest2 /usr/local/bin/migtest2
	sudo cp -f bin/migtest3 /usr/local/bin/migtest3
	sudo cp -f bin/servertestpoll /usr/local/bin/servertestpoll
	sudo cp -f bin/servertestselect /usr/local/bin/servertestselect
	sudo cp -f bin/dfsatest /usr/local/bin/dfsatest
	sudo cp -f bin/dsmtest /usr/local/bin/dsmtest
	sudo cp -f bin/dsmstresstest /usr/local/bin/dsmstresstest
	sudo cp -f bin/dsmstresstest-debug /usr/local/bin/dsmstresstest-debug
	sudo cp -f bin/dsmimagetest /usr/local/bin/dsmimagetest
	sudo cp -f bin/dsmimagetest-v1 /usr/local/bin/dsmimagetest-v1
	sudo cp -f bin/dsmreadwritetest /usr/local/bin/dsmreadwritetest
	sudo cp -f bin/pipestorm /usr/local/bin/pipestorm
	sudo cp -f bin/mmaptest /usr/local/bin/mmaptest
	sudo cp -f bin/preadtest /usr/local/bin/preadtest
	sudo cp -f bin/rebindtest /usr/local/bin/rebindtest
	sudo cp -f bin/recvflagstest /usr/local/bin/recvflagstest
	sudo cp -f bin/thrsocktest /usr/local/bin/thrsocktest
	sudo cp -f bin/pollwormhole /usr/local/bin/pollwormhole
	sudo cp -f bin/epollmove /usr/local/bin/epollmove
	sudo cp -f bin/dupmove /usr/local/bin/dupmove
	sudo cp -f bin/efdmove /usr/local/bin/efdmove
	sudo cp -f bin/sockmove /usr/local/bin/sockmove
	sudo cp -f bin/identmove /usr/local/bin/identmove
	sudo cp -f bin/cwdmove /usr/local/bin/cwdmove
	sudo cp -f bin/contmove /usr/local/bin/contmove
	sudo cp -f bin/namemove /usr/local/bin/namemove
	sudo cp -f bin/optmove /usr/local/bin/optmove
	sudo cp -f bin/ctlmove /usr/local/bin/ctlmove
	sudo cp -f bin/limmove /usr/local/bin/limmove
	sudo cp -f bin/prctlmove /usr/local/bin/prctlmove
	sudo cp -f bin/fstatfsmove /usr/local/bin/fstatfsmove
	sudo cp -f bin/protmove /usr/local/bin/protmove
	sudo cp -f bin/libmove /usr/local/bin/libmove
	sudo cp -f bin/dirmove /usr/local/bin/dirmove
	sudo cp -f bin/statmove /usr/local/bin/statmove
	sudo cp -f bin/pathmove /usr/local/bin/pathmove
	sudo cp -f bin/shmmove /usr/local/bin/shmmove
	sudo cp -f bin/shmnsmove /usr/local/bin/shmnsmove
	sudo cp -f bin/restartmove /usr/local/bin/restartmove
	sudo cp -f bin/capmove /usr/local/bin/capmove
	sudo cp -f bin/abortmove /usr/local/bin/abortmove
	sudo cp -f bin/shmdtmove /usr/local/bin/shmdtmove
	sudo cp -f bin/shmctlmove /usr/local/bin/shmctlmove
	sudo cp -f bin/epolltest /usr/local/bin/epolltest
	sudo cp -f bin/threadtest /usr/local/bin/threadtest
	sudo cp -f bin/threadtest2 /usr/local/bin/threadtest2
	sudo cp -f bin/threadtest_nofork /usr/local/bin/threadtest_nofork
	sudo cp -f bin/mattx-stub /usr/local/bin/mattx-stub
	sudo cp -f sbin/mattx-discd /usr/local/sbin/mattx-discd
	sudo cp -f bin/mattx-admin /usr/local/bin/mattx-admin
	sudo chmod +x scripts/*
	sudo chmod +x /usr/local/bin/mattx-admin
	sudo cp -f etc/mattx.conf /etc/mattx.conf
	sudo chmod 644 /etc/mattx.conf
	sudo cp -f init/mattx.service /etc/systemd/system/mattx.service
	sudo mkdir -p /usr/local/etc/init.d
	sudo cp -f init/mattx /usr/local/etc/init.d/mattx
	sudo chmod +x /usr/local/etc/init.d/mattx

	# install the kernel modules
	sudo mkdir -p /usr/local/lib/modules/$(KVER)
	sudo cp -f mattx.ko /usr/local/lib/modules/$(KVER)/mattx.ko
	sudo cp -f mattxfs/mattxfs.ko /usr/local/lib/modules/$(KVER)/mattxfs.ko

	sudo systemctl enable mattx

	echo "NOTICE: MattX installation complete."
	echo "Please configure /etc/mattx.conf before starting MattX."




uninstall:
	sudo systemctl disable mattx
	sudo rm -f /usr/local/bin/migtest
	sudo rm -f /usr/local/bin/migtest2
	sudo rm -f /usr/local/bin/migtest3
	sudo rm -f /usr/local/bin/migtest4
	sudo rm -f /usr/local/bin/servertestpoll
	sudo rm -f /usr/local/bin/servertestselect
	sudo rm -f /usr/local/bin/dfsatest
	sudo rm -f /usr/local/bin/epolltest
	sudo rm -f /usr/local/bin/threadtest
	sudo rm -f /usr/local/bin/threadtest2
	sudo rm -f /usr/local/bin/threadtest_nofork
	sudo rm -f /usr/local/bin/dsmstresstest
	sudo rm -f /usr/local/bin/dsmstresstest-debug
	sudo rm -f /usr/local/bin/dsmtest
	sudo rm -f /usr/local/bin/dsmimagetest
	sudo rm -f /usr/local/bin/dsmimagetest-v1
	sudo rm -f /usr/local/bin/dsmreadwritetest
	sudo rm -f /usr/local/bin/pipestorm
	sudo rm -f /usr/local/bin/mmaptest
	sudo rm -f /usr/local/bin/preadtest
	sudo rm -f /usr/local/bin/rebindtest
	sudo rm -f /usr/local/bin/recvflagstest
	sudo rm -f /usr/local/bin/thrsocktest
	sudo rm -f /usr/local/bin/pollwormhole
	sudo rm -f /usr/local/bin/epollmove
	sudo rm -f /usr/local/bin/dupmove
	sudo rm -f /usr/local/bin/efdmove
	sudo rm -f /usr/local/bin/sockmove
	sudo rm -f /usr/local/bin/identmove
	sudo rm -f /usr/local/bin/cwdmove
	sudo rm -f /usr/local/bin/contmove
	sudo rm -f /usr/local/bin/namemove
	sudo rm -f /usr/local/bin/optmove
	sudo rm -f /usr/local/bin/ctlmove
	sudo rm -f /usr/local/bin/limmove
	sudo rm -f /usr/local/bin/prctlmove
	sudo rm -f /usr/local/bin/fstatfsmove
	sudo rm -f /usr/local/bin/protmove
	sudo rm -f /usr/local/bin/libmove
	sudo rm -f /usr/local/bin/dirmove
	sudo rm -f /usr/local/bin/statmove
	sudo rm -f /usr/local/bin/pathmove
	sudo rm -f /usr/local/bin/shmmove
	sudo rm -f /usr/local/bin/shmnsmove
	sudo rm -f /usr/local/bin/restartmove
	sudo rm -f /usr/local/bin/capmove
	sudo rm -f /usr/local/bin/abortmove
	sudo rm -f /usr/local/bin/shmdtmove
	sudo rm -f /usr/local/bin/shmctlmove
	sudo rm -f /usr/local/bin/mattx-stub
	sudo rm -f /usr/local/sbin/mattx-discd
	sudo rm -f /usr/local/bin/mattx-admin
	sudo rm -f /etc/mattx.conf
	sudo rm -f /etc/systemd/system/mattx.service
	sudo rm -f /usr/local/etc/init.d/mattx
	sudo rm -f /usr/local/lib/modules/$(KVER)/mattx.ko
	sudo rm -f /usr/local/lib/modules/$(KVER)/mattxfs.ko
	