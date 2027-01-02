# MattX RPM packages (Alma Linux and other RHEL based systems); built by "make rpm"
%global dkmsver %{version}-%{release_nr}
%global debug_package %{nil}

Name:           mattx
Version:        %{mattx_version}
Release:        %{release_nr}%{?dist}
Summary:        Single System Image cluster (MattX)
License:        GPL-2.0-or-later
URL:            https://github.com/brainmatt/mattx
Source0:        mattx-%{version}.tar.gz
ExclusiveArch:  x86_64
BuildRequires:  gcc, make, pkgconf-pkg-config, libnl3-devel, systemd-rpm-macros
Requires:       mattx-dkms = %{version}-%{release}, kmod, procps-ng
%{?systemd_requires}

%description
Service, discovery daemon, admin tool and configuration of MattX, a cluster
that migrates running processes between Linux machines.

%package dkms
Summary:        Kernel modules of MattX (DKMS source)
BuildArch:      noarch
# dkms comes from EPEL
Requires:       dkms, gcc, make, kernel-devel

%description dkms
Source of the mattx and mattxfs kernel modules. DKMS builds them for each
supported kernel that is installed (6.12 and 7.0).

%package tests
Summary:        Test tools for a MattX cluster
Requires:       mattx = %{version}-%{release}

%description tests
The programs used to test a MattX cluster, in %{_libexecdir}/mattx/tests.

%prep
%autosetup

%build
make daemon stub tools

%install
%global dirs DESTDIR=%{buildroot} BINDIR=%{_bindir} SBINDIR=%{_sbindir} LIBEXECDIR=%{_libexecdir} UNITDIR=%{_unitdir} SYSCONFDIR=%{_sysconfdir} PKGREL=%{release_nr}
make install-files %{dirs}
make install-tests %{dirs}
make install-dkms %{dirs}

%files
%license LICENSE
%config(noreplace) %{_sysconfdir}/mattx.conf
%{_bindir}/mattx-admin
%{_sbindir}/mattx-discd
%dir %{_libexecdir}/mattx
%{_libexecdir}/mattx/mattx-stub
%{_libexecdir}/mattx/mattx-service
%{_unitdir}/mattx.service

%files dkms
/usr/src/mattx-%{dkmsver}

%files tests
%{_libexecdir}/mattx/tests

# installing starts nothing (no preset enables mattx) and an upgrade does not restart: guests may be running
%post
%systemd_post mattx.service
if [ -e %{_sysconfdir}/systemd/system/mattx.service ]; then
    echo "MattX: WARNING: %{_sysconfdir}/systemd/system/mattx.service (from 'make install') hides the packaged service."
fi

%preun
%systemd_preun mattx.service

%postun
%systemd_postun mattx.service

%post dkms
dkms add -m mattx -v %{dkmsver} -q || :
# without headers for the running kernel this fails; DKMS builds later, when they are installed
dkms build -m mattx -v %{dkmsver} -q || :
dkms install -m mattx -v %{dkmsver} -q || :

%preun dkms
dkms remove -m mattx -v %{dkmsver} --all -q || :
