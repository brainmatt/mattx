# MattX packages (deb / rpm)

## The packages
| Package | Contents |
|---|---|
| `mattx` | service, `mattx-discd`, `mattx-stub`, `mattx-admin`, `/etc/mattx.conf` |
| `mattx-dkms` | source of `mattx.ko` and `mattxfs.ko`, built by DKMS for each supported kernel (6.12, 7.0) |
| `mattx-tests` | the test tools, in `/usr/libexec/mattx/tests` |

All nodes of a cluster must run the same MattX version. Nothing checks this.

## Build
On Debian or Ubuntu:

    sudo apt install debhelper gcc make pkg-config libnl-3-dev libnl-genl-3-dev
    make deb

On Alma Linux:

    sudo dnf install rpm-build gcc make pkgconf-pkg-config libnl3-devel systemd-rpm-macros
    make rpm

The results are in `dist/`. `make deb PKGREL=2` builds a new package release of the same version.

## Install
Debian, Ubuntu:

    sudo apt install linux-headers-$(uname -r)
    sudo apt install ./dist/mattx_*.deb ./dist/mattx-dkms_*.deb      # optional: ./dist/mattx-tests_*.deb

Alma Linux (DKMS comes from EPEL):

    sudo dnf install epel-release
    sudo dnf install kernel-devel-$(uname -r)
    sudo dnf install ./dist/mattx-[0-9]*.x86_64.rpm ./dist/mattx-dkms-*.rpm

Then, on every node:

    dkms status                          # mattx must be "installed" for the running kernel
    sudo vi /etc/mattx.conf              # set INTERFACE
    sudo systemctl enable --now mattx

Installing does not start the service, and an upgrade does not restart it: guests may be running. After an upgrade,
on all nodes: `sudo systemctl restart mattx` (this sends the guests home first).

## Coming from `make install`
Run `make uninstall` in the source tree first. Otherwise `/etc/systemd/system/mattx.service` hides the packaged
service. `make uninstall` removes `/etc/mattx.conf` too, so save your copy.

## Good to know
* A kernel series that is not listed is skipped by DKMS: the kernel update works, MattX is not there on that kernel.
* With Secure Boot the DKMS modules must be signed with an enrolled key (see your distribution's DKMS documentation).

## Check the packages
    scripts/pkgcheck                                                          # contents and paths
    scripts/pkgcheck --kdir /lib/modules/$(uname -r)/build --kver $(uname -r)  # also builds the modules
