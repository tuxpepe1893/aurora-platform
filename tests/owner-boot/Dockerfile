# Fedora supplies QEMU's Arm UEFI variable service and a matching EDK II image.
FROM registry.fedoraproject.org/fedora:45@sha256:074216df519cc535eb1e659be3c9a3f9286f5d178c87bc28f2e366de364261aa
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# Verify the guest RPMs before extracting them. No kernel-install or host modules.
RUN dnf5 -y --repo=fedora --repo=updates --setopt=install_weak_deps=False install \
        systemd-ukify systemd-boot-unsigned sbsigntools openssl python3 cpio findutils \
        qemu-system-aarch64-core qemu-device-uefi-vars edk2-aarch64 python3-virt-firmware dracut \
        dosfstools mtools e2fsprogs veritysetup device-mapper kmod util-linux-core systemd; \
    mkdir -p /guest/usr /tmp/kernels; cd /tmp/kernels; \
    dnf5 --repo=fedora --repo=updates download kernel-core kernel-modules-core; \
    rpmkeys --checksig ./*.rpm; cd /guest/usr; \
    for f in /tmp/kernels/*.rpm; do rpm2cpio "$f" | cpio -idm './lib/modules/*'; done; \
    cd /guest; ln -s usr/lib lib; \
    set -- usr/lib/modules/*; test "$#" = 1; test -s "$1/vmlinuz"; \
    depmod -b /guest "${1##*/}"; rm -rf /tmp/kernels; dnf5 clean all

USER 65534:65534
WORKDIR /src
CMD ["bash", "-euc", "set -- /guest/usr/lib/modules/*; exec python3 -B tests/owner-boot/verify-efi-guest.py --modules-root /guest --release \"${1##*/}\""]
