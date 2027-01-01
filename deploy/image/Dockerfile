# syntax=docker/dockerfile:1
#
# Container-only ("novm") Incus image built from this repository's source, so
# the resulting incusd carries the openstack-incus patches (shared Ceph pool
# image prefix, zero-copy shared storage migration, cephext driver).
#
# The image is meant to be driven by the OpenStack Nova compute driver over the
# Incus API, so no web UI is included.
#
# Build context must be the repository root:
#   docker build -f deploy/image/Dockerfile .

# Pin the multi-platform index so rebuilding one Incus revision cannot silently
# replace the runtime base. Bump this only as an explicit base-image release.
ARG ALPINE_IMAGE=alpine:3.24@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b

FROM ${ALPINE_IMAGE} AS incus-build

ARG INCUS_REVISION=unknown

RUN apk add --no-cache \
      acl-dev \
      cowsql-dev \
      eudev-dev \
      gcc \
      gettext-dev \
      go \
      libapparmor-dev \
      libcap-dev \
      libuv-dev \
      linux-headers \
      lxc-dev \
      make \
      musl-dev \
      pkgconf \
      raft-dev \
      sqlite-dev

# musl ships gettext as a separate library, hence the explicit -lintl.
ENV CGO_ENABLED=1 \
    GOTOOLCHAIN=auto \
    CGO_LDFLAGS="-lintl" \
    CGO_LDFLAGS_ALLOW="(-Wl,-wrap,pthread_create)|(-Wl,-z,now)"

# libsqlite3 as in the Makefile: cowsql uses the system's SQLite, and incusd crashes on its first
# database write when go-sqlite3 brings along another version.
WORKDIR /build/incus
COPY . .
RUN --mount=type=cache,target=/root/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -tags libsqlite3 -ldflags "-s -w" -o /out/incusd ./cmd/incusd \
    && go build -trimpath -ldflags "-s -w" -o /out/incus ./cmd/incus \
    && printf '%s\n' "${INCUS_REVISION}" > /out/incus-revision

# Build the minimal aa-exec replacement (see aa-exec.c). Incus needs aa-exec to
# unpack images under a restricted AppArmor profile, and Alpine only ships it in
# the heavyweight apparmor-utils package (python3/perl/bash), which this image
# omits. Compiled here to reuse the toolchain already present in this stage.
RUN cc -O2 -Wall -Wextra deploy/image/aa-exec.c -lapparmor -o /out/aa-exec \
    && strip /out/aa-exec

RUN cc -O2 -Wall -Wextra -Werror deploy/image/daemon-parent.c -o /out/daemon-parent \
    && strip /out/daemon-parent

FROM ${ALPINE_IMAGE} AS criu-build

# Includes cgroup/FD restore and ramfs fixes and rejects unrecoverable writable PSI FDs.
ARG CRIU_COMMIT=7e3cde2e2596f2e62af7a76a299487f1634adc0b

RUN apk add --no-cache \
      bash \
      build-base \
      coreutils \
      e2fsprogs \
      elfutils-dev \
      git \
      gnutls-dev \
      iproute2 \
      libaio-dev \
      libbsd-dev \
      libcap-dev \
      libnet-dev \
      libnl3-dev \
      lz4-dev \
      nftables-dev \
      perl \
      pkgconfig \
      protobuf-c-compiler \
      protobuf-c-dev \
      protobuf-dev \
      python3 \
      util-linux-dev \
    && git clone --filter=blob:none https://github.com/fivetime/criu.git /build/criu \
    && git -C /build/criu checkout --detach "${CRIU_COMMIT}" \
    && make -C /build/criu -j"$(nproc)" criu WERROR=0 \
    && /build/criu/criu/criu --version \
    && git -C /build/criu rev-parse HEAD > /build/criu.commit

FROM ${ALPINE_IMAGE} AS lxc-build

ARG LXC_REPOSITORY=https://github.com/lxc/lxc.git
ARG LXC_REF=61d8ba0a959264dc0d281589526c1391f4406366
ARG LXC_RESTORE_PIDFD_PATCH=https://github.com/fivetime/lxc/commit/8eed33fef586a0091eca96ed8a32ed354f17e312.diff
ARG LXC_RESTORE_PIDFD_SHA256=6118975e098c7df94c162a498c453f41c3cbabf21297a257989fa55fff2ee50d

RUN apk add --no-cache \
      build-base \
      dbus-dev \
      git \
      libapparmor-dev \
      libcap-dev \
      libseccomp-dev \
      linux-headers \
      meson \
      openssl-dev \
      samurai \
      util-linux-dev \
    && git clone --filter=blob:none "${LXC_REPOSITORY}" /build/lxc \
    && git -C /build/lxc checkout --detach "${LXC_REF}"

# Reconnect to the seccomp proxy when a process attaches after the daemon was
# replaced. Otherwise "incus exec" times out in a guest that made an
# intercepted system call while the daemon was down.
COPY deploy/image/lxc-attach-seccomp-reconnect.patch /tmp/

RUN wget -q -O /tmp/lxc-restore-pidfd.patch "${LXC_RESTORE_PIDFD_PATCH}" \
    && echo "${LXC_RESTORE_PIDFD_SHA256}  /tmp/lxc-restore-pidfd.patch" | sha256sum -c - \
    && git -C /build/lxc apply /tmp/lxc-restore-pidfd.patch \
    && git -C /build/lxc apply /tmp/lxc-attach-seccomp-reconnect.patch \
    && sha256sum /tmp/lxc-restore-pidfd.patch /tmp/lxc-attach-seccomp-reconnect.patch | cut -d ' ' -f 1 > /build/lxc.patch.sha256 \
    && meson setup /build/lxc/build /build/lxc \
      --prefix=/usr \
      -Dtests=false \
      -Dexamples=false \
      -Dman=false \
      -Dinit-script=openrc \
      -Ddistrosysconfdir=/etc \
      -Dselinux=false \
    && ninja -C /build/lxc/build liblxc.so.1.9.0 \
    && ldd /build/lxc/build/liblxc.so.1.9.0 \
    && ! ldd /build/lxc/build/liblxc.so.1.9.0 | grep -q "not found" \
    && strings /build/lxc/build/liblxc.so.1.9.0 | grep -q "apparmor" \
    && git -C /build/lxc rev-parse HEAD > /build/lxc.commit \
    && printf '%s\n' "${LXC_REF}" > /build/lxc.ref

FROM ${ALPINE_IMAGE} AS lxcfs-build

ARG LXCFS_REPOSITORY=https://github.com/fivetime/lxcfs.git
ARG LXCFS_REF=3de94b58671c70da613ee751b92df676092ef49e

RUN apk add --no-cache \
      build-base \
      fuse3-dev \
      git \
      linux-headers \
      meson \
      pkgconf \
      py3-jinja2 \
      samurai \
    && git clone --filter=blob:none "${LXCFS_REPOSITORY}" /build/lxcfs \
    && git -C /build/lxcfs checkout --detach "${LXCFS_REF}"

# Match Alpine's release build flags.
RUN meson setup /build/lxcfs/build /build/lxcfs \
      --prefix=/usr \
      --buildtype=release \
      -Db_lto=true \
      -Ddocs=false \
      -Dtests=true \
      -Dinit-script=openrc \
    && ninja -C /build/lxcfs/build \
    && DESTDIR=/out meson install -C /build/lxcfs/build \
    && /out/usr/bin/lxcfs --version \
    && git -C /build/lxcfs rev-parse HEAD > /build/lxcfs.commit \
    && printf '%s\n' "${LXCFS_REF}" > /build/lxcfs.ref

FROM ${ALPINE_IMAGE}

ARG ALPINE_IMAGE

# Newest Ceph packaged by Alpine edge. The ceph/rbd CLI is wire-compatible with
# newer clusters (e.g. a Squid 19 client against a Tentacle 20 cluster) and RBD
# mapping is done by the host kernel anyway; bump this once aports ships ceph20.
ARG CEPH_VERSION=19

# Kept minimal for the Nova system-container scenario: container instances
# only, with Ceph RBD plus the user-space tools needed for optional host LVM
# and ZFS root pools. Kernel modules, VGs and zpools remain host-managed.
# No cephfs tooling or apparmor-utils is included. nftables
# is Incus' firewall backend, while CRIU also requires iptables-restore and
# ip6tables-restore to lock a container network during stateful migration.
# CRIU probes legacy restore binaries when restoring some checkpoints, so both
# backends are installed rather than relying on backend-specific symlinks.
# incusd execs apparmor_parser (from apparmor) and aa-exec;
# the latter only ships in apparmor-utils (python3/perl/bash), so a minimal
# libapparmor-based aa-exec is built in the incus-build stage and copied in
# below. incusd also refuses to start without ip, rsync, setfattr, tar (GNU),
# unsquashfs and xz (see cmd/incusd/main_daemon.go), so those must always stay.
# The rbd CLI shells out to a hard-coded /bin/date with GNU syntax ("now")
# during "rbd trash mv", which the exact-identity release path depends on, so
# coreutils is required (its multi-call binary replaces the busybox
# /bin/date link with GNU date; the RUN below asserts the GNU syntax works).
# The incusd runtime libraries are pulled in through their soname (so:...)
# instead of installing the Alpine incus package, whose binaries would only
# get shadowed by the ones built from this repository.
RUN apk add --no-cache \
      acl \
      apparmor \
      apparmor-profiles-abstractions \
      apparmor-profiles-tunables \
      attr \
      btrfs-progs \
      ceph${CEPH_VERSION}-common \
      cgroup-tools \
      coreutils \
      dnsmasq \
      e2fsprogs \
      e2fsprogs-extra \
      eudev \
      fuse3-libs \
      gnutls \
      iproute2 \
      iptables \
      iptables-legacy \
      libbsd \
      libgcc \
      libnet \
      libnl3 \
      losetup \
      lxc-libs \
      lz4-libs \
      lvm2 \
      nftables \
      protobuf-c \
      rsync \
      shadow-subids \
      squashfs-tools \
      tar \
      util-linux-misc \
      xz \
      zfs \
      so:libacl.so.1 \
      so:libapparmor.so.1 \
      so:libcap.so.2 \
      so:libcowsql.so.0 \
      so:libgcc_s.so.1 \
      so:libintl.so.8 \
      so:liblxc.so.1 \
      so:libraft.so.0 \
      so:libsqlite3.so.0 \
      so:libudev.so.1 \
      so:libuv.so.1 \
    && date -d now +%s >/dev/null \
    && printf '%s\n' 'root:1000000:1000000000' > /etc/subuid \
    && printf '%s\n' 'root:1000000:1000000000' > /etc/subgid \
    && mkdir -p /etc/criu /run/lxcfs /var/lib/lxcfs /var/log/incus \
    && printf '%s\n' 'enable-external-masters' > /etc/criu/default.conf

COPY --from=incus-build /out/incusd /usr/sbin/incusd
COPY --from=incus-build /out/incus /usr/bin/incus
COPY --from=incus-build /out/aa-exec /usr/local/bin/aa-exec
COPY --from=incus-build /out/daemon-parent /usr/local/bin/daemon-parent
COPY --from=incus-build /out/incus-revision /usr/share/incus-runtime/incus-revision
COPY --from=criu-build /build/criu/criu/criu /usr/local/sbin/criu
COPY --from=criu-build /build/criu.commit /usr/share/incus-runtime/criu-commit
COPY --from=lxc-build /build/lxc/build/liblxc.so.1.9.0 /usr/lib/liblxc.so.1.9.0
COPY --from=lxc-build /build/lxc.commit /usr/share/incus-runtime/lxc-commit
COPY --from=lxc-build /build/lxc.ref /usr/share/incus-runtime/lxc-ref
COPY --from=lxc-build /build/lxc.patch.sha256 /usr/share/incus-runtime/lxc-patches.sha256
COPY --from=lxcfs-build /out/usr/bin/lxcfs /usr/bin/lxcfs
COPY --from=lxcfs-build /out/usr/lib/lxcfs/liblxcfs.so /usr/lib/lxcfs/liblxcfs.so
COPY --from=lxcfs-build /out/usr/share/lxc/config/common.conf.d/00-lxcfs.conf /usr/share/lxc/config/common.conf.d/00-lxcfs.conf
COPY --from=lxcfs-build /out/usr/share/lxcfs/ /usr/share/lxcfs/
COPY --from=lxcfs-build /build/lxcfs/COPYING /usr/share/licenses/lxcfs/COPYING
COPY --from=lxcfs-build /build/lxcfs/LICENSE.LGPL2.1 /usr/share/licenses/lxcfs/LICENSE.LGPL2.1
COPY --from=lxcfs-build /build/lxcfs.commit /usr/share/incus-runtime/lxcfs-commit
COPY --from=lxcfs-build /build/lxcfs.ref /usr/share/incus-runtime/lxcfs-ref
RUN incus_version="$(incusd --version)" \
    && printf '%s\n' "${incus_version}" | grep -Eq '^7\.[0-9]+(\.[0-9]+)?$' \
    && criu --version \
    && command -v cgcreate \
    && command -v cgexec \
    && command -v nsenter \
    && command -v lvm \
    && command -v btrfs \
    && losetup --help | grep -q -- "--nooverlap" \
    && command -v udevadm \
    && command -v zfs \
    && command -v zpool \
    && tar --help 2>&1 | grep -q -- "--no-unquote" \
    && ! ldd /usr/sbin/incusd | grep -q "not found" \
    && ! ldd /usr/lib/liblxc.so.1.9.0 | grep -q "not found" \
    && ! ldd /usr/bin/lxcfs | grep -q "not found" \
    && ! ldd /usr/lib/lxcfs/liblxcfs.so | grep -q "not found" \
    && strings /usr/lib/liblxc.so.1.9.0 | grep -q "apparmor" \
    && ! ldd /usr/local/sbin/criu | grep -q "not found" \
    && apk list --installed 2>/dev/null | awk '{print $1}' | sort > /usr/share/incus-runtime/apk-packages.txt \
    && packages_sha256="$(sha256sum /usr/share/incus-runtime/apk-packages.txt | awk '{print $1}')" \
    && printf '%s\n' \
      "INCUS_REVISION=$(cat /usr/share/incus-runtime/incus-revision)" \
      "LXC_REF=$(cat /usr/share/incus-runtime/lxc-ref)" \
      "LXC_COMMIT=$(cat /usr/share/incus-runtime/lxc-commit)" \
      "LXCFS_REF=$(cat /usr/share/incus-runtime/lxcfs-ref)" \
      "LXCFS_COMMIT=$(cat /usr/share/incus-runtime/lxcfs-commit)" \
      "CRIU_COMMIT=$(cat /usr/share/incus-runtime/criu-commit)" \
      "ALPINE_IMAGE=${ALPINE_IMAGE}" \
      "ALPINE_RELEASE=$(cat /etc/alpine-release)" \
      "APK_PACKAGES_SHA256=${packages_sha256}" \
      > /usr/share/incus-runtime/components.env

COPY deploy/image/incusd-runtime.apparmor /usr/share/incus-runtime/apparmor/incusd-runtime
COPY deploy/image/incus-start.sh deploy/image/lxcfs-start.sh deploy/image/healthcheck.sh /usr/local/sbin/
RUN sed -i 's/\r$//' /usr/local/sbin/incus-start.sh /usr/local/sbin/lxcfs-start.sh /usr/local/sbin/healthcheck.sh \
    && chmod 0755 /usr/local/sbin/incus-start.sh /usr/local/sbin/lxcfs-start.sh /usr/local/sbin/healthcheck.sh

# SIGTERM is Incus' control-plane reload signal and deliberately leaves LXC
# instances running. Full node maintenance must use `incus admin shutdown`
# before the lxcfs data-plane service is stopped.
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
  CMD ["/usr/local/sbin/healthcheck.sh"]

ENTRYPOINT ["/usr/local/sbin/incus-start.sh"]
