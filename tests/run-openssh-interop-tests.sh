#!/bin/bash -e
#
# This script runs the interoperability tests with a real OpenSSH release. It
# downloads and builds OpenSSH in ./cache, once per version. Nothing is
# installed.
#
# It needs a C compiler, make, and the OpenSSL headers (libssl-dev).
#
# Usage: ./tests/run-openssh-interop-tests.sh [go test flags]
#
# Set OPENSSH_DIR to use another OpenSSH build directory.

# To update OpenSSH, change both. The SHA256 is in the release notes, in base64:
# https://www.openssh.org/releasenotes.html
VERSION=10.7p1
SHA256=FvkQB64LlzC6+qLV8uzwheA+gV0sQoPDJbS/uyDRJGA=

cd "$(dirname "$0")/.."

SKDUMMY=regress/misc/sk-dummy/sk-dummy.so

if [[ -z "${OPENSSH_DIR}" ]]; then
  OPENSSH_DIR="${PWD}/cache/openssh-${VERSION}"
  if [[ ! -e "${OPENSSH_DIR}/.done" ]]; then
    rm -rf "${OPENSSH_DIR}"
    mkdir -p "${OPENSSH_DIR}"
    tarball="${OPENSSH_DIR}.tar.gz"
    echo "Downloading OpenSSH ${VERSION}..."
    curl -fsSL --retry 5 --retry-all-errors -o "${tarball}" \
      "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${VERSION}.tar.gz"
    got="$(openssl dgst -sha256 -binary "${tarball}" | base64)"
    if [[ "${got}" != "${SHA256}" ]]; then
      echo "${tarball} has SHA256 ${got}, want ${SHA256}"
      exit 1
    fi
    tar -xzf "${tarball}" -C "${OPENSSH_DIR}" --strip-components=1
    rm -f "${tarball}"
    echo "Building OpenSSH ${VERSION}..."
    if ! (
      cd "${OPENSSH_DIR}"
      ./configure --without-zlib --with-privsep-path="${OPENSSH_DIR}/empty" &&
      make -j"$(getconf _NPROCESSORS_ONLN)" ssh sshd sshd-session sshd-auth ssh-add ssh-keygen ssh-sk-helper sftp-server "${SKDUMMY}"
    ) > "${OPENSSH_DIR}.log" 2>&1; then
      tail -n 50 "${OPENSSH_DIR}.log"
      echo "The build failed. The full log is in ${OPENSSH_DIR}.log"
      exit 1
    fi
    touch "${OPENSSH_DIR}/.done"
  fi
fi
export OPENSSH_DIR
# The official 10.7p1 release says that it is 10.7p2.
"${OPENSSH_DIR}/ssh" -V

# sshterm-server embeds the docroot, which build.sh creates. These tests don't
# use it, but it can't be empty.
docroot=go/sshterm-server/internal/docroot
if [[ ! -e "${docroot}" ]]; then
  mkdir -p "${docroot}"
  cp docroot/index.html "${docroot}/"
fi

cd go
export GOTOOLCHAIN="go$(cat ../.goversion)"
go vet -tags openssh ./sshterm-server/internal/
go test -tags openssh -count=1 -run '^TestOpenSSH' "$@" ./sshterm-server/internal/
