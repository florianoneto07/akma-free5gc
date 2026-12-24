#!/usr/bin/env bash
# Build the AF, the Ua* client and the revocation service of the CA of the
# certificate of the AF.
#
# Usage: af/scripts/build-af.sh
#   Output: af/build/bin/af, af/build/bin/uaclient and af/build/bin/crl
#   (static binaries). crl is free5gc/crl, the service of the operator CA too;
#   here, with af/config/crlcfg.yaml, the one of the CA of make-test-ca.sh.
#   Prepares the patched free5gc/openapi first when it is missing or older
#   than its patches: the AF uses its Naanf_AKMA client and sbitls.
#
#   With the wolfSSL library of af/scripts/build-wolfssl.sh, af and uaclient
#   have the PSK profiles (psk-tls13, psk-tls12, psk-dtls13, psk-dtls12) and,
#   linked with wolfSSL, are licensed under the GNU General Public License
#   v3.0. Without it, or with AF_WOLFSSL=no, they have the other profiles
#   only.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/.." && pwd)"
lib="$here/build/wolfssl/install/lib/libwolfssl.a"

command -v go >/dev/null || { echo "go not found in PATH" >&2; exit 1; }

if [ ! -f "$repo/free5gc/build/openapi/aanf/AKMA/client.go" ] ||
    ! grep -q '^func NewCrlCheckerWith(' "$repo/free5gc/build/openapi/sbitls/crl.go" 2>/dev/null; then
    "$repo/free5gc/scripts/prepare-openapi.sh"
fi

mkdir -p "$here/build/bin"
cd "$here"
if [ -f "$lib" ] && [ "${AF_WOLFSSL:-yes}" != no ]; then
    # The Go build cache does not see the library: its hash, compiled into
    # af/wolftls, makes a new library rebuild that package and link the
    # binaries again.
    export CGO_ENABLED=1 CGO_CFLAGS="-O2 -g -DWOLFTLS_LIB=0x$(sha256sum "$lib" | cut -c1-16)ULL"
    flags=(-tags 'wolfssl netgo osusergo' -ldflags '-linkmode external -extldflags -static')
    with="with wolfSSL (PSK profiles; GPLv3 binaries)"
else
    export CGO_ENABLED=0
    flags=()
    with="without wolfSSL (no PSK profiles)"
fi
go build -trimpath "${flags[@]}" -o "$here/build/bin/af" ./af/cmd/af
go build -trimpath "${flags[@]}" -o "$here/build/bin/uaclient" ./ue/uaclient/cmd/uaclient
(cd "$repo/free5gc/crl" && CGO_ENABLED=0 go build -trimpath -o "$here/build/bin/crl" .)
echo "built $here/build/bin/af and $here/build/bin/uaclient $with, and $here/build/bin/crl"
