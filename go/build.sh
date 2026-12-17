#!/bin/bash -e

cd $(dirname $0)

export GOTOOLCHAIN="go$(sed -re 's/\.0-rc\.([0-9]+)$/rc\1/' ../.goversion)"
if [[ -e ../version.sh ]]; then
  source ../version.sh
fi

export CGO_ENABLED=0
GOOS=js GOARCH=wasm go build -ldflags="-extldflags=-s -w -X main.Version=${VERSION:-dev}" -o ../docroot/ssh.wasm .
# The image decoder of the previews, which runs in a Web Worker.
GOOS=js GOARCH=wasm go build -ldflags="-extldflags=-s -w" -o ../docroot/preview.wasm ./preview
# Its memory has a maximum: see preview.MaxMemory.
go run ./internal/wasmlimit ../docroot/preview.wasm
GOOS=js GOARCH=wasm go test -c -o ../docroot/tests.wasm ./internal/tests
cp -f $(go env GOROOT)/lib/wasm/wasm_exec.js ../docroot/

rm -rf sshterm-server/internal/docroot
mkdir -p sshterm-server/internal/docroot
cp -r ../docroot/* sshterm-server/internal/docroot/
rm -rf sshterm-server/internal/docroot/tests.* sshterm-server/internal/docroot/jstest* sshterm-server/internal/docroot/config.json*

go build -trimpath -ldflags="-extldflags=-s -w -X main.Version=${VERSION:-dev}" -o ../sshterm-server ./sshterm-server

