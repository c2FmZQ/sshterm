#!/bin/bash -e
# This script updates the screenshots of the README, in images/, with the
# current code. It runs the app in headless Chrome, in docker containers, like
# tests/run-headless-tests.sh. With --no-build, it uses the docroot that was
# already built.

cd $(dirname $0)/..

export CGO_ENABLED=0

if [[ "$1" != "--no-build" ]]; then
  ./build.sh
fi
(cd go && go test -tags docker -c -o ../testserver ./internal/testserver/)

docker build -f tests/Dockerfile -t sshterm-testserver .
rm -f testserver

export SCREENSHOTS_UID=$(id -u)
export SCREENSHOTS_GID=$(id -g)
export SCREENSHOTS_DIR="$(pwd)/images"

RES=0
docker compose -f tests/docker-compose-screenshots.yaml up \
  --abort-on-container-exit \
  --exit-code-from=devtest || RES=$?
docker compose -f tests/docker-compose-screenshots.yaml rm -f

if [[ $RES != 0 ]]; then
  echo FAIL
  exit 1
fi
echo "Updated: images/sshterm.png images/sshterm-gui.png"
