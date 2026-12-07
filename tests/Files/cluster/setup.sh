#!/bin/sh
# Copy the shared scan-ng cluster harness into the current btest work dir.
#
#   bash $TRACES/../Files/cluster/setup.sh
#
# Provides (in cwd): cluster-layout.zeek + zeromq-test-bootstrap.zeek (from the
# Zeek dist), common.zeek / manager.zeek / node.zeek, run.sh and split.sh.
# The test itself supplies two START-FILEs:
#   cluster-test.zeek  -- loaded on every node after the package (redefs etc.)
#   check.sh           -- run by the manager from manager/ every 0.2 s; it must
#                         create ./DONE once the expected output has landed.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
cp "$FILES/zeromq/cluster-layout-no-logger.zeek" cluster-layout.zeek
cp "$FILES/zeromq/test-bootstrap.zeek" zeromq-test-bootstrap.zeek
cp "$HERE/common.zeek" "$HERE/manager.zeek" "$HERE/node.zeek" "$HERE/run.sh" "$HERE/split.sh" .
chmod +x run.sh split.sh check.sh
