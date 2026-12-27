#!/bin/sh
# Build the dashboard and copy it to where embed.go picks it up.
#   build-ui.sh          build with npm, then copy
#   build-ui.sh --copy   copy an existing dashboard/dist
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ui=$here/../../dashboard

if [ "${1:-}" != "--copy" ]; then
    (cd "$ui" && npm ci && npm run build)
fi
if [ ! -f "$ui/dist/index.html" ]; then
    echo "build-ui.sh: $ui/dist/index.html not found; build the dashboard first" >&2
    exit 1
fi
rm -rf "$here/dist"
cp -R "$ui/dist" "$here/dist"
