#!/usr/bin/env bash
# Full patch chain for per-target UID hiding (SUSFS v2.4.0).
#
#   ./patches/apply-all.sh <susfs_dir> [kernel_root]
#
# <kernel_root> is required for a KERNEL build: it patches kernel/sys.c and the
# KernelSU supercall dispatch.  Omit it for a CLI-only build.
#
# The consolidated abk_susfs_v240.patch carries the ABK SUSFS extension:
#   - per-UID sus_path ABI (SUS_PATH_UID_HLIST / allowed_uid / mode)
#   - CMD_SUSFS_ADD_SUS_PATH_HIDE_FROM 0x55557
#   - CMD_SUSFS_ADD_HIDDEN_UID         0x55558
#   - CMD_SUSFS_ADD_HIDDEN_UID_FROM    0x55559
# Upstream's own CMD_SUSFS_SET_SUS_PATH_UID_FILTER remains 0x55554.
#
# NOTE (Windows): git apply / git checkout rewrite files with CRLF, and every
# patcher anchors on "\n".  This script normalizes line endings first; if you
# run the patchers by hand, run the same sed over the tree before them.
set -euo pipefail

SUSFS=${1:?usage: apply-all.sh <susfs_dir> [kernel_root]}
KERNEL=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)

normalize_tree() {
  find "$1" -type f \( -name '*.c' -o -name '*.h' -o -name '*.patch' -o -name '*.mk' \) \
    -exec sed -i 's/\r$//' {} + 2>/dev/null || true
}

normalize_tree "$SUSFS"
if [ -n "$KERNEL" ]; then
  normalize_tree "$KERNEL/common/kernel" 2>/dev/null || true
  find "$KERNEL" -path '*supercall/dispatch.c' -exec sed -i 's/\r$//' {} + 2>/dev/null || true
fi

echo "[1/2] ABK SUSFS extension patch (v2.4.0: per-UID sus_path, hide_from 0x55557, hidden_uid 0x55558, hidden_uid_from 0x55559)"
git -C "$SUSFS" init -q 2>/dev/null || true
git -C "$SUSFS" apply "$HERE/abk_susfs_v240.patch"

if [ -n "$KERNEL" ]; then
  echo "[2/2] uid oracle hook + dispatch"
  python3 "$HERE/patch_susfs_hidden_uid_oracle.py" "$KERNEL"
  python3 "$HERE/patch_susfs_hidden_uid_from.py" "$SUSFS" "$KERNEL"
else
  echo "[2/2] uid oracle: skipped (CLI-only build)"
fi

echo "patch chain done"
