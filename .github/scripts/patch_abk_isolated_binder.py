#!/usr/bin/env python3
"""ABK: keep the isolated-worker call chain visible to system APIs.

Isolated/app-zygote workers have UID 90000-99999.  HMA's per-target
PackageManager/ActivityManager/Settings hooks are keyed by the target app's
normal UID, so a worker that queries a system API is not seen as the app it
belongs to.  ABK's kernel already maps those worker UIDs back to the target
for SUSFS per-target file/UID policy (patch_abk_isolated_target.py).  This
patch applies the same mapping to Binder's sender_euid, which is what
system_server's Binder.getCallingUid() observes.  Thus the system API and the
worker's own file view use the same target-app identity.

Only sender_euid is translated, and only when the sender is an isolated worker
with a mode-5 target-package mapping.  Ordinary apps, system/root callers and
system_server's own transactions keep their original UID.

Usage:
    patch_abk_isolated_binder.py <kernel_root>
"""
import os
import sys

MARKER = "ABK_ISOLATED_BINDER"
SRC_REL = os.path.join("drivers", "android", "binder.c")

INCLUDE_ANCHOR = "#include <linux/sched/mm.h>\n"
INCLUDE_ADD = (
    INCLUDE_ANCHOR
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "#include <linux/susfs.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/uidgid.h> /* ABK " + MARKER + " */\n"
    + "#endif\n"
)

SENDER_OLD = "\tt->sender_euid = task_euid(proc->tsk);\n"
SENDER_NEW = (
    "\t/* ABK " + MARKER + ": preserve the isolated worker -> target-app call chain\n"
    "\t * for system APIs.  Binder.getCallingUid() in system_server is sourced from\n"
    "\t * this field, so HMA's per-target system-service hooks see the same UID as\n"
    "\t * the worker's own per-target file view.  Only mapped isolated workers are\n"
    "\t * changed; other callers keep their real credentials.\n"
    "\t */\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t{\n"
    "\t\tuid_t abk_sender = task_euid(proc->tsk).val;\n"
    "\t\tabk_sender = susfs_abk_effective_caller_uid(abk_sender);\n"
    "\t\tt->sender_euid = KUIDT_INIT(abk_sender);\n"
    "\t}\n"
    "#else\n"
    "\tt->sender_euid = task_euid(proc->tsk);\n"
    "#endif\n"
)


def die(msg):
    sys.stderr.write("::error::" + msg + "\n")
    sys.exit(2)


def resolve(root):
    for base in (os.path.join(root, "common"), root):
        path = os.path.join(base, SRC_REL)
        if os.path.isfile(path):
            return path
    die("expected file not found: " + SRC_REL + " (looked in <root>/common and <root>)")


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_isolated_binder.py <kernel_root>\n")
        return 2

    path = resolve(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER in text:
        print("[skip] " + SRC_REL + " (already patched)")
        return 0

    if text.count(INCLUDE_ANCHOR) != 1:
        die("include anchor matched %d times (expected 1) in %s"
            % (text.count(INCLUDE_ANCHOR), path))
    if text.count(SENDER_OLD) != 1:
        die("sender_euid assignment matched %d times (expected 1) in %s"
            % (text.count(SENDER_OLD), path))

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(SENDER_OLD, SENDER_NEW, 1)

    if text.count(MARKER) < 2:
        die("verification failed: marker missing in %s" % path)
    if "susfs_abk_effective_caller_uid" not in text:
        die("verification failed: effective caller lookup missing in %s" % path)

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)

    print("[patch] " + SRC_REL + " (isolated-worker Binder sender UID follows "
          "the target-app identity for system APIs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
