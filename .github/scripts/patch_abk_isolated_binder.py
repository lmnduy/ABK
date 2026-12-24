#!/usr/bin/env python3
"""ABK: keep the isolated-worker -> target-app call chain for system APIs.

Isolated/app-zygote workers have UID 90000-99999.  HMA's per-target
PackageManager/ActivityManager/Settings hooks live in system_server and are
keyed by the target app's normal UID, so a worker that queries a system API is
not seen as the app it belongs to.  This patch translates only the Binder
sender identity that system_server observes: sender_euid is the target app's
UID and sender_pid is the target app's main-process PID.  The worker's own
UID/GID/PID, /proc entries and SELinux domain are not changed, so
Process.isIsolated() and isolated-service binding keep working.

Scope:
  * the transaction must be delivered to system_server (uid 1000, comm
    "system_server");
  * the sender must be an isolated worker of an explicitly configured HMA
    target (mode-5 table), never a KSU-allowlisted/root app;
  * transactions to the app's own Binder services, keystore2 or any other
    process keep the worker's real uid/pid.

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
    + "#include <linux/pid.h> /* ABK " + MARKER + " */\n"
    + "#endif\n"
)

SENDER_PID_OLD = (
    "\t\t\ttrd->sender_pid =\n"
    "\t\t\t\ttask_tgid_nr_ns(sender,\n"
    "\t\t\t\t\t\ttask_active_pid_ns(current));\n"
)
SENDER_PID_NEW = (
    SENDER_PID_OLD
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "\t\t\t{\n"
    + "\t\t\t\tuid_t abk_real = __kuid_val(task_uid(sender));\n"
    + "\t\t\t\tif (abk_real >= 90000 && abk_real <= 99999 &&\n"
    + "\t\t\t\t    proc->tsk &&\n"
    + "\t\t\t\t    __kuid_val(task_uid(proc->tsk)) == 1000 &&\n"
    + "\t\t\t\t    !strcmp(proc->tsk->group_leader->comm, \"system_server\")) {\n"
    + "\t\t\t\t\tuid_t abk_target = __kuid_val(t->sender_euid);\n"
    + "\t\t\t\t\tpid_t abk_target_pid = 0;\n"
    + "\t\t\t\t\tif (susfs_abk_isolated_binder_target_ok(abk_target))\n"
    + "\t\t\t\t\t\tabk_target_pid = susfs_abk_target_main_pid(abk_target);\n"
    + "\t\t\t\t\tif (abk_target_pid > 0)\n"
    + "\t\t\t\t\t\ttrd->sender_pid = abk_target_pid;\n"
    + "\t\t\t\t}\n"
    + "\t\t\t}\n"
    + "#endif\n"
)

SENDER_OLD = "\tt->sender_euid = task_euid(proc->tsk);\n"
SENDER_NEW = (
    "\t/* ABK " + MARKER + ": translate the isolated-worker -> target-app call\n"
    "\t * chain only for transactions that are being delivered to system_server.\n"
    "\t * The worker keeps its real uid/gid/pid and SELinux domain; this keeps\n"
    "\t * Process.isIsolated() and isolated-service binding intact, and avoids\n"
    "\t * changing Binder calls to the app's own services or to keystore2.\n"
    "\t */\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t{\n"
    "\t\tuid_t abk_real = __kuid_val(task_uid(proc->tsk));\n"
    "\t\tuid_t abk_sender = task_euid(proc->tsk).val;\n"
    "\t\tif (abk_real >= 10000 && abk_real < 20000)\n"
    "\t\t\tsusfs_abk_note_target_main(abk_real, proc->pid);\n"
    "\t\tif (!reply && abk_real >= 90000 && abk_real <= 99999 &&\n"
    "\t\t    target_proc->tsk &&\n"
    "\t\t    __kuid_val(task_uid(target_proc->tsk)) == 1000 &&\n"
    "\t\t    !strcmp(target_proc->tsk->group_leader->comm, \"system_server\")) {\n"
    "\t\t\tuid_t abk_target = susfs_abk_effective_caller_uid(abk_sender);\n"
    "\t\t\tif (abk_target != abk_sender &&\n"
    "\t\t\t    susfs_abk_isolated_binder_target_ok(abk_target) &&\n"
    "\t\t\t    susfs_abk_target_main_pid(abk_target) > 0)\n"
    "\t\t\t\tt->sender_euid = KUIDT_INIT(abk_target);\n"
    "\t\t\telse\n"
    "\t\t\t\tt->sender_euid = task_euid(proc->tsk);\n"
    "\t\t} else {\n"
    "\t\t\tt->sender_euid = task_euid(proc->tsk);\n"
    "\t\t}\n"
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
    if text.count(SENDER_PID_OLD) != 1:
        die("sender_pid assignment matched %d times (expected 1) in %s"
            % (text.count(SENDER_PID_OLD), path))

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(SENDER_OLD, SENDER_NEW, 1)
    text = text.replace(SENDER_PID_OLD, SENDER_PID_NEW, 1)

    if text.count(MARKER) < 2:
        die("verification failed: marker missing in %s" % path)
    for token in (
        "susfs_abk_effective_caller_uid",
        "susfs_abk_note_target_main",
        "susfs_abk_target_main_pid",
        "susfs_abk_isolated_binder_target_ok",
        "system_server",
    ):
        if token not in text:
            die("verification failed: %s missing in %s" % (token, path))

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)

    print("[patch] " + SRC_REL + " (isolated-worker Binder callers map to their "
          "target app only when the receiver is system_server; other Binder "
          "targets and the worker's own identity stay real)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
