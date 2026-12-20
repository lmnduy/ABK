#!/usr/bin/env python3
"""ABK: split /proc/<pid>/io accounting for ordinary apps (ABK_IO_SPLIT).

Usage:
    patch_abk_io_split.py <kernel_root>

Motivation
----------
春秋 Native check-Eros 4.6.8 compares /proc/self/io syscr/syscw of a minimal
normal app process with a minimal isolated process.  LSPosed/Zygisk runs its
lspd handshake/scope query while the child is still in zygote specialization;
the isolated process skips it.  The counters are per task and monotonic, so the
normal process shows extra read/write syscall counts.

We keep the real task_io_accounting counters in each task untouched.  The
otherwise-unused signal_struct::ioac is repurposed as a process-wide baseline:
when a child changes from a non-app uid to an app uid (the Android zygote
setresuid step), the current main-thread counters are snapshotted there.
/proc/<pid>/io for ordinary app readers subtracts that baseline, so their view
starts at app specialization - the same point as an isolated process.
Root/system/allowlisted readers skip the subtraction and see the complete
per-thread counters.

Deliberately no task_struct field is added: GKI vendor modules are built against
the stock task_struct layout, and shifting fields after task->ioac breaks early
boot on this device.  signal_struct::ioac is an existing field and was only
read (never incremented) by stock do_io_accounting().

Touched: include/linux/task_io_accounting_ops.h,
         kernel/cred.c, fs/proc/base.c.
"""
import os
import sys

MARKER = "ABK_IO_SPLIT"

REL = {
    "ioops": os.path.join("include", "linux", "task_io_accounting_ops.h"),
    "cred": os.path.join("kernel", "cred.c"),
    "base": os.path.join("fs", "proc", "base.c"),
}

IOOPS_SUB = (
    "\n/* ABK " + MARKER + ": ordinary-app view = real counters - pre-specialization baseline. */\n"
    "static inline void abk_task_io_accounting_sub(struct task_io_accounting *dst,\n"
    "\t\t\t\t\t      const struct task_io_accounting *src)\n"
    "{\n"
    "#ifdef CONFIG_TASK_XACCT\n"
    "\tdst->rchar -= src->rchar;\n"
    "\tdst->wchar -= src->wchar;\n"
    "\tdst->syscr -= src->syscr;\n"
    "\tdst->syscw -= src->syscw;\n"
    "\tdst->syscfs -= src->syscfs;\n"
    "#endif\n"
    "#ifdef CONFIG_TASK_IO_ACCOUNTING\n"
    "\tdst->read_bytes -= src->read_bytes;\n"
    "\tdst->write_bytes -= src->write_bytes;\n"
    "\tdst->cancelled_write_bytes -= src->cancelled_write_bytes;\n"
    "#endif\n"
    "}\n"
)

CRED_CALL = (
    "\n#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)\n"
    "\t/* ABK " + MARKER + ": signal_struct::ioac is free in stock kernels; use it as\n"
    "\t * the pre-specialization baseline for ordinary apps.  No task_struct field is\n"
    "\t * added, so GKI vendor-module ABI stays intact.\n"
    "\t */\n"
    "\tif (old->euid.val < 10000 && new->euid.val >= 10000 && task->signal)\n"
    "\t\ttask->signal->ioac = task->ioac;\n"
    "#endif\n"
)

BASE_HELPER = (
    "\n/* ABK " + MARKER + ": only ordinary app readers see the filtered counters. */\n"
    "#if IS_ENABLED(CONFIG_KSU)\n"
    "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
    "#endif\n"
    "static bool abk_io_full_view(void)\n"
    "{\n"
    "\tuid_t uid = current_uid().val;\n"
    "\n"
    "\tif (uid < 10000)\n"
    "\t\treturn true;\n"
    "#if IS_ENABLED(CONFIG_KSU)\n"
    "\tif (__ksu_is_allow_uid_for_current(uid))\n"
    "\t\treturn true;\n"
    "#endif\n"
    "\treturn false;\n"
    "}\n"
)


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def save(path, text):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def die(msg):
    print("[ABK] " + msg, file=sys.stderr)
    raise SystemExit(1)


def base_of(root):
    for candidate in (os.path.join(root, "common"), root):
        if os.path.isdir(os.path.join(candidate, "fs", "proc")):
            return candidate
    die("cannot find kernel common tree under " + root)


def patch_ioops(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    for anchor in (
        "static inline void task_io_accounting_add(struct task_io_accounting *dst,\n"
        "\t\t\t\t\t       struct task_io_accounting *src)\n",
        "static inline void task_io_accounting_add(struct task_io_accounting *dst,\n"
        "\t\t\t\t\t\tstruct task_io_accounting *src)\n",
    ):
        if text.count(anchor) == 1:
            break
    else:
        die("task_io_accounting_ops.h add anchor not found")
    text = text.replace(anchor, IOOPS_SUB + "\n" + anchor, 1)
    save(path, text)
    return "patch"


def patch_cred(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    helper_anchor = "\t/* release the old obj and subj refs both */\n"
    if text.count(helper_anchor) != 1:
        die("cred.c commit_creds release anchor not found")
    text = text.replace(helper_anchor, CRED_CALL + "\n" + helper_anchor, 1)
    save(path, text)
    return "patch"


def patch_base(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    if "#include <linux/cred.h>\n" not in text:
        head_anchor = "#include <linux/capability.h>\n"
        if text.count(head_anchor) != 1:
            die("proc/base.c capability include anchor not found")
        text = text.replace(
            head_anchor,
            "#include <linux/cred.h> /* ABK " + MARKER + " */\n" + head_anchor,
            1,
        )
    helper_anchor = "#ifdef CONFIG_TASK_IO_ACCOUNTING\nstatic int do_io_accounting("
    if text.count(helper_anchor) != 1:
        die("proc/base.c do_io_accounting anchor not found")
    text = text.replace(
        helper_anchor,
        "#ifdef CONFIG_TASK_IO_ACCOUNTING\n" + BASE_HELPER + "\nstatic int do_io_accounting(",
        1,
    )
    old_head = (
        "\tstruct task_io_accounting acct = task->ioac;\n"
        "\tunsigned long flags;\n"
        "\tint result;\n"
    )
    new_head = (
        "\tstruct task_io_accounting acct = task->ioac;\n"
        "\tstruct task_io_accounting base;\n"
        "\tbool filtered = !abk_io_full_view();\n"
        "\tunsigned long flags;\n"
        "\tint result;\n"
    )
    if text.count(old_head) != 1:
        die("proc/base.c acct header anchor not found")
    text = text.replace(old_head, new_head, 1)
    old_lock = (
        "\tif (whole && lock_task_sighand(task, &flags)) {\n"
        "\t\tstruct task_struct *t = task;\n"
        "\n"
        "\t\ttask_io_accounting_add(&acct, &task->signal->ioac);\n"
        "\t\twhile_each_thread(task, t)\n"
        "\t\t\ttask_io_accounting_add(&acct, &t->ioac);\n"
        "\n"
        "\t\tunlock_task_sighand(task, &flags);\n"
        "\t}\n"
    )
    new_lock = (
        "\tif (whole && lock_task_sighand(task, &flags)) {\n"
        "\t\tstruct task_struct *t = task;\n"
        "\n"
        "\t\twhile_each_thread(task, t)\n"
        "\t\t\ttask_io_accounting_add(&acct, &t->ioac);\n"
        "\n"
        "\t\tunlock_task_sighand(task, &flags);\n"
        "\t}\n"
        "\t/* ABK " + MARKER + ": ordinary apps see counters since app-uid entry. */\n"
        "\tif (filtered && task->signal &&\n"
        "\t    (whole || task == task->group_leader)) {\n"
        "\t\ttask_io_accounting_init(&base);\n"
        "\t\ttask_io_accounting_add(&base, &task->signal->ioac);\n"
        "\t\tabk_task_io_accounting_sub(&acct, &base);\n"
        "\t}\n"
    )
    if text.count(old_lock) != 1:
        die("proc/base.c whole aggregation anchor not found")
    text = text.replace(old_lock, new_lock, 1)
    save(path, text)
    return "patch"


def main():
    if len(sys.argv) != 2:
        die("usage: patch_abk_io_split.py <kernel_root>")
    base = base_of(sys.argv[1])
    print("[ABK] kernel tree: " + base)
    print("[ABK] " + patch_ioops(os.path.join(base, REL["ioops"])) + ": " + REL["ioops"])
    print("[ABK] " + patch_cred(os.path.join(base, REL["cred"])) + ": " + REL["cred"])
    print("[ABK] " + patch_base(os.path.join(base, REL["base"])) + ": " + REL["base"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
