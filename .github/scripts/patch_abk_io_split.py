#!/usr/bin/env python3
"""ABK: split /proc/<pid>/io accounting for ordinary apps (ABK_IO_SPLIT).

Usage:
    patch_abk_io_split.py <kernel_root>

Motivation
----------
春秋 Native check-Eros 4.6.8 compares /proc/self/io syscr/syscw of a minimal
normal app process with a minimal isolated process.  LSPosed runs its lspd
handshake/scope query while the child is still in zygote specialization; the
isolated process skips it.  The counters are per task and monotonic, so the
normal process shows extra read/write syscall counts.

We keep the real task_io_accounting counters untouched (root, system daemons,
lspd and KernelSU-allowlisted apps still read the complete values) and add a
per-task baseline snapshot.  When a child changes from a non-app uid to an app
uid (the Android zygote setresuid step), its current counters are recorded.
/proc/<pid>/io then subtracts that baseline for ordinary app readers, so their
view starts at app specialization - the same point as an isolated process.
Root/system/allowlisted readers skip the subtraction.

The baseline is taken on the app-uid transition, which covers Zygisk/LSPosed's
pre-specialization handshake.  It is deliberately not a blind zeroing: the
syscalls the app makes after specialization are still counted, and root views
remain byte-for-byte the original counters.

Touched: include/linux/sched.h, include/linux/task_io_accounting_ops.h,
         kernel/cred.c, kernel/fork.c, fs/proc/base.c.
"""
import os
import sys

MARKER = "ABK_IO_SPLIT"

REL = {
    "sched": os.path.join("include", "linux", "sched.h"),
    "ioops": os.path.join("include", "linux", "task_io_accounting_ops.h"),
    "cred": os.path.join("kernel", "cred.c"),
    "fork": os.path.join("kernel", "fork.c"),
    "base": os.path.join("fs", "proc", "base.c"),
}

TASK_FIELDS = (
    "\n/* ABK " + MARKER + ": per-task snapshot at the app-uid transition. */\n"
    "#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)\n"
    "\tstruct task_io_accounting\tabk_io_base;\n"
    "\tbool\t\t\t\tabk_io_base_set;\n"
    "#endif\n"
)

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

CRED_HELPER = (
    "\n/* ABK " + MARKER + ": snapshot the counters when an app-uid child is born. */\n"
    "#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)\n"
    "static void abk_io_capture_baseline(struct task_struct *task)\n"
    "{\n"
    "\tstruct task_struct *t;\n"
    "\n"
    "\trcu_read_lock();\n"
    "\tfor_each_thread(task, t) {\n"
    "\t\tif (!t->abk_io_base_set) {\n"
    "\t\t\tt->abk_io_base = t->ioac;\n"
    "\t\t\tt->abk_io_base_set = true;\n"
    "\t\t}\n"
    "\t}\n"
    "\trcu_read_unlock();\n"
    "}\n"
    "#endif\n"
)

CRED_CALL = (
    "\n#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)\n"
    "\t/* ABK " + MARKER + ": hide pre-specialization module/zygote counters from\n"
    "\t * ordinary apps; full-view readers add the baseline back via do_io_accounting().\n"
    "\t */\n"
    "\tif (old->euid.val < 10000 && new->euid.val >= 10000)\n"
    "\t\tabk_io_capture_baseline(task);\n"
    "#endif\n"
)

FORK_INIT = (
    "\n#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)\n"
    "\t/* ABK " + MARKER + ": a new task starts with a zero baseline. */\n"
    "\tmemset(&p->abk_io_base, 0, sizeof(p->abk_io_base));\n"
    "\tp->abk_io_base_set = false;\n"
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


def patch_sched(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    anchor = "\tstruct task_io_accounting\tioac;\n"
    if text.count(anchor) != 1:
        die("sched.h task ioac anchor matched %d times" % text.count(anchor))
    text = text.replace(anchor, anchor + TASK_FIELDS, 1)
    save(path, text)
    return "patch"


def patch_ioops(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    anchor = "static inline void task_io_accounting_add(struct task_io_accounting *dst,\n" \
             "\t\t\t\t\t       struct task_io_accounting *src)\n"
    if text.count(anchor) != 1:
        anchor = "static inline void task_io_accounting_add(struct task_io_accounting *dst,\n" \
                 "\t\t\t\t\t\tstruct task_io_accounting *src)\n"
    if text.count(anchor) != 1:
        die("task_io_accounting_ops.h add anchor not found")
    text = text.replace(anchor, IOOPS_SUB + "\n" + anchor, 1)
    save(path, text)
    return "patch"


def patch_cred(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    inc_anchor = "#include <linux/uidgid.h>\n"
    if text.count(inc_anchor) != 1:
        die("cred.c uidgid include anchor not found")
    text = text.replace(
        inc_anchor,
        inc_anchor + "#include <linux/sched/signal.h> /* ABK " + MARKER + " */\n",
        1,
    )
    helper_anchor = "static struct kmem_cache *cred_jar;\n"
    if text.count(helper_anchor) != 1:
        die("cred.c cred_jar anchor not found")
    text = text.replace(helper_anchor, CRED_HELPER + "\n" + helper_anchor, 1)
    call_anchor = "\tput_cred(old);\n\tput_cred(old);\n\treturn 0;\n"
    if text.count(call_anchor) != 1:
        die("cred.c commit_creds return anchor not found")
    text = text.replace(
        call_anchor,
        CRED_CALL + "\tput_cred(old);\n\tput_cred(old);\n\treturn 0;\n",
        1,
    )
    save(path, text)
    return "patch"


def patch_fork(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    anchor = "\ttask_io_accounting_init(&p->ioac);\n"
    if text.count(anchor) != 1:
        die("fork.c ioac init anchor matched %d times" % text.count(anchor))
    text = text.replace(anchor, anchor + FORK_INIT, 1)
    save(path, text)
    return "patch"


def patch_base(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    inc_anchor = "#include <linux/cred.h>\n"
    if inc_anchor in text:
        pass
    else:
        # base.c gets current_uid() through cred.h; add it explicitly.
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
    # do_io_accounting: capture baseline and subtract it for ordinary readers.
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
        "\t\ttask_io_accounting_add(&acct, &task->signal->ioac);\n"
        "\t\twhile_each_thread(task, t)\n"
        "\t\t\ttask_io_accounting_add(&acct, &t->ioac);\n"
        "\n"
        "\t\tunlock_task_sighand(task, &flags);\n"
        "\t}\n"
        "\tif (filtered) {\n"
        "\t\ttask_io_accounting_init(&base);\n"
        "\t\ttask_io_accounting_add(&base, &task->abk_io_base);\n"
        "\t\tif (whole && lock_task_sighand(task, &flags)) {\n"
        "\t\t\tstruct task_struct *t = task;\n"
        "\n"
        "\t\t\twhile_each_thread(task, t)\n"
        "\t\t\t\ttask_io_accounting_add(&base, &t->abk_io_base);\n"
        "\t\t\tunlock_task_sighand(task, &flags);\n"
        "\t\t}\n"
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
    print("[ABK] " + patch_sched(os.path.join(base, REL["sched"])) + ": " + REL["sched"])
    print("[ABK] " + patch_ioops(os.path.join(base, REL["ioops"])) + ": " + REL["ioops"])
    print("[ABK] " + patch_cred(os.path.join(base, REL["cred"])) + ": " + REL["cred"])
    print("[ABK] " + patch_fork(os.path.join(base, REL["fork"])) + ": " + REL["fork"])
    print("[ABK] " + patch_base(os.path.join(base, REL["base"])) + ": " + REL["base"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
