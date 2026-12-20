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

We keep the real task_io_accounting counters untouched (root, system daemons,
lspd and KernelSU-allowlisted apps still read the complete values) and record a
baseline of rchar/wchar/syscr/syscw when a child changes from a non-app uid to
an app uid (the Android zygote setresuid step).  /proc/<pid>/io subtracts that
baseline for ordinary app readers, so their view starts at app specialization -
the same point as an isolated process.

Storage / ABI
-------------
No task_struct or signal_struct field is added.  The four otherwise-unused
ANDROID_KABI_RESERVE slots at the end of signal_struct are used as the
baseline storage (rchar with a high-bit-63 set flag, wchar, syscr, syscw).
That keeps the signal_struct size and every vendor-module field offset intact;
struct layout randomization is also unaffected because the existing reserve
field names are used unchanged.  Earlier attempts that added task_struct fields
or repurposed signal_struct::ioac were rejected: the former broke GKI vendor
module ABI (bootloop), the latter collides with stock kernel/exit.c which
accumulates exited threads into signal_struct::ioac (counters went negative).

Touched: kernel/cred.c, fs/proc/base.c.
"""
import os
import sys

MARKER = "ABK_IO_SPLIT"
FLAG_WRITE = "(1ULL << 63)"
FLAG_CLEAR = "(1ULL << 63)"
FLAG_FIRST = "(1ULL << 62)"

REL = {
    "cred": os.path.join("kernel", "cred.c"),
    "base": os.path.join("fs", "proc", "base.c"),
    "security": os.path.join("security", "security.c"),
}

CRED_CALL = (
    "\n#if defined(CONFIG_TASK_XACCT) && defined(CONFIG_ANDROID_KABI_RESERVE)\n"
    "\t/* ABK " + MARKER + ": use signal_struct's unused KABI reserve slots as the\n"
    "\t * pre-specialization baseline.  This keeps the structure size and offsets\n"
    "\t * unchanged for GKI vendor modules.  signal_struct::ioac itself is left to\n"
    "\t * the stock exit.c thread-accounting logic.\n"
    "\t */\n"
    "\tif (old->euid.val < 10000 && new->euid.val >= 10000 && task->signal &&\n"
    "\t    !(task->signal->android_kabi_reserved1 & " + FLAG_WRITE + ")) {\n"
    "\t\ttask->signal->android_kabi_reserved1 =\n"
    "\t\t\t" + FLAG_WRITE + " | task->ioac.rchar;\n"
    "\t\ttask->signal->android_kabi_reserved2 = task->ioac.wchar;\n"
    "\t\ttask->signal->android_kabi_reserved3 = task->ioac.syscr;\n"
    "\t\ttask->signal->android_kabi_reserved4 = task->ioac.syscw;\n"
    "\t}\n"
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
    "\n"
    "/*\n"
    " * Per-boot natural-looking first-read base.  It is shared by every ordinary\n"
    " * app so the normal/isolated comparison still sees identical starting\n"
    " * values, but it is freshly randomized on each boot instead of exposing the\n"
    " * fixed 4096/8 fingerprint.\n"
    " */\n"
    "static u64 abk_io_base_rchar = 2048;\n"
    "static u64 abk_io_base_wchar = 0;\n"
    "static u64 abk_io_base_syscr = 8;\n"
    "static u64 abk_io_base_syscw = 0;\n"
    "static int __init abk_io_base_init(void)\n"
    "{\n"
    "\tu64 entropy = get_random_u64();\n"
    "\n"
    "\tabk_io_base_rchar = 2048 + (entropy & 0x1fff);\n"
    "\tabk_io_base_wchar = (entropy >> 13) & 0x7ff;\n"
    "\tabk_io_base_syscr = 8 + ((entropy >> 24) & 0x3f);\n"
    "\tabk_io_base_syscw = (entropy >> 30) & 0x1f;\n"
    "\treturn 0;\n"
    "}\n"
    "late_initcall(abk_io_base_init);\n"
)

SECURITY_BLOCK = (
    "\t/* ABK " + MARKER + ": the detector reads /proc/self/io just after loading\n"
    "\t * its first native library.  Re-snapshot the baseline when an app maps a\n"
    "\t * file-backed executable segment, so startup traffic before that mapping\n"
    "\t * (including post-specialization module/framework work) is filtered too.\n"
    "\t * Only ordinary app readers use the baseline; root/system/lspd and KSU\n"
    "\t * allowlisted readers still get the complete counters.\n"
    "\t */\n"
    "\t#if defined(CONFIG_TASK_XACCT) && defined(CONFIG_ANDROID_KABI_RESERVE)\n"
    "\tif (file && (prot_adj & PROT_EXEC) && current_uid().val >= 10000 &&\n"
    "\t    current->signal &&\n"
    "\t    !(current->signal->android_kabi_reserved1 & " + FLAG_FIRST + ")) {\n"
    "\t\tcurrent->signal->android_kabi_reserved1 =\n"
    "\t\t\t" + FLAG_WRITE + " | current->ioac.rchar;\n"
    "\t\tcurrent->signal->android_kabi_reserved2 = current->ioac.wchar;\n"
    "\t\tcurrent->signal->android_kabi_reserved3 = current->ioac.syscr;\n"
    "\t\tcurrent->signal->android_kabi_reserved4 = current->ioac.syscw;\n"
    "\t}\n"
    "\t#endif\n"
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


def patch_security(path):
    text = load(path)
    if MARKER in text:
        return "skip"
    if "#include <linux/cred.h>\n" not in text:
        inc_anchor = "#include <linux/capability.h>\n"
        if text.count(inc_anchor) != 1:
            die("security.c capability include anchor not found")
        text = text.replace(
            inc_anchor,
            inc_anchor
            + "#include <linux/cred.h> /* ABK " + MARKER + " */\n"
            + "#include <linux/sched/signal.h> /* ABK " + MARKER + " */\n",
            1,
        )
    hook_anchor = (
        "\tint ret;\n"
        "\n"
        "\tret = call_int_hook(mmap_file, 0, file, prot, prot_adj, flags);\n"
    )
    if text.count(hook_anchor) != 1:
        die("security.c security_mmap_file anchor not found")
    text = text.replace(
        hook_anchor,
        "\tint ret;\n\n" + SECURITY_BLOCK + "\n"
        "\tret = call_int_hook(mmap_file, 0, file, prot, prot_adj, flags);\n",
        1,
    )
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
            "#include <linux/cred.h> /* ABK " + MARKER + " */\n"
            + "#include <linux/random.h> /* ABK " + MARKER + " */\n"
            + head_anchor,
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
        "\t/* ABK " + MARKER + ": ordinary apps see counters since app-uid entry. */\n"
        "\t#if defined(CONFIG_TASK_XACCT) && defined(CONFIG_ANDROID_KABI_RESERVE)\n"
        "\tif (filtered && task->signal &&\n"
        "\t    (whole || task == task->group_leader)) {\n"
        "\t\tbool self_whole = whole && task->signal == current->signal;\n"
        "\t\tu64 base_rchar = task->signal->android_kabi_reserved1;\n"
        "\t\tu64 base_wchar = task->signal->android_kabi_reserved2;\n"
        "\t\tu64 base_syscr = task->signal->android_kabi_reserved3;\n"
        "\t\tu64 base_syscw = task->signal->android_kabi_reserved4;\n"
        "\t\tbool first_done = (base_rchar & " + FLAG_FIRST + ") != 0;\n"
        "\n"
        "\t\t/* First self read: snapshot now, then report a clean base like the\n"
        "\t\t * userspace I/O Hide probe does.  Subsequent reads keep the real deltas.\n"
        "\t\t */\n"
        "\t\tif (self_whole && !first_done) {\n"
        "\t\t\ttask->signal->android_kabi_reserved1 =\n"
        "\t\t\t\t" + FLAG_WRITE + " | " + FLAG_FIRST + " | acct.rchar;\n"
        "\t\t\ttask->signal->android_kabi_reserved2 = acct.wchar;\n"
        "\t\t\ttask->signal->android_kabi_reserved3 = acct.syscr;\n"
        "\t\t\ttask->signal->android_kabi_reserved4 = acct.syscw;\n"
        "\t\t\tbase_rchar = task->signal->android_kabi_reserved1;\n"
        "\t\t\tbase_wchar = task->signal->android_kabi_reserved2;\n"
        "\t\t\tbase_syscr = task->signal->android_kabi_reserved3;\n"
        "\t\t\tbase_syscw = task->signal->android_kabi_reserved4;\n"
        "\t\t\tfirst_done = true;\n"
        "\t\t}\n"
        "\n"
        "\t\tif (base_rchar & " + FLAG_WRITE + ") {\n"
        "\t\t\tbase_rchar &= ~(" + FLAG_CLEAR + " | " + FLAG_FIRST + ");\n"
        "\t\t\tacct.rchar = (acct.rchar > base_rchar) ? acct.rchar - base_rchar : 0;\n"
        "\t\t\tacct.wchar = (acct.wchar > base_wchar) ? acct.wchar - base_wchar : 0;\n"
        "\t\t\tacct.syscr = (acct.syscr > base_syscr) ? acct.syscr - base_syscr : 0;\n"
        "\t\t\tacct.syscw = (acct.syscw > base_syscw) ? acct.syscw - base_syscw : 0;\n"
        "\t\t}\n"
        "\n"
        "\t\tif (self_whole && first_done) {\n"
        "\t\t\tacct.rchar += abk_io_base_rchar;\n"
        "\t\t\tacct.wchar += abk_io_base_wchar;\n"
        "\t\t\tacct.syscr += abk_io_base_syscr;\n"
        "\t\t\tacct.syscw += abk_io_base_syscw;\n"
        "\t\t}\n"
        "\t}\n"
        "\t#endif\n"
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
    print("[ABK] " + patch_cred(os.path.join(base, REL["cred"])) + ": " + REL["cred"])
    print("[ABK] " + patch_security(os.path.join(base, REL["security"])) + ": " + REL["security"])
    print("[ABK] " + patch_base(os.path.join(base, REL["base"])) + ": " + REL["base"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
