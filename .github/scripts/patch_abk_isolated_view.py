#!/usr/bin/env python3
"""ABK: make isolated workers' own UID view match their target-app Binder view.

The Binder call-chain patch maps an isolated worker's sender_euid to the target
app, so system services (HMA, PackageManager, ...) see the app identity.  The
worker's own /proc and UID syscalls still expose its isolated UID.  A detector
can compare those two views and observe the discrepancy.  This patch presents
the target UID in the worker's own status/getuid/geteuid/getresuid (and the
corresponding GID view) while leaving PID views unchanged.  The reader must be
in the same thread group as the task, so system_server/root reading the worker
still sees its real isolated UID.

The target UID comes from the same mode-5 table and effective-caller helper
already used for SUSFS.  No new table or Java-side process-name change is
required.  The Binder sender PID is intentionally left real: it stays
consistent with getpid()/`/proc/self/status` and with a target app that may not
have a main process running.

Usage:
    patch_abk_isolated_view.py <kernel_root>
"""
import os
import sys

MARKER = "ABK_ISOLATED_VIEW"
PROC_REL = os.path.join("fs", "proc", "array.c")
SYS_REL = os.path.join("kernel", "sys.c")

PROC_INCLUDE_ANCHOR = "#include <linux/sched/mm.h>\n"
PROC_INCLUDE_ADD = (
    PROC_INCLUDE_ANCHOR
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "#include <linux/susfs.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/uidgid.h> /* ABK " + MARKER + " */\n"
    + "#endif\n"
)

PROC_HELPER_ANCHOR = (
    "int proc_pid_status(struct seq_file *m, struct pid_namespace *ns,\n"
    "\t\t\tstruct pid *pid, struct task_struct *task)\n"
)
PROC_HELPER = r'''#ifdef CONFIG_KSU_SUSFS
/* ABK_ISOLATED_VIEW_ABK: for an isolated/app-zygote worker reading its own
 * status, report the target app's UID/GID.  A reader in another thread group
 * (system_server, root, another app) still sees the real isolated values.
 */
static kuid_t abk_status_uid(struct task_struct *task, kuid_t orig)
{
	uid_t self = current_uid().val;
	uid_t mapped;

	if (task->tgid != current->tgid)
		return orig;
	mapped = susfs_abk_effective_caller_uid(self);
	if (mapped == self)
		return orig;
	return KUIDT_INIT(mapped);
}

static kgid_t abk_status_gid(struct task_struct *task, kgid_t orig)
{
	uid_t self = current_uid().val;
	uid_t mapped;

	if (task->tgid != current->tgid)
		return orig;
	mapped = susfs_abk_effective_caller_uid(self);
	if (mapped == self)
		return orig;
	return KGIDT_INIT(mapped);
}
#endif

'''

PROC_REPLACEMENTS = (
    ("from_kuid_munged(user_ns, cred->uid)",
     "from_kuid_munged(user_ns, abk_status_uid(p, cred->uid))"),
    ("from_kuid_munged(user_ns, cred->euid)",
     "from_kuid_munged(user_ns, abk_status_uid(p, cred->euid))"),
    ("from_kuid_munged(user_ns, cred->suid)",
     "from_kuid_munged(user_ns, abk_status_uid(p, cred->suid))"),
    ("from_kuid_munged(user_ns, cred->fsuid)",
     "from_kuid_munged(user_ns, abk_status_uid(p, cred->fsuid))"),
    ("from_kgid_munged(user_ns, cred->gid)",
     "from_kgid_munged(user_ns, abk_status_gid(p, cred->gid))"),
    ("from_kgid_munged(user_ns, cred->egid)",
     "from_kgid_munged(user_ns, abk_status_gid(p, cred->egid))"),
    ("from_kgid_munged(user_ns, cred->sgid)",
     "from_kgid_munged(user_ns, abk_status_gid(p, cred->sgid))"),
    ("from_kgid_munged(user_ns, cred->fsgid)",
     "from_kgid_munged(user_ns, abk_status_gid(p, cred->fsgid))"),
)

SYS_INCLUDE_ANCHOR = "#include <linux/uidgid.h>\n"
SYS_INCLUDE_ADD = (
    SYS_INCLUDE_ANCHOR
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "#include <linux/susfs.h> /* ABK " + MARKER + " */\n"
    + "#endif\n"
)

SYS_HELPER_ANCHOR = (
    "SYSCALL_DEFINE3(getresuid, uid_t __user *, ruidp, uid_t __user *, euidp, uid_t __user *, suidp)\n"
)
SYS_HELPER = r'''#ifdef CONFIG_KSU_SUSFS
/* ABK_ISOLATED_VIEW_ABK: present the target UID to the isolated worker's own
 * UID syscalls; system/root and ordinary callers are unchanged.
 */
static uid_t abk_identity_uid(uid_t orig)
{
	uid_t self = current_uid().val;
	uid_t mapped = susfs_abk_effective_caller_uid(self);

	return mapped != self ? mapped : orig;
}

static gid_t abk_identity_gid(gid_t orig)
{
	uid_t self = current_uid().val;
	uid_t mapped = susfs_abk_effective_caller_uid(self);

	return mapped != self ? (gid_t)mapped : orig;
}
#endif

'''

SYS_REPLACEMENTS = (
    ("ruid = from_kuid_munged(cred->user_ns, cred->uid);",
     "ruid = abk_identity_uid(from_kuid_munged(cred->user_ns, cred->uid));"),
    ("euid = from_kuid_munged(cred->user_ns, cred->euid);",
     "euid = abk_identity_uid(from_kuid_munged(cred->user_ns, cred->euid));"),
    ("suid = from_kuid_munged(cred->user_ns, cred->suid);",
     "suid = abk_identity_uid(from_kuid_munged(cred->user_ns, cred->suid));"),
    ("rgid = from_kgid_munged(cred->user_ns, cred->gid);",
     "rgid = abk_identity_gid(from_kgid_munged(cred->user_ns, cred->gid));"),
    ("egid = from_kgid_munged(cred->user_ns, cred->egid);",
     "egid = abk_identity_gid(from_kgid_munged(cred->user_ns, cred->egid));"),
    ("sgid = from_kgid_munged(cred->user_ns, cred->sgid);",
     "sgid = abk_identity_gid(from_kgid_munged(cred->user_ns, cred->sgid));"),
    ("return from_kuid_munged(current_user_ns(), current_uid());",
     "return abk_identity_uid(from_kuid_munged(current_user_ns(), current_uid()));"),
    ("return from_kuid_munged(current_user_ns(), current_euid());",
     "return abk_identity_uid(from_kuid_munged(current_user_ns(), current_euid()));"),
    ("return from_kgid_munged(current_user_ns(), current_gid());",
     "return abk_identity_gid(from_kgid_munged(current_user_ns(), current_gid()));"),
    ("return from_kgid_munged(current_user_ns(), current_egid());",
     "return abk_identity_gid(from_kgid_munged(current_user_ns(), current_egid()));"),
)


def die(msg):
    sys.stderr.write("::error::" + msg + "\n")
    sys.exit(2)


def resolve(root, rel):
    for base in (os.path.join(root, "common"), root):
        path = os.path.join(base, rel)
        if os.path.isfile(path):
            return path
    die("expected file not found: " + rel + " (looked in <root>/common and <root>)")


def patch_proc(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()
    if MARKER in text:
        print("[skip] " + PROC_REL + " (already patched)")
        return
    if text.count(PROC_INCLUDE_ANCHOR) != 1:
        die("proc include anchor matched %d times in %s"
            % (text.count(PROC_INCLUDE_ANCHOR), path))
    if text.count(PROC_HELPER_ANCHOR) != 1:
        die("proc_pid_status anchor matched %d times in %s"
            % (text.count(PROC_HELPER_ANCHOR), path))
    text = text.replace(PROC_INCLUDE_ANCHOR, PROC_INCLUDE_ADD, 1)
    text = text.replace(PROC_HELPER_ANCHOR, PROC_HELPER + PROC_HELPER_ANCHOR, 1)
    for old, new in PROC_REPLACEMENTS:
        if text.count(old) != 1:
            die("proc status field anchor matched %d times: %s"
                % (text.count(old), old))
        text = text.replace(old, new, 1)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + PROC_REL + " (isolated self-status follows target UID/GID)")


def patch_sys(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()
    if MARKER in text:
        print("[skip] " + SYS_REL + " (already patched)")
        return
    if text.count(SYS_INCLUDE_ANCHOR) != 1:
        die("sys include anchor matched %d times in %s"
            % (text.count(SYS_INCLUDE_ANCHOR), path))
    if text.count(SYS_HELPER_ANCHOR) != 1:
        die("getresuid anchor matched %d times in %s"
            % (text.count(SYS_HELPER_ANCHOR), path))
    text = text.replace(SYS_INCLUDE_ANCHOR, SYS_INCLUDE_ADD, 1)
    text = text.replace(SYS_HELPER_ANCHOR, SYS_HELPER + SYS_HELPER_ANCHOR, 1)
    for old, new in SYS_REPLACEMENTS:
        if text.count(old) != 1:
            die("syscall field anchor matched %d times: %s"
                % (text.count(old), old))
        text = text.replace(old, new, 1)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + SYS_REL + " (isolated self getuid/getresuid follow target UID/GID)")


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_isolated_view.py <kernel_root>\n")
        return 2
    root = sys.argv[1]
    patch_proc(resolve(root, PROC_REL))
    patch_sys(resolve(root, SYS_REL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
