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
BASE_REL = os.path.join("fs", "proc", "base.c")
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
    "static inline void task_state(struct seq_file *m, struct pid_namespace *ns,\n"
    "\t\t\t\tstruct pid *pid, struct task_struct *p)\n"
)
PROC_HELPER = r'''#ifdef CONFIG_KSU_SUSFS
/* ABK_ISOLATED_VIEW_ABK: an app reader (the target main process or one of its
 * isolated workers) must not see a worker's real isolated UID.  System/root
 * readers keep the real UID; ordinary/other app readers are not shown the
 * worker's real isolated UID either.  PID/Tgid are intentionally untouched.
 */
static kuid_t abk_status_uid(struct task_struct *task, kuid_t orig)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));

	if (target < 10000)
		return orig;
	if (task_uid < 90000 || task_uid > 99999)
		return orig;
	return KUIDT_INIT(target);
}

static kgid_t abk_status_gid(struct task_struct *task, kgid_t orig)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));

	if (target < 10000)
		return orig;
	if (task_uid < 90000 || task_uid > 99999)
		return orig;
	return KGIDT_INIT(target);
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

BASE_INCLUDE_ANCHOR = "#include <linux/sched/mm.h>\n"
BASE_INCLUDE_ADD = (
    BASE_INCLUDE_ANCHOR
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "#include <linux/susfs.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/uidgid.h> /* ABK " + MARKER + " */\n"
    + "#endif\n"
)

BASE_HELPER_ANCHOR = (
    "int pid_getattr(struct user_namespace *mnt_userns, const struct path *path,\n"
    "\t\tstruct kstat *stat, u32 request_mask, unsigned int query_flags)\n"
)
BASE_HELPER = r'''#ifdef CONFIG_KSU_SUSFS
/* ABK_ISOLATED_VIEW_ABK: procfs getattr is per-reader; keep the real owner
 * for system/root, but do not expose an isolated worker's real UID to app
 * readers.  The on-disk inode owner is not changed, so root/system still see
 * the real isolated identity.
 */
static void abk_iso_proc_fix_owner(struct kstat *stat)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t owner = __kuid_val(stat->uid);

	if (target < 10000)
		return;
	if (owner < 90000 || owner > 99999)
		return;
	stat->uid = KUIDT_INIT(target);
	stat->gid = KGIDT_INIT(target);
}
#endif

'''

BASE_PID_OLD = (
    "\t\ttask_dump_owner(task, inode->i_mode, &stat->uid, &stat->gid);\n"
    "\t}\n"
    "\trcu_read_unlock();\n"
)
BASE_PID_NEW = (
    "\t\ttask_dump_owner(task, inode->i_mode, &stat->uid, &stat->gid);\n"
    "\t\tabk_iso_proc_fix_owner(stat);\n"
    "\t}\n"
    "\trcu_read_unlock();\n"
)

BASE_TASK_OLD = (
    "\tstruct inode *inode = d_inode(path->dentry);\n"
    "\tstruct task_struct *p = get_proc_task(inode);\n"
    "\tgeneric_fillattr(&init_user_ns, inode, stat);\n"
)
BASE_TASK_NEW = (
    "\tstruct inode *inode = d_inode(path->dentry);\n"
    "\tstruct task_struct *p = get_proc_task(inode);\n"
    "\tgeneric_fillattr(&init_user_ns, inode, stat);\n"
    "\tabk_iso_proc_fix_owner(stat);\n"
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


def patch_base(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()
    if MARKER in text:
        print("[skip] " + BASE_REL + " (already patched)")
        return
    if text.count(BASE_INCLUDE_ANCHOR) != 1:
        die("base include anchor matched %d times in %s"
            % (text.count(BASE_INCLUDE_ANCHOR), path))
    if text.count(BASE_HELPER_ANCHOR) != 1:
        die("pid_getattr anchor matched %d times in %s"
            % (text.count(BASE_HELPER_ANCHOR), path))
    if text.count(BASE_PID_OLD) != 1:
        die("pid_getattr owner anchor matched %d times in %s"
            % (text.count(BASE_PID_OLD), path))
    if text.count(BASE_TASK_OLD) != 1:
        die("proc_task_getattr anchor matched %d times in %s"
            % (text.count(BASE_TASK_OLD), path))
    text = text.replace(BASE_INCLUDE_ANCHOR, BASE_INCLUDE_ADD, 1)
    text = text.replace(BASE_HELPER_ANCHOR, BASE_HELPER + BASE_HELPER_ANCHOR, 1)
    text = text.replace(BASE_PID_OLD, BASE_PID_NEW, 1)
    text = text.replace(BASE_TASK_OLD, BASE_TASK_NEW, 1)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + BASE_REL + " (per-reader proc inode owner view follows target UID/GID)")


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
    patch_base(resolve(root, BASE_REL))
    patch_sys(resolve(root, SYS_REL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
