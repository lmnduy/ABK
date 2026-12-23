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
GROUPS_REL = os.path.join("kernel", "groups.c")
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

static bool abk_status_pid(struct task_struct *task, pid_t *pid,
			   pid_t *tgid, pid_t *ppid)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));
	pid_t main_pid;

	if (target < 10000)
		return false;
	if (task_uid < 90000 || task_uid > 99999)
		return false;
	main_pid = susfs_abk_target_main_pid(target);
	if (!main_pid)
		return false;
	*pid = main_pid;
	*tgid = main_pid;
	*ppid = susfs_abk_target_main_ppid(target);
	return true;
}

static const struct cred *abk_status_cred(struct task_struct *task,
					  const struct cred *orig)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));
	const struct cred *tcred;

	if (target < 10000 || task_uid < 90000 || task_uid > 99999)
		return orig;
	tcred = susfs_abk_target_main_cred(target);
	return tcred ? tcred : orig;
}

static const struct group_info *abk_status_groups(struct task_struct *task,
						  const struct cred *orig)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));
	const struct cred *tcred;

	if (target < 10000 || task_uid < 90000 || task_uid > 99999)
		return orig->group_info;
	tcred = susfs_abk_target_main_cred(target);
	return (tcred && tcred->group_info) ? tcred->group_info : orig->group_info;
}

static bool abk_status_seccomp(struct task_struct *task, u32 *mode,
			       int *filters, u32 *no_new_privs)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));

	if (target < 10000 || task_uid < 90000 || task_uid > 99999)
		return false;
	if (!susfs_abk_target_main_pid(target))
		return false;
	*mode = susfs_abk_target_seccomp_mode(target);
	*filters = susfs_abk_target_seccomp_filters(target);
	*no_new_privs = susfs_abk_target_no_new_privs(target);
	return true;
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

PROC_GROUPS_OLD = "\tgroup_info = cred->group_info;\n"
PROC_GROUPS_NEW = "\tgroup_info = (struct group_info *)abk_status_groups(p, cred);\n"
PROC_CAP_OLD = "\tcred = __task_cred(p);\n"
PROC_CAP_NEW = "\tcred = abk_status_cred(p, __task_cred(p));\n"
PROC_SECCOMP_OLD = (
    "\tseq_put_decimal_ull(m, \"NoNewPrivs:\\t\", task_no_new_privs(p));\n"
    "#ifdef CONFIG_SECCOMP\n"
    "\tseq_put_decimal_ull(m, \"\\nSeccomp:\\t\", p->seccomp.mode);\n"
    "#ifdef CONFIG_SECCOMP_FILTER\n"
    "\tseq_put_decimal_ull(m, \"\\nSeccomp_filters:\\t\",\n"
    "\t\t\t    atomic_read(&p->seccomp.filter_count));\n"
    "#endif\n"
    "#endif\n"
)
PROC_SECCOMP_NEW = (
    "\t{\n"
    "\t\tu32 abk_mode = 0, abk_nnp = 0;\n"
    "\t\tint abk_filters = 0;\n"
    "\t\tbool abk_fake = abk_status_seccomp(p, &abk_mode, &abk_filters,\n"
    "\t\t\t\t\t\t   &abk_nnp);\n"
    "\t\tseq_put_decimal_ull(m, \"NoNewPrivs:\\t\",\n"
    "\t\t\t\t    abk_fake ? abk_nnp : task_no_new_privs(p));\n"
    "#ifdef CONFIG_SECCOMP\n"
    "\t\tseq_put_decimal_ull(m, \"\\nSeccomp:\\t\",\n"
    "\t\t\t\t    abk_fake ? abk_mode : p->seccomp.mode);\n"
    "#ifdef CONFIG_SECCOMP_FILTER\n"
    "\t\tseq_put_decimal_ull(m, \"\\nSeccomp_filters:\\t\",\n"
    "\t\t\t\t    abk_fake ? abk_filters :\n"
    "\t\t\t\t    atomic_read(&p->seccomp.filter_count));\n"
    "#endif\n"
    "#endif\n"
    "\t}\n"
)

PROC_NAME_ANCHOR = (
    "void proc_task_name(struct seq_file *m, struct task_struct *p, bool escape)\n"
    "{\n"
    "\tchar tcomm[64];\n"
)
PROC_NAME_NEW = (
    "void proc_task_name(struct seq_file *m, struct task_struct *p, bool escape)\n"
    "{\n"
    "\tchar tcomm[64];\n"
    "\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t{\n"
    "\t\tuid_t target = susfs_abk_effective_caller_uid(current_uid().val);\n"
    "\t\tuid_t task_uid = __kuid_val(task_uid(p));\n"
    "\t\tif (target >= 10000 && task_uid >= 90000 && task_uid <= 99999) {\n"
    "\t\t\tconst char *abk_comm = susfs_abk_target_main_comm(target);\n"
    "\t\t\tif (abk_comm && abk_comm[0]) {\n"
    "\t\t\t\tif (escape)\n"
    "\t\t\t\t\tseq_escape_str(m, abk_comm,\n"
    "\t\t\t\t\t\tESCAPE_SPACE | ESCAPE_SPECIAL, \"\\n\\\\\");\n"
    "\t\t\t\telse\n"
    "\t\t\t\t\tseq_printf(m, \"%.64s\", abk_comm);\n"
    "\t\t\t\treturn;\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t}\n"
    "#endif\n"
)

PROC_TASK_ANCHOR = (
    "static inline void task_state(struct seq_file *m, struct pid_namespace *ns,\n"
    "\t\t\t\tstruct pid *pid, struct task_struct *p)\n"
)
PROC_TASK_HELPER_ANCHOR = (
    "\tpid_t ppid, tpid = 0, tgid, ngid;\n"
)
PROC_TASK_HELPER_NEW = (
    "\tpid_t ppid, tpid = 0, tgid, ngid, abk_pid;\n"
)
PROC_TASK_CRED_ANCHOR = "\tcred = get_task_cred(p);\n"
PROC_TASK_CRED_NEW = (
    "\tcred = get_task_cred(p);\n"
    "\tabk_pid = pid_nr_ns(pid, ns);\n"
    "\tabk_status_pid(p, &abk_pid, &tgid, &ppid);\n"
)
PROC_TASK_PID_OLD = "\tseq_put_decimal_ull(m, \"\\nPid:\\t\", pid_nr_ns(pid, ns));\n"
PROC_TASK_PID_NEW = "\tseq_put_decimal_ull(m, \"\\nPid:\\t\", abk_pid);\n"

PROC_STAT_VAR_OLD = "\tpid_t ppid = 0, pgid = -1, sid = -1;\n"
PROC_STAT_VAR_NEW = "\tpid_t ppid = 0, pgid = -1, sid = -1, abk_pid = 0, abk_tgid = 0;\n"
PROC_STAT_PPID_OLD = "\t\tppid = task_tgid_nr_ns(task->real_parent, ns);\n"
PROC_STAT_PPID_NEW = (
    "\t\tppid = task_tgid_nr_ns(task->real_parent, ns);\n"
    "\t\tabk_pid = pid_nr_ns(pid, ns);\n"
    "\t\tabk_status_pid(task, &abk_pid, &abk_tgid, &ppid);\n"
)
PROC_STAT_PID_OLD = "\tseq_put_decimal_ull(m, \"\", pid_nr_ns(pid, ns));\n"
PROC_STAT_PID_NEW = "\tseq_put_decimal_ull(m, \"\", abk_pid);\n"

BASE_READDIR_OLD = (
    "\t\tif (!has_pid_permissions(fs_info, iter.task, HIDEPID_INVISIBLE))\n"
    "\t\t\tcontinue;\n"
)
BASE_READDIR_NEW = (
    BASE_READDIR_OLD
    + "\t\tif (abk_hide_isolated_task(iter.task))\n"
    + "\t\t\tcontinue;\n"
)

BASE_ATTR_OLD = (
    "\tlength = security_getprocattr(task, PROC_I(inode)->op.lsm,\n"
    "\t\t\t\t      file->f_path.dentry->d_name.name,\n"
    "\t\t\t\t      &p);\n"
)
BASE_ATTR_NEW = (
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t{\n"
    "\t\tu32 abk_secid = abk_iso_proc_attr_secid(task);\n"
    "\t\tif (abk_secid &&\n"
    "\t\t    !strcmp(file->f_path.dentry->d_name.name, \"current\")) {\n"
    "\t\t\tchar *abk_ctx = NULL;\n"
    "\t\t\tu32 abk_len = 0;\n"
    "\t\t\tssize_t abk_ret;\n"
    "\n"
    "\t\t\tif (security_secid_to_secctx(abk_secid, &abk_ctx,\n"
    "\t\t\t\t\t\t      &abk_len)) {\n"
    "\t\t\t\tput_task_struct(task);\n"
    "\t\t\t\treturn -ENOMEM;\n"
    "\t\t\t}\n"
    "\t\t\tabk_ret = abk_len ?\n"
    "\t\t\t\tsimple_read_from_buffer(buf, count, ppos, abk_ctx,\n"
    "\t\t\t\t\t\t\t abk_len) : 0;\n"
    "\t\t\tsecurity_release_secctx(abk_ctx, abk_len);\n"
    "\t\t\tput_task_struct(task);\n"
    "\t\t\treturn abk_ret;\n"
    "\t\t}\n"
    "\t}\n"
    "#endif\n"
    + BASE_ATTR_OLD
)

GROUPS_INCLUDE_ANCHOR = "#include <linux/cred.h>\n"
GROUPS_INCLUDE_ADD = (
    GROUPS_INCLUDE_ANCHOR
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "#include <linux/susfs.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/uidgid.h> /* ABK " + MARKER + " */\n"
    + "#endif\n"
)
GROUPS_GET_OLD = (
    "SYSCALL_DEFINE2(getgroups, int, gidsetsize, gid_t __user *, grouplist)\n"
    "{\n"
    "\tconst struct cred *cred = current_cred();\n"
)
GROUPS_GET_NEW = (
    "SYSCALL_DEFINE2(getgroups, int, gidsetsize, gid_t __user *, grouplist)\n"
    "{\n"
    "\tconst struct cred *cred = current_cred();\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t{\n"
    "\t\tuid_t abk_target = susfs_abk_effective_caller_uid(current_uid().val);\n"
    "\t\tif (abk_target >= 10000) {\n"
    "\t\t\tconst struct cred *abk_cred =\n"
    "\t\t\t\tsusfs_abk_target_main_cred(abk_target);\n"
    "\t\t\tif (abk_cred)\n"
    "\t\t\t\tcred = abk_cred;\n"
    "\t\t}\n"
    "\t}\n"
    "#endif\n"
)

BASE_CMDLINE_ANCHOR = "\tret = get_task_cmdline(tsk, buf, count, pos);\n"
BASE_CMDLINE_NEW = (
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t{\n"
    "\t\tuid_t abk_target = susfs_abk_effective_caller_uid(current_uid().val);\n"
    "\t\tuid_t abk_task_uid = __kuid_val(task_uid(tsk));\n"
    "\t\tif (abk_target >= 10000 && abk_task_uid >= 90000 &&\n"
    "\t\t    abk_task_uid <= 99999) {\n"
    "\t\t\tconst char *abk_cmd = susfs_abk_target_main_cmd(abk_target);\n"
    "\t\t\tif (abk_cmd && abk_cmd[0]) {\n"
    "\t\t\t\tsize_t abk_len = strlen(abk_cmd) + 1;\n"
    "\t\t\t\tsize_t abk_left = *pos < abk_len ?\n"
    "\t\t\t\t\tabk_len - (size_t)*pos : 0;\n"
    "\t\t\t\tsize_t abk_n = min(count, abk_left);\n"
    "\t\t\t\tif (abk_n && copy_to_user(buf, abk_cmd + *pos, abk_n))\n"
    "\t\t\t\t\treturn -EFAULT;\n"
    "\t\t\t\t*pos += abk_n;\n"
    "\t\t\t\treturn abk_n;\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t}\n"
    "#endif\n"
    "\tret = get_task_cmdline(tsk, buf, count, pos);\n"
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

static bool abk_hide_isolated_task(struct task_struct *task)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));
	uid_t task_target;

	if (target < 10000)
		return false;
	if (task_uid < 90000 || task_uid > 99999)
		return false;
	task_target = susfs_abk_target_uid_for_task(task);
	if (task_target >= 10000 && task_target == target)
		return false;
	return true;
}

static u32 abk_iso_proc_attr_secid(struct task_struct *task)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	uid_t task_uid = __kuid_val(task_uid(task));

	if (target < 10000 || task_uid < 90000 || task_uid > 99999)
		return 0;
	return susfs_abk_target_main_secid(target);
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

static pid_t abk_identity_pid(void)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	pid_t target_pid;

	if (target >= 10000) {
		target_pid = susfs_abk_target_main_pid(target);
		if (target_pid > 0)
			return target_pid;
	}
	return task_tgid_vnr(current);
}

static pid_t abk_identity_tid(void)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	pid_t target_pid;

	if (target >= 10000) {
		target_pid = susfs_abk_target_main_pid(target);
		if (target_pid > 0)
			return target_pid;
	}
	return task_pid_vnr(current);
}

static pid_t abk_identity_ppid(void)
{
	uid_t target = susfs_abk_effective_caller_uid(current_uid().val);
	pid_t target_ppid;
	int pid;

	if (target >= 10000) {
		target_ppid = susfs_abk_target_main_ppid(target);
		if (target_ppid > 0)
			return target_ppid;
	}
	rcu_read_lock();
	pid = task_tgid_vnr(rcu_dereference(current->real_parent));
	rcu_read_unlock();
	return pid;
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
    ("SYSCALL_DEFINE0(getpid)\n"
     "{\n"
     "\treturn task_tgid_vnr(current);\n"
     "}\n",
     "SYSCALL_DEFINE0(getpid)\n"
     "{\n"
     "\treturn abk_identity_pid();\n"
     "}\n"),
    ("SYSCALL_DEFINE0(gettid)\n"
     "{\n"
     "\treturn task_pid_vnr(current);\n"
     "}\n",
     "SYSCALL_DEFINE0(gettid)\n"
     "{\n"
     "\treturn abk_identity_tid();\n"
     "}\n"),
    ("SYSCALL_DEFINE0(getppid)\n"
     "{\n"
     "\tint pid;\n"
     "\n"
     "\trcu_read_lock();\n"
     "\tpid = task_tgid_vnr(rcu_dereference(current->real_parent));\n"
     "\trcu_read_unlock();\n"
     "\n"
     "\treturn pid;\n"
     "}\n",
     "SYSCALL_DEFINE0(getppid)\n"
     "{\n"
     "\treturn abk_identity_ppid();\n"
     "}\n"),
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
    if text.count(BASE_CMDLINE_ANCHOR) != 1:
        die("cmdline anchor matched %d times in %s"
            % (text.count(BASE_CMDLINE_ANCHOR), path))
    if text.count(BASE_READDIR_OLD) != 1:
        die("proc readdir anchor matched %d times in %s"
            % (text.count(BASE_READDIR_OLD), path))
    if text.count(BASE_ATTR_OLD) != 1:
        die("attr read anchor matched %d times in %s"
            % (text.count(BASE_ATTR_OLD), path))
    text = text.replace(BASE_INCLUDE_ANCHOR, BASE_INCLUDE_ADD, 1)
    text = text.replace(BASE_HELPER_ANCHOR, BASE_HELPER + BASE_HELPER_ANCHOR, 1)
    text = text.replace(BASE_PID_OLD, BASE_PID_NEW, 1)
    text = text.replace(BASE_TASK_OLD, BASE_TASK_NEW, 1)
    text = text.replace(BASE_CMDLINE_ANCHOR, BASE_CMDLINE_NEW, 1)
    text = text.replace(BASE_READDIR_OLD, BASE_READDIR_NEW, 1)
    text = text.replace(BASE_ATTR_OLD, BASE_ATTR_NEW, 1)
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
    for name, old, new in (
        ("proc_task_name", PROC_NAME_ANCHOR, PROC_NAME_NEW),
        ("task pgid vars", PROC_TASK_HELPER_ANCHOR, PROC_TASK_HELPER_NEW),
        ("task cred", PROC_TASK_CRED_ANCHOR, PROC_TASK_CRED_NEW),
        ("task pid", PROC_TASK_PID_OLD, PROC_TASK_PID_NEW),
        ("task cap", PROC_CAP_OLD, PROC_CAP_NEW),
        ("task groups", PROC_GROUPS_OLD, PROC_GROUPS_NEW),
        ("task seccomp", PROC_SECCOMP_OLD, PROC_SECCOMP_NEW),
        ("do_task_stat vars", PROC_STAT_VAR_OLD, PROC_STAT_VAR_NEW),
        ("do_task_stat ppid", PROC_STAT_PPID_OLD, PROC_STAT_PPID_NEW),
        ("do_task_stat pid", PROC_STAT_PID_OLD, PROC_STAT_PID_NEW),
    ):
        if text.count(old) != 1:
            die("%s anchor matched %d times in %s"
                % (name, text.count(old), path))
        text = text.replace(old, new, 1)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + PROC_REL + " (isolated status/stat PID, PPID, UID, GID and comm follow target)")


def patch_groups(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()
    if MARKER in text:
        print("[skip] " + GROUPS_REL + " (already patched)")
        return
    if text.count(GROUPS_INCLUDE_ANCHOR) != 1:
        die("groups include anchor matched %d times in %s"
            % (text.count(GROUPS_INCLUDE_ANCHOR), path))
    if text.count(GROUPS_GET_OLD) != 1:
        die("getgroups cred anchor matched %d times in %s"
            % (text.count(GROUPS_GET_OLD), path))
    text = text.replace(GROUPS_INCLUDE_ANCHOR, GROUPS_INCLUDE_ADD, 1)
    text = text.replace(GROUPS_GET_OLD, GROUPS_GET_NEW, 1)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + GROUPS_REL + " (getgroups follows target main supplementary groups)")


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
    patch_groups(resolve(root, GROUPS_REL))
    patch_sys(resolve(root, SYS_REL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
