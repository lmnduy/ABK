#!/usr/bin/env python3
"""ABK: per-app /proc process visibility and system-software full view.

Ordinary app UIDs (including isolated helpers) see only:
  * system-original processes (stock system/daemon executables, kernel threads),
  * apps in the global whitelist-template set W (and WebView/browser exemptions),
  * themselves.

Non-W app processes and root driver daemons whose executable lives on /data are
hidden.  Root/system UIDs, KernelSU-allowlisted apps and system/preinstalled app
software get the complete view.  The W/full-view UID table is published by the
HMA sync as policy mode 6: "6|<uid>|<flags>" with bit 0 = visible to ordinary
apps and bit 1 = full-view caller.

The process filter hooks proc_pid_readdir(), proc_pid_lookup() and
proc_pid_permission().  Raw /proc/kallsyms, /proc/modules, /proc/devices,
/proc/misc and /proc/config.gz remain protected by SELinux, as before.

Usage:
    patch_abk_proc_visible.py <kernel_root>
"""
import os
import sys

MARKER = "ABK_PROC_VISIBLE"
REL_SUSFS = os.path.join("fs", "susfs.c")
REL_HDR = os.path.join("include", "linux", "susfs.h")
REL_BASE = os.path.join("fs", "proc", "base.c")

HDR_ADD = (
    "\n"
    "/* ABK " + MARKER + " */\n"
    "struct file;\n"
    "bool susfs_abk_proc_filter_active(void);\n"
    "unsigned char susfs_abk_proc_uid_flags(uid_t uid);\n"
    "void susfs_abk_proc_commit(const unsigned char *flags);\n"
    "bool susfs_abk_file_on_data(struct file *file);\n"
    "#define ABK_PROC_FLAG_VISIBLE 1\n"
    "#define ABK_PROC_FLAG_FULL 2\n"
    "#define ABK_PROC_UID_BASE 10000U\n"
    "#define ABK_PROC_UID_COUNT 10000U\n"
)

SUSFS_HELPER = r'''/* ABK_PROC_VISIBLE: global /proc visibility/full-view UID table. */
static u8 abk_proc_uid_flags[ABK_PROC_UID_COUNT];
static bool abk_proc_filter_active;
static DEFINE_SPINLOCK(abk_proc_uid_flags_lock);
static dev_t abk_proc_data_dev;

static void abk_proc_record_data_dev(void)
{
	struct path kp;

	if (abk_proc_data_dev)
		return;
	if (!kern_path("/data", LOOKUP_FOLLOW, &kp)) {
		if (kp.dentry && kp.dentry->d_inode)
			abk_proc_data_dev = kp.dentry->d_inode->i_sb->s_dev;
		path_put(&kp);
	}
}

bool susfs_abk_proc_filter_active(void)
{
	return READ_ONCE(abk_proc_filter_active);
}

unsigned char susfs_abk_proc_uid_flags(uid_t uid)
{
	unsigned int app = (unsigned int)uid % 100000U;
	unsigned long flags;
	unsigned char value = 0;

	if (app < ABK_PROC_UID_BASE ||
	    app >= ABK_PROC_UID_BASE + ABK_PROC_UID_COUNT)
		return 0;
	if (!READ_ONCE(abk_proc_filter_active))
		return 0;
	spin_lock_irqsave(&abk_proc_uid_flags_lock, flags);
	value = abk_proc_uid_flags[app - ABK_PROC_UID_BASE];
	spin_unlock_irqrestore(&abk_proc_uid_flags_lock, flags);
	return value;
}

void susfs_abk_proc_commit(const unsigned char *flags)
{
	unsigned long irq;

	if (!flags)
		return;
	abk_proc_record_data_dev();
	spin_lock_irqsave(&abk_proc_uid_flags_lock, irq);
	memcpy(abk_proc_uid_flags, flags, sizeof(abk_proc_uid_flags));
	WRITE_ONCE(abk_proc_filter_active, true);
	spin_unlock_irqrestore(&abk_proc_uid_flags_lock, irq);
}

bool susfs_abk_file_on_data(struct file *file)
{
	struct vfsmount *mnt;
	const char *type;

	if (!file || !file->f_path.mnt)
		return false;
	mnt = file->f_path.mnt;
	if (!mnt->mnt_sb)
		return false;
	if (abk_proc_data_dev)
		return mnt->mnt_sb->s_dev == abk_proc_data_dev;
	type = mnt->mnt_sb->s_type ? mnt->mnt_sb->s_type->name : NULL;
	if (type && !strcmp(type, "f2fs"))
		return true;
	return false;
}

'''

LOADER_DECL_OLD = "\tint failed = 0;   /* rule exists but could not be installed */\n"
LOADER_DECL_NEW = (
    LOADER_DECL_OLD
    + "\tu8 *abk_proc_new = NULL;\n"
    + "\tbool abk_proc_saw = false;\n"
)

MODE5_OLD = (
    "\t\tif (mode == 5) {\n"
    "\t\t\tif (uid >= 10000 && *target)\n"
    "\t\t\t\tabk_iso_pkg_upsert(target, (uid_t)uid);\n"
    "\t\t\tapplied++;\n"
    "\t\t\tline = next;\n"
    "\t\t\tcontinue;\n"
    "\t\t}\n"
)
MODE6_NEW = (
    "\t\tif (mode == 6) {\n"
    "\t\t\tunsigned int abk_flags = (unsigned int)simple_strtoul(target, NULL, 10);\n"
    "\t\t\tunsigned int abk_app;\n"
    "\n"
    "\t\t\tif (!abk_proc_new) {\n"
    "\t\t\t\tabk_proc_new = kvzalloc(ABK_PROC_UID_COUNT, GFP_KERNEL);\n"
    "\t\t\t\tif (!abk_proc_new) {\n"
    "\t\t\t\t\tfailed++;\n"
    "\t\t\t\t\tline = next;\n"
    "\t\t\t\t\tcontinue;\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
    "\t\t\tabk_app = (unsigned int)uid % 100000U;\n"
    "\t\t\tif (abk_app >= ABK_PROC_UID_BASE &&\n"
    "\t\t\t    abk_app < ABK_PROC_UID_BASE + ABK_PROC_UID_COUNT)\n"
    "\t\t\t\tabk_proc_new[abk_app - ABK_PROC_UID_BASE] = (u8)(abk_flags & 3U);\n"
    "\t\t\tabk_proc_saw = true;\n"
    "\t\t\tapplied++;\n"
    "\t\t\tline = next;\n"
    "\t\t\tcontinue;\n"
    "\t\t}\n"
)

LOADER_END_OLD = (
    "\tkvfree(buf);\n"
    "\tSUSFS_LOGI(\"policy: applied %d, deferred %d, failed %d\\n\", "
    "applied, deferred, failed);\n"
)
LOADER_END_ADD = (
    "\tif (abk_proc_new) {\n"
    "\t\tif (abk_proc_saw)\n"
    "\t\t\tsusfs_abk_proc_commit(abk_proc_new);\n"
    "\t\tkvfree(abk_proc_new);\n"
    "\t}\n"
)

BASE_HELPER = r'''#if defined(CONFIG_KSU_SUSFS) && defined(CONFIG_KSU_SUSFS_SUS_PATH)
struct abk_proc_view {
	uid_t eff;
	bool active;
	bool full;
};

#if IS_ENABLED(CONFIG_KSU)
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
#endif

static bool abk_proc_root_comm(const char *comm)
{
	static const char *const tokens[] = {
		"ksu", "susfs", "magisk", "apatch", "kernelpatch", "kpatch",
		"zygisk", "lsposed", "ksud", "kernelsu"
	};
	unsigned int i;

	if (!strcmp(comm, "su") || !strcmp(comm, "scene-daemon") ||
	    !strcmp(comm, "droidspaces") || !strcmp(comm, "zn-daemon"))
		return true;
	for (i = 0; i < ARRAY_SIZE(tokens); i++)
		if (strstr(comm, tokens[i]))
			return true;
	return false;
}

static void abk_proc_view_init(struct abk_proc_view *view)
{
	uid_t real = current_uid().val;
	uid_t eff;
	unsigned char flags;

	view->active = false;
	view->full = true;
	view->eff = real;
	if (!susfs_abk_proc_filter_active())
		return;

	view->active = true;
	eff = susfs_abk_effective_caller_uid(real);
	view->eff = eff;
	view->full = (real < 10000 || eff < 10000);
	if (view->full)
		return;

	flags = susfs_abk_proc_uid_flags(real);
	if (!(flags & ABK_PROC_FLAG_FULL))
		flags = susfs_abk_proc_uid_flags(eff);
	if (flags & ABK_PROC_FLAG_FULL) {
		view->full = true;
		return;
	}
#if IS_ENABLED(CONFIG_KSU)
	if (__ksu_is_allow_uid_for_current(real) ||
	    __ksu_is_allow_uid_for_current(eff))
		view->full = true;
#endif
}

static bool abk_proc_task_visible(struct task_struct *task,
				  const struct abk_proc_view *view)
{
	uid_t tuid;
	unsigned int appid;

	if (!view->active || view->full)
		return true;
	if (!task)
		return false;
	if (task->group_leader == current->group_leader)
		return true;

	tuid = task_uid(task).val;
	if (tuid < 10000) {
		char comm[TASK_COMM_LEN];
		struct file *exe;
		bool on_data = false;

		strscpy(comm, task->comm, sizeof(comm));
		if (abk_proc_root_comm(comm))
			return false;
		exe = get_task_exe_file(task);
		if (exe) {
			on_data = susfs_abk_file_on_data(exe);
			fput(exe);
		}
		return !on_data;
	}

	appid = (unsigned int)tuid % 100000U;
	if (appid >= 90000U && appid <= 99999U) {
		uid_t puid = 0;

		rcu_read_lock();
		if (task->real_parent)
			puid = task_uid(task->real_parent).val;
		rcu_read_unlock();
		if (puid == view->eff)
			return true;
		if (puid < 10000)
			return false;
		return (susfs_abk_proc_uid_flags(puid) &
			ABK_PROC_FLAG_VISIBLE) != 0;
	}

	if (tuid == view->eff)
		return true;
	return (susfs_abk_proc_uid_flags(tuid) &
		ABK_PROC_FLAG_VISIBLE) != 0;
}
#else
struct abk_proc_view {
	int unused;
};

static inline void abk_proc_view_init(struct abk_proc_view *view)
{
	view->unused = 0;
}

static inline bool abk_proc_task_visible(struct task_struct *task,
					 const struct abk_proc_view *view)
{
	(void)task;
	(void)view;
	return true;
}
#endif
'''

PERMISSION_OLD = (
    "\ttask = get_proc_task(inode);\n"
    "\tif (!task)\n"
    "\t\treturn -ESRCH;\n"
    "\thas_perms = has_pid_permissions(fs_info, task, HIDEPID_NO_ACCESS);\n"
)
PERMISSION_NEW = (
    "\ttask = get_proc_task(inode);\n"
    "\tif (!task)\n"
    "\t\treturn -ESRCH;\n"
    "\t{\n"
    "\t\tstruct abk_proc_view abk_view;\n"
    "\n"
    "\t\tabk_proc_view_init(&abk_view);\n"
    "\t\tif (!abk_proc_task_visible(task, &abk_view)) {\n"
    "\t\t\tput_task_struct(task);\n"
    "\t\t\treturn -ENOENT;\n"
    "\t\t}\n"
    "\t}\n"
    "\thas_perms = has_pid_permissions(fs_info, task, HIDEPID_NO_ACCESS);\n"
)

READDIR_HEAD_OLD = (
    "\tstruct pid_namespace *ns = proc_pid_ns(file_inode(file)->i_sb);\n"
    "\tloff_t pos = ctx->pos;\n"
)
READDIR_HEAD_NEW = (
    "\tstruct pid_namespace *ns = proc_pid_ns(file_inode(file)->i_sb);\n"
    "\tstruct abk_proc_view abk_view;\n"
    "\tloff_t pos = ctx->pos;\n"
    "\n"
    "\tabk_proc_view_init(&abk_view);\n"
)

READDIR_LOOP_OLD = (
    "\t\tif (!has_pid_permissions(fs_info, iter.task, HIDEPID_INVISIBLE))\n"
    "\t\t\tcontinue;\n"
    "\n"
    "\t\tlen = snprintf(name, sizeof(name), \"%u\", iter.tgid);\n"
)
READDIR_LOOP_NEW = (
    "\t\tif (!has_pid_permissions(fs_info, iter.task, HIDEPID_INVISIBLE))\n"
    "\t\t\tcontinue;\n"
    "\t\tif (!abk_proc_task_visible(iter.task, &abk_view))\n"
    "\t\t\tcontinue;\n"
    "\n"
    "\t\tlen = snprintf(name, sizeof(name), \"%u\", iter.tgid);\n"
)

LOOKUP_OLD = (
    "\t/* Limit procfs to only ptraceable tasks */\n"
    "\tif (fs_info->hide_pid == HIDEPID_NOT_PTRACEABLE) {\n"
    "\t\tif (!has_pid_permissions(fs_info, task, HIDEPID_NO_ACCESS))\n"
    "\t\t\tgoto out_put_task;\n"
    "\t}\n"
    "\n"
    "\tresult = proc_pid_instantiate(dentry, task, NULL);\n"
)
LOOKUP_NEW = (
    "\t/* Limit procfs to only ptraceable tasks */\n"
    "\tif (fs_info->hide_pid == HIDEPID_NOT_PTRACEABLE) {\n"
    "\t\tif (!has_pid_permissions(fs_info, task, HIDEPID_NO_ACCESS))\n"
    "\t\t\tgoto out_put_task;\n"
    "\t}\n"
    "\t{\n"
    "\t\tstruct abk_proc_view abk_view;\n"
    "\n"
    "\t\tabk_proc_view_init(&abk_view);\n"
    "\t\tif (!abk_proc_task_visible(task, &abk_view))\n"
    "\t\t\tgoto out_put_task;\n"
    "\t}\n"
    "\n"
    "\tresult = proc_pid_instantiate(dentry, task, NULL);\n"
)

PID_GETATTR_OLD = (
    "int pid_getattr(struct user_namespace *mnt_userns, const struct path *path,\n"
    "\t\tstruct kstat *stat, u32 request_mask, unsigned int query_flags)\n"
    "{\n"
    "\tstruct inode *inode = d_inode(path->dentry);\n"
    "\tstruct proc_fs_info *fs_info = proc_sb_info(inode->i_sb);\n"
    "\tstruct task_struct *task;\n"
    "\n"
    "\tgeneric_fillattr(&init_user_ns, inode, stat);\n"
    "\n"
    "\tstat->uid = GLOBAL_ROOT_UID;\n"
    "\tstat->gid = GLOBAL_ROOT_GID;\n"
    "\trcu_read_lock();\n"
    "\ttask = pid_task(proc_pid(inode), PIDTYPE_PID);\n"
    "\tif (task) {\n"
    "\t\tif (!has_pid_permissions(fs_info, task, HIDEPID_INVISIBLE)) {\n"
    "\t\t\trcu_read_unlock();\n"
    "\t\t\t/*\n"
    "\t\t\t * This doesn't prevent learning whether PID exists,\n"
    "\t\t\t * it only makes getattr() consistent with readdir().\n"
    "\t\t\t */\n"
    "\t\t\treturn -ENOENT;\n"
    "\t\t}\n"
    "\t\ttask_dump_owner(task, inode->i_mode, &stat->uid, &stat->gid);\n"
    "\t}\n"
    "\trcu_read_unlock();\n"
    "\treturn 0;\n"
    "}\n"
)

PID_GETATTR_NEW = (
    "int pid_getattr(struct user_namespace *mnt_userns, const struct path *path,\n"
    "\t\tstruct kstat *stat, u32 request_mask, unsigned int query_flags)\n"
    "{\n"
    "\tstruct inode *inode = d_inode(path->dentry);\n"
    "\tstruct proc_fs_info *fs_info = proc_sb_info(inode->i_sb);\n"
    "\tstruct task_struct *task;\n"
    "\n"
    "\tgeneric_fillattr(&init_user_ns, inode, stat);\n"
    "\n"
    "\tstat->uid = GLOBAL_ROOT_UID;\n"
    "\tstat->gid = GLOBAL_ROOT_GID;\n"
    "\trcu_read_lock();\n"
    "\ttask = pid_task(proc_pid(inode), PIDTYPE_PID);\n"
    "\tif (task)\n"
    "\t\tget_task_struct(task);\n"
    "\trcu_read_unlock();\n"
    "\tif (!task)\n"
    "\t\treturn 0;\n"
    "\n"
    "\t{\n"
    "\t\tstruct abk_proc_view abk_view;\n"
    "\n"
    "\t\tabk_proc_view_init(&abk_view);\n"
    "\t\tif (!abk_proc_task_visible(task, &abk_view)) {\n"
    "\t\t\tput_task_struct(task);\n"
    "\t\t\treturn -ENOENT;\n"
    "\t\t}\n"
    "\t}\n"
    "\n"
    "\trcu_read_lock();\n"
    "\tif (!has_pid_permissions(fs_info, task, HIDEPID_INVISIBLE)) {\n"
    "\t\trcu_read_unlock();\n"
    "\t\tput_task_struct(task);\n"
    "\t\treturn -ENOENT;\n"
    "\t}\n"
    "\ttask_dump_owner(task, inode->i_mode, &stat->uid, &stat->gid);\n"
    "\trcu_read_unlock();\n"
    "\tput_task_struct(task);\n"
    "\treturn 0;\n"
    "}\n"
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


def load(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def save(path, text):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def insert_after_line(text, token, addition, path):
    lines = text.splitlines(keepends=True)
    out = []
    done = False
    for line in lines:
        out.append(line)
        if not done and token in line:
            out.append(addition)
            done = True
    if not done:
        die("line anchor not found: " + token + " in " + path)
    return "".join(out)


def replace_unique(text, old, new, path, label):
    count = text.count(old)
    if count != 1:
        die("anchor '%s' matched %d times (expected 1) in %s" % (label, count, path))
    return text.replace(old, new, 1)


def patch_header(path):
    text = load(path)
    if MARKER in text:
        return
    token = "pid_t susfs_abk_target_main_pid(uid_t uid);"
    if token not in text:
        token = "bool susfs_uid_is_hidden_from(uid_t uid, uid_t caller);"
    if token not in text:
        die("header anchor not found in " + path)
    text = insert_after_line(text, token, HDR_ADD, path)
    save(path, text)


def patch_susfs(path):
    text = load(path)
    if MARKER in text:
        return

    if "#include <linux/mount.h>" not in text:
        anchor = "#include <linux/fs.h>\n"
        if text.count(anchor) < 1:
            anchor = "#include <linux/namei.h>\n"
        if text.count(anchor) < 1:
            die("susfs.c include anchor not found in " + path)
        text = text.replace(
            anchor,
            anchor + "#include <linux/mount.h> /* ABK " + MARKER + " */\n",
            1,
        )

    loader = "static int susfs_load_policy_file(void)\n"
    text = replace_unique(
        text, loader, SUSFS_HELPER + loader, path, "susfs_load_policy_file"
    )
    text = replace_unique(
        text, LOADER_DECL_OLD, LOADER_DECL_NEW, path, "loader declarations"
    )
    text = replace_unique(
        text, MODE5_OLD, MODE5_OLD + MODE6_NEW, path, "mode 5 policy block"
    )
    text = replace_unique(
        text, LOADER_END_OLD, LOADER_END_ADD + LOADER_END_OLD, path,
        "loader end block",
    )
    save(path, text)


def patch_base(path):
    text = load(path)
    if MARKER in text:
        return

    if "#include <linux/susfs.h>" not in text:
        anchor = "#include <linux/capability.h>\n"
        if text.count(anchor) != 1:
            die("base.c capability include anchor count != 1 in " + path)
        text = text.replace(
            anchor,
            anchor
            + "#if defined(CONFIG_KSU_SUSFS) && defined(CONFIG_KSU_SUSFS_SUS_PATH)\n"
            + "#include <linux/susfs.h> /* ABK " + MARKER + " */\n"
            + "#endif\n",
            1,
        )

    helper_anchor = (
        "static int proc_pid_permission(struct user_namespace *mnt_userns,\n"
    )
    text = replace_unique(
        text, helper_anchor, BASE_HELPER + "\n" + helper_anchor, path,
        "proc_pid_permission declaration",
    )
    text = replace_unique(
        text, PERMISSION_OLD, PERMISSION_NEW, path, "proc_pid_permission body"
    )
    text = replace_unique(
        text, READDIR_HEAD_OLD, READDIR_HEAD_NEW, path, "proc_pid_readdir head"
    )
    text = replace_unique(
        text, READDIR_LOOP_OLD, READDIR_LOOP_NEW, path, "proc_pid_readdir loop"
    )
    text = replace_unique(
        text, LOOKUP_OLD, LOOKUP_NEW, path, "proc_pid_lookup body"
    )
    text = replace_unique(
        text, PID_GETATTR_OLD, PID_GETATTR_NEW, path, "pid_getattr body"
    )
    save(path, text)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_proc_visible.py <kernel_root>\n")
        return 2

    root = sys.argv[1]
    hdr = resolve(root, REL_HDR)
    susfs = resolve(root, REL_SUSFS)
    base = resolve(root, REL_BASE)

    patch_header(hdr)
    patch_susfs(susfs)
    patch_base(base)

    for path in (hdr, susfs, base):
        text = load(path)
        if MARKER not in text:
            die("verification failed: marker missing in " + path)
    for path in (hdr, susfs):
        text = load(path)
        for token in (
            "susfs_abk_proc_filter_active",
            "susfs_abk_proc_uid_flags",
            "susfs_abk_proc_commit",
        ):
            if token not in text:
                die("verification failed: %s missing in %s" % (token, path))
    base_text = load(base)
    for token in (
        "abk_proc_view_init",
        "abk_proc_task_visible",
        "ABK_PROC_FLAG_FULL",
    ):
        if token not in base_text:
            die("verification failed: %s missing in %s" % (token, base))

    print("[patch] /proc process visibility: system-original + whitelist W + self; "
          "system/preinstalled, root and KSU-allowlisted callers get the full view")
    return 0


if __name__ == "__main__":
    sys.exit(main())
