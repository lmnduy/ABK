#!/usr/bin/env python3
"""ABK: map isolated/app-zygote worker UIDs back to their target app.

Isolated workers run with UID 90000-99999 (app zygote / isolated_app), while
HMA's per-target SUID/SUSFS policies are keyed by the target app's normal UID.
  * getpriority()/setpriority() hidden-UID lookup
  * per-target sus_path hide_from
therefore did not apply to those workers.

This patcher adds a small target-package -> target-UID table to the kernel.
The table is populated by HMA's existing policy-file loader using mode 5 lines:
    5|<target_uid>|<target_package>
The worker's package is read from its argv[0] (set by Android to
"<package>:<processed name>"), and the effective caller UID is the mapped target
UID.  App-zygote workers also have the app zygote as real_parent, which is used
as a fallback.  No Java-side process-name changes are needed.

Usage:
    patch_abk_isolated_target.py <kernel_root>
"""
import os
import sys

MARKER = "ABK_ISOLATED_TARGET"
SRC_REL = os.path.join("fs", "susfs.c")
HDR_REL = os.path.join("include", "linux", "susfs.h")

HELPER_ANCHOR = "static bool susfs_sus_path_uid_is_allowed(struct inode *inode) {\n"
HDR_ANCHOR = "bool susfs_uid_is_hidden_from(uid_t uid, uid_t caller); /* ABK SUSFS_HIDDEN_UID_FROM_ABK */\n"

HELPER = r'''
/* ABK_ISOLATED_TARGET_ABK: make HMA per-target UID/path policy apply to
 * isolated/app-zygote workers.  The target-package -> target-UID table is
 * loaded from HMA's policy file (mode 5).  The current process name is read
 * from argv[0] with copy_from_user_nofault (no fault/sleep in path lookup). */
#define ABK_ISO_PKG_MAX 128
#define ABK_ISO_PKG_HASH 256
struct abk_iso_pkg_entry {
	struct hlist_node node;
	char pkg[ABK_ISO_PKG_MAX];
	uid_t target_uid;
};
static struct hlist_head abk_iso_pkg_table[ABK_ISO_PKG_HASH];
static DEFINE_MUTEX(abk_iso_pkg_mutex);

static unsigned int abk_iso_pkg_hash(const char *pkg)
{
	unsigned int h = 0;
	while (*pkg)
		h = h * 131 + (unsigned char)*pkg++;
	return h & (ABK_ISO_PKG_HASH - 1);
}

static void abk_iso_pkg_upsert(const char *pkg, uid_t target_uid)
{
	struct abk_iso_pkg_entry *entry;
	unsigned int h;

	if (!pkg || !*pkg || target_uid < 10000)
		return;
	h = abk_iso_pkg_hash(pkg);
	mutex_lock(&abk_iso_pkg_mutex);
	hlist_for_each_entry(entry, &abk_iso_pkg_table[h], node) {
		if (!strcmp(entry->pkg, pkg)) {
			WRITE_ONCE(entry->target_uid, target_uid);
			mutex_unlock(&abk_iso_pkg_mutex);
			return;
		}
	}
	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (entry) {
		strscpy(entry->pkg, pkg, sizeof(entry->pkg));
		entry->target_uid = target_uid;
		hlist_add_head_rcu(&entry->node, &abk_iso_pkg_table[h]);
	}
	mutex_unlock(&abk_iso_pkg_mutex);
}

static uid_t abk_iso_pkg_lookup(const char *pkg)
{
	struct abk_iso_pkg_entry *entry;
	uid_t target = 0;
	unsigned int h = abk_iso_pkg_hash(pkg);

	rcu_read_lock();
	hlist_for_each_entry_rcu(entry, &abk_iso_pkg_table[h], node) {
		if (!strcmp(entry->pkg, pkg)) {
			target = READ_ONCE(entry->target_uid);
			break;
		}
	}
	rcu_read_unlock();
	return target;
}

static int abk_iso_current_pkg(char *out, size_t out_len)
{
	struct mm_struct *mm = current->mm;
	char buf[ABK_ISO_PKG_MAX];
	int i;

	if (!mm || !mm->arg_start || !out_len)
		return 0;
	if (copy_from_user_nofault(buf, (void __user *)mm->arg_start,
				   sizeof(buf) - 1))
		return 0;
	buf[sizeof(buf) - 1] = '\0';
	for (i = 0; i < (int)out_len - 1 && buf[i] && buf[i] != ':'; i++)
		out[i] = buf[i];
	out[i] = '\0';
	return i > 0;
}

static int abk_iso_task_pkg(struct task_struct *task, char *out,
			    size_t out_len)
{
	struct mm_struct *mm;
	unsigned long arg_start;
	char buf[ABK_ISO_PKG_MAX];
	int got, i;

	if (!task || !out_len)
		return 0;
	mm = get_task_mm(task);
	if (!mm)
		return 0;
	spin_lock(&mm->arg_lock);
	arg_start = mm->arg_start;
	spin_unlock(&mm->arg_lock);
	if (!arg_start) {
		mmput(mm);
		return 0;
	}
	got = access_remote_vm(mm, arg_start, buf, sizeof(buf) - 1,
			       FOLL_ANON);
	mmput(mm);
	if (got <= 0)
		return 0;
	buf[got] = '\0';
	for (i = 0; i < (int)out_len - 1 && buf[i] && buf[i] != ':'; i++)
		out[i] = buf[i];
	out[i] = '\0';
	return i > 0;
}

static uid_t abk_iso_parent_target_uid(void)
{
	struct task_struct *parent;
	uid_t uid = 0;

	rcu_read_lock();
	parent = rcu_dereference(current->real_parent);
	if (parent) {
		uid = __kuid_val(task_uid(parent));
		/* system zygote (0) and another isolated worker are not target apps */
		if (uid < 10000 || (uid >= 90000 && uid <= 99999))
			uid = 0;
	}
	rcu_read_unlock();
	return uid;
}

#define ABK_ISO_UID_FIRST 90000
#define ABK_ISO_UID_SLOTS 10000
static uid_t abk_iso_target_uid[ABK_ISO_UID_SLOTS];

void susfs_abk_note_isolated_target(uid_t iso, uid_t target)
{
	if (iso < ABK_ISO_UID_FIRST ||
	    iso >= ABK_ISO_UID_FIRST + ABK_ISO_UID_SLOTS)
		return;
	if (target < 10000)
		return;
	WRITE_ONCE(abk_iso_target_uid[iso - ABK_ISO_UID_FIRST], target);
}

uid_t susfs_abk_effective_caller_uid(uid_t caller)
{
	char pkg[ABK_ISO_PKG_MAX];
	uid_t target;

	if (caller < 90000 || caller > 99999)
		return caller;
	if (abk_iso_current_pkg(pkg, sizeof(pkg))) {
		target = abk_iso_pkg_lookup(pkg);
		if (target >= 10000) {
			susfs_abk_note_isolated_target(caller, target);
			return target;
		}
	}
	target = abk_iso_parent_target_uid();
	if (target >= 10000) {
		susfs_abk_note_isolated_target(caller, target);
		return target;
	}
	return caller;
}

uid_t susfs_abk_target_uid_for_task(struct task_struct *task)
{
	uid_t iso = __kuid_val(task_uid(task));
	uid_t target;
	char pkg[ABK_ISO_PKG_MAX];

	if (iso < ABK_ISO_UID_FIRST ||
	    iso >= ABK_ISO_UID_FIRST + ABK_ISO_UID_SLOTS)
		return iso;
	target = READ_ONCE(abk_iso_target_uid[iso - ABK_ISO_UID_FIRST]);
	if (target >= 10000)
		return target;
	if (abk_iso_task_pkg(task, pkg, sizeof(pkg))) {
		target = abk_iso_pkg_lookup(pkg);
		if (target >= 10000) {
			susfs_abk_note_isolated_target(iso, target);
			return target;
		}
	}
	return 0;
}

/* ABK target-main identity snapshot: a normal target app main thread reports
 * its own PID/PPID/comm once through Binder.  Isolated workers of that UID
 * then present the same PID/PPID/comm to app/system readers, while
 * system/root continue to read the real isolated task values directly. */
#define ABK_TARGET_UID_FIRST 10000
#define ABK_TARGET_UID_SLOTS 10000
static pid_t abk_target_main_pid[ABK_TARGET_UID_SLOTS];
static pid_t abk_target_main_ppid[ABK_TARGET_UID_SLOTS];
static char abk_target_main_comm[ABK_TARGET_UID_SLOTS][TASK_COMM_LEN];
static char abk_target_main_cmd[ABK_TARGET_UID_SLOTS][64];
static const struct cred *abk_target_main_cred[ABK_TARGET_UID_SLOTS];
static u32 abk_target_main_secid[ABK_TARGET_UID_SLOTS];
static u32 abk_target_seccomp_mode[ABK_TARGET_UID_SLOTS];
static int abk_target_seccomp_filters[ABK_TARGET_UID_SLOTS];
static u32 abk_target_no_new_privs[ABK_TARGET_UID_SLOTS];

void susfs_abk_note_target_main(uid_t uid, pid_t pid, pid_t ppid,
				const char *comm)
{
	unsigned int idx;
	char pkg[ABK_ISO_PKG_MAX];

	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS || pid <= 0)
		return;
	idx = uid - ABK_TARGET_UID_FIRST;
	WRITE_ONCE(abk_target_main_pid[idx], pid);
	WRITE_ONCE(abk_target_main_ppid[idx], ppid);
	if (comm)
		strscpy(abk_target_main_comm[idx], comm, TASK_COMM_LEN);
	if (abk_iso_current_pkg(pkg, sizeof(pkg)))
		strscpy(abk_target_main_cmd[idx], pkg, sizeof(abk_target_main_cmd[idx]));
	{
		const struct cred *cur = current_cred();
		const struct cred *newcred = get_cred(cur);
		const struct cred *oldcred = xchg(&abk_target_main_cred[idx], newcred);
		u32 secid = 0;

		if (oldcred)
			put_cred(oldcred);
		security_cred_getsecid(cur, &secid);
		WRITE_ONCE(abk_target_main_secid[idx], secid);
#ifdef CONFIG_SECCOMP
		WRITE_ONCE(abk_target_seccomp_mode[idx], current->seccomp.mode);
#ifdef CONFIG_SECCOMP_FILTER
		WRITE_ONCE(abk_target_seccomp_filters[idx],
			   atomic_read(&current->seccomp.filter_count));
#endif
#endif
		WRITE_ONCE(abk_target_no_new_privs[idx],
			   task_no_new_privs(current) ? 1 : 0);
	}
}

pid_t susfs_abk_target_main_pid(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return 0;
	return READ_ONCE(abk_target_main_pid[uid - ABK_TARGET_UID_FIRST]);
}

pid_t susfs_abk_target_main_ppid(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return 0;
	return READ_ONCE(abk_target_main_ppid[uid - ABK_TARGET_UID_FIRST]);
}

const char *susfs_abk_target_main_comm(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return NULL;
	return abk_target_main_comm[uid - ABK_TARGET_UID_FIRST];
}

const char *susfs_abk_target_main_cmd(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return NULL;
	return abk_target_main_cmd[uid - ABK_TARGET_UID_FIRST];
}

const struct cred *susfs_abk_target_main_cred(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return NULL;
	return READ_ONCE(abk_target_main_cred[uid - ABK_TARGET_UID_FIRST]);
}

u32 susfs_abk_target_main_secid(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return 0;
	return READ_ONCE(abk_target_main_secid[uid - ABK_TARGET_UID_FIRST]);
}

u32 susfs_abk_target_seccomp_mode(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return 0;
	return READ_ONCE(abk_target_seccomp_mode[uid - ABK_TARGET_UID_FIRST]);
}

int susfs_abk_target_seccomp_filters(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return 0;
	return READ_ONCE(abk_target_seccomp_filters[uid - ABK_TARGET_UID_FIRST]);
}

u32 susfs_abk_target_no_new_privs(uid_t uid)
{
	if (uid < ABK_TARGET_UID_FIRST ||
	    uid >= ABK_TARGET_UID_FIRST + ABK_TARGET_UID_SLOTS)
		return 0;
	return READ_ONCE(abk_target_no_new_privs[uid - ABK_TARGET_UID_FIRST]);
}
'''.replace("ASILATED", "ISOLATED")


def find_base(root):
    for base in (os.path.join(root, "common"), root):
        src = os.path.join(base, SRC_REL)
        hdr = os.path.join(base, HDR_REL)
        if os.path.isfile(src) and os.path.isfile(hdr):
            return base
    return None


def load(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def save(path, text):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_isolated_target.py <kernel_root>\n")
        sys.exit(2)
    base = find_base(sys.argv[1])
    if base is None:
        sys.stderr.write("kernel tree fs/susfs.c or include/linux/susfs.h not found\n")
        sys.exit(2)

    src_path = os.path.join(base, SRC_REL)
    hdr_path = os.path.join(base, HDR_REL)
    src = load(src_path)
    hdr = load(hdr_path)

    if MARKER in src:
        print("[ABK] isolated target mapping already patched: " + src_path)
        return

    if HELPER_ANCHOR not in src:
        sys.stderr.write("anchor not found in " + src_path + ": " + HELPER_ANCHOR.strip() + "\n")
        sys.exit(2)

    # Headers needed by the package-map / argv helper.
    includes = (
        "#include <linux/atomic.h>\n"
        "#include <linux/sched.h>\n"
        "#include <linux/sched/mm.h>\n"
        "#include <linux/sched/task.h>\n"
        "#include <linux/seccomp.h>\n"
        "#include <linux/cred.h>\n"
        "#include <linux/mm.h>\n"
        "#include <linux/slab.h>\n"
        "#include <linux/uaccess.h>\n"
        "#include <linux/list.h>\n"
        "#include <linux/rcupdate.h>\n"
        "#include <linux/security.h>\n"
        "#include <linux/spinlock.h>\n"
        "#include <linux/string.h>\n"
        "#include <linux/uidgid.h>\n"
    )
    first_include = src.find("#include <linux/")
    if first_include < 0:
        sys.stderr.write("no include anchor in " + src_path + "\n")
        sys.exit(2)
    src = src[:first_include] + includes + src[first_include:]
    proto_pos = src.find("\n", first_include + len(includes)) + 1
    src = (src[:proto_pos]
           + "static void abk_iso_pkg_upsert(const char *pkg, uid_t target_uid);\n"
           + src[proto_pos:])

    # Add the helper before the first per-target path predicate uses it.
    src = src.replace(HELPER_ANCHOR, HELPER + "\n" + HELPER_ANCHOR, 1)

    # Compute the effective caller once per predicate, not per hash entry.
    for old, new in (
        ("static bool susfs_sus_path_uid_is_allowed(struct inode *inode) {\n\tstruct st_susfs_sus_path_hlist *entry = NULL;\n\tbool allowed = false;\n",
         "static bool susfs_sus_path_uid_is_allowed(struct inode *inode) {\n\tstruct st_susfs_sus_path_hlist *entry = NULL;\n\tbool allowed = false;\n\tuid_t abk_caller_uid = susfs_abk_effective_caller_uid(current_uid().val);\n"),
        ("static bool susfs_sus_path_uid_is_denied(struct inode *inode) {\n\tstruct st_susfs_sus_path_hlist *entry = NULL;\n\tbool denied = false;\n",
         "static bool susfs_sus_path_uid_is_denied(struct inode *inode) {\n\tstruct st_susfs_sus_path_hlist *entry = NULL;\n\tbool denied = false;\n\tuid_t abk_caller_uid = susfs_abk_effective_caller_uid(current_uid().val);\n"),
    ):
        if old not in src:
            sys.stderr.write("function anchor not found in " + src_path + "\n")
            sys.exit(2)
        src = src.replace(old, new, 1)

    if src.count("(uid_t)entry->allowed_uid == current_uid().val") != 2:
        sys.stderr.write("expected exactly two per-target path comparisons in " + src_path + "\n")
        sys.exit(2)
    src = src.replace("(uid_t)entry->allowed_uid == current_uid().val",
                      "(uid_t)entry->allowed_uid == abk_caller_uid")

    if HDR_ANCHOR not in hdr:
        sys.stderr.write("header anchor not found in " + hdr_path + "\n")
        sys.exit(2)
    if "susfs_abk_effective_caller_uid" not in hdr:
        hdr = hdr.replace(HDR_ANCHOR, HDR_ANCHOR + "uid_t susfs_abk_effective_caller_uid(uid_t caller); /* ABK " + MARKER + " */\n", 1)
    if "susfs_abk_note_target_main" not in hdr:
        hdr = hdr.replace(
            "uid_t susfs_abk_effective_caller_uid(uid_t caller); /* ABK " + MARKER + " */\n",
            "uid_t susfs_abk_effective_caller_uid(uid_t caller); /* ABK " + MARKER + " */\n"
            "void susfs_abk_note_isolated_target(uid_t iso, uid_t target); /* ABK " + MARKER + " */\n"
            "uid_t susfs_abk_target_uid_for_task(struct task_struct *task); /* ABK " + MARKER + " */\n"
            "void susfs_abk_note_target_main(uid_t uid, pid_t pid, pid_t ppid, const char *comm); /* ABK " + MARKER + " */\n"
            "pid_t susfs_abk_target_main_pid(uid_t uid); /* ABK " + MARKER + " */\n"
            "pid_t susfs_abk_target_main_ppid(uid_t uid); /* ABK " + MARKER + " */\n"
            "const char *susfs_abk_target_main_comm(uid_t uid); /* ABK " + MARKER + " */\n"
            "const char *susfs_abk_target_main_cmd(uid_t uid); /* ABK " + MARKER + " */\n"
            "const struct cred *susfs_abk_target_main_cred(uid_t uid); /* ABK " + MARKER + " */\n"
            "u32 susfs_abk_target_main_secid(uid_t uid); /* ABK " + MARKER + " */\n"
            "u32 susfs_abk_target_seccomp_mode(uid_t uid); /* ABK " + MARKER + " */\n"
            "int susfs_abk_target_seccomp_filters(uid_t uid); /* ABK " + MARKER + " */\n"
            "u32 susfs_abk_target_no_new_privs(uid_t uid); /* ABK " + MARKER + " */\n",
            1
        )

    save(src_path, src)
    save(hdr_path, hdr)
    print("[ABK] isolated target mapping installed: package/UUID table + effective caller, " + src_path)


if __name__ == "__main__":
    main()
