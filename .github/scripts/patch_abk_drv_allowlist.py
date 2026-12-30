#!/usr/bin/env python3
"""ABK: hide non-baseline sysfs driver entries from ordinary application UIDs.

The 春秋 external-driver check probes only sysfs/devtmpfs metadata:
  /sys/module/<name>, /sys/dev/char/<major>:<minor>, /sys/class/input/<name>.
Existing ABK per-UID hide_from rules only cover entries that were present when
HMA synced.  This patch adds a small kernel-side allowlist, published by HMA as
policy modes 7/8/9, so entries that appear later (for example an LKM or device
node created after the last sync) are hidden from ordinary app UIDs as well.

Policy lines (uid field is unused and must be 0):
  7|0|<module-name>          allowed entry under /sys/module/
  8|0|<major>:<minor>        allowed entry under /sys/dev/char/
  9|0|<input-name>           allowed entry under /sys/class/input/
The allowlists are snapshotted from a clean baseline by HMA's susfs_sync.sh.
Root/system UIDs, KernelSU-authorized apps and HMA full-view apps keep the full
sysfs view.  The check is applied inside susfs_is_inode_sus_path() so lookup,
statx, readlink, open and getdents all share the same decision.

Usage:
    patch_abk_drv_allowlist.py <kernel_root>
"""
import os
import sys

MARKER = "ABK_DRV_ALLOWLIST"
OWNER_MARKER = "ABK_DRV_OWNER_HOOK"
REL_SUSFS = os.path.join("fs", "susfs.c")

INCLUDES = (
    "#include <linux/kernfs.h> /* " + MARKER + " */\n"
    "#include <linux/magic.h> /* " + MARKER + " */\n"
)

HELPER = r'''/* ABK_DRV_ALLOWLIST: dynamic sysfs driver-exposure allowlists.
 *
 * Policy modes 7/8/9 describe the sysfs entries that exist on a clean system.
 * Any other /sys/module, /sys/dev/char or /sys/class/input entry is hidden from
 * ordinary app UIDs through susfs_is_inode_sus_path().  The allowlist is
 * replaced atomically by each successful policy load; it is never freed while
 * a reader may hold a pointer (RCU).
 */
#define ABK_DRV_NAME_LEN 64
#define ABK_DRV_MODULE_MAX 1024
#define ABK_DRV_CHAR_MAX 1024
#define ABK_DRV_INPUT_MAX 512

struct abk_drv_allowlist {
	u32 nr_modules;
	u32 nr_chars;
	u32 nr_inputs;
	u32 chars[ABK_DRV_CHAR_MAX];
	char modules[ABK_DRV_MODULE_MAX][ABK_DRV_NAME_LEN];
	char inputs[ABK_DRV_INPUT_MAX][ABK_DRV_NAME_LEN];
};

static struct abk_drv_allowlist __rcu *abk_drv_allowlist_ptr;
static bool abk_drv_allowlist_active;
static DEFINE_MUTEX(abk_drv_allowlist_mutex);

static bool abk_drv_copy_name(char *dst, const char *src)
{
	size_t len;

	if (!src || !*src)
		return false;
	if (strchr(src, '/'))
		return false;
	len = strlen(src);
	if (len == 0 || len >= ABK_DRV_NAME_LEN)
		return false;
	memcpy(dst, src, len + 1);
	return true;
}

static bool abk_drv_allow_add_module(struct abk_drv_allowlist *p,
				     const char *name)
{
	u32 i;

	if (!p || !name || !*name)
		return false;
	for (i = 0; i < p->nr_modules; i++) {
		if (!strcmp(p->modules[i], name))
			return true;
	}
	if (p->nr_modules >= ABK_DRV_MODULE_MAX)
		return false;
	if (!abk_drv_copy_name(p->modules[p->nr_modules], name))
		return false;
	p->nr_modules++;
	return true;
}

static bool abk_drv_allow_add_input(struct abk_drv_allowlist *p,
				    const char *name)
{
	u32 i;

	if (!p || !name || !*name)
		return false;
	for (i = 0; i < p->nr_inputs; i++) {
		if (!strcmp(p->inputs[i], name))
			return true;
	}
	if (p->nr_inputs >= ABK_DRV_INPUT_MAX)
		return false;
	if (!abk_drv_copy_name(p->inputs[p->nr_inputs], name))
		return false;
	p->nr_inputs++;
	return true;
}

static bool abk_drv_parse_dev(const char *s, u32 *packed)
{
	u32 major = 0;
	u32 minor = 0;

	if (!s || !*s)
		return false;
	while (*s >= '0' && *s <= '9') {
		major = major * 10U + (u32)(*s - '0');
		if (major > 4095U)
			return false;
		s++;
	}
	if (*s != ':')
		return false;
	s++;
	if (*s < '0' || *s > '9')
		return false;
	while (*s >= '0' && *s <= '9') {
		minor = minor * 10U + (u32)(*s - '0');
		if (minor > 0xfffffU)
			return false;
		s++;
	}
	if (*s)
		return false;
	*packed = (major << 20) | minor;
	return true;
}

static bool abk_drv_allow_add_char(struct abk_drv_allowlist *p,
				   const char *dev)
{
	u32 packed;
	u32 i;

	if (!p || !abk_drv_parse_dev(dev, &packed))
		return false;
	for (i = 0; i < p->nr_chars; i++) {
		if (p->chars[i] == packed)
			return true;
	}
	if (p->nr_chars >= ABK_DRV_CHAR_MAX)
		return false;
	p->chars[p->nr_chars++] = packed;
	return true;
}

static void abk_drv_allow_commit(struct abk_drv_allowlist *newp)
{
	struct abk_drv_allowlist *old;

	if (!newp)
		return;
	mutex_lock(&abk_drv_allowlist_mutex);
	old = rcu_dereference_protected(abk_drv_allowlist_ptr,
					lockdep_is_held(&abk_drv_allowlist_mutex));
	rcu_assign_pointer(abk_drv_allowlist_ptr, newp);
	WRITE_ONCE(abk_drv_allowlist_active, true);
	mutex_unlock(&abk_drv_allowlist_mutex);
	synchronize_rcu();
	kvfree(old);
}

#if IS_ENABLED(CONFIG_KSU)
/* Defined later in this file by the isolated-target patch; declare it here
 * because abk_drv_current_is_filtered() is emitted before that definition. */
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
#endif

static bool abk_drv_current_is_filtered(void)
{
	uid_t real = current_uid().val;
	uid_t eff;

	if (!READ_ONCE(abk_drv_allowlist_active))
		return false;
	if (real < 10000)
		return false;
	/* Isolated workers inherit the effective caller used by the existing
	 * per-UID SUSFS path and /proc filters. */
	eff = susfs_abk_effective_caller_uid(real);
	if (eff < 10000)
		return false;
	if (susfs_abk_proc_uid_flags(real) & ABK_PROC_FLAG_FULL)
		return false;
	if (eff != real &&
	    (susfs_abk_proc_uid_flags(eff) & ABK_PROC_FLAG_FULL))
		return false;
#if IS_ENABLED(CONFIG_KSU)
	if (__ksu_is_allow_uid_for_current(real))
		return false;
	if (eff != real && __ksu_is_allow_uid_for_current(eff))
		return false;
#endif
	return true;
}

static bool abk_drv_module_allowed(const struct abk_drv_allowlist *p,
				   const char *name)
{
	u32 i;

	for (i = 0; i < p->nr_modules; i++) {
		if (!strcmp(p->modules[i], name))
			return true;
	}
	return false;
}

static bool abk_drv_char_allowed(const struct abk_drv_allowlist *p, u32 packed)
{
	u32 i;

	for (i = 0; i < p->nr_chars; i++) {
		if (p->chars[i] == packed)
			return true;
	}
	return false;
}

static bool abk_drv_input_allowed(const struct abk_drv_allowlist *p,
				  const char *name)
{
	u32 i;

	for (i = 0; i < p->nr_inputs; i++) {
		if (!strcmp(p->inputs[i], name))
			return true;
	}
	return false;
}

/* ABK_DRV_ALLOWLIST: ownership tracking for entries created directly by an
 * application process (for example uinput creating input/event devices, or a
 * driver registering a char device from an application ioctl).  An entry
 * whose creator UID matches the caller is never hidden from that caller.
 * Root/system-created entries are not tracked; they remain governed by the
 * baseline allowlist.
 */
#define ABK_DRV_OWNER_CHAR_MAX 512
#define ABK_DRV_OWNER_INPUT_MAX 256
#define ABK_DRV_OWNER_MODULE_MAX 128

struct abk_drv_owner_char {
	u32 major;
	u32 minor;
	u32 count;
	uid_t uid;
};

struct abk_drv_owner_name {
	char name[ABK_DRV_NAME_LEN];
	uid_t uid;
};

static struct abk_drv_owner_char abk_drv_owner_chars[ABK_DRV_OWNER_CHAR_MAX];
static u32 abk_drv_owner_char_nr;
static struct abk_drv_owner_name abk_drv_owner_inputs[ABK_DRV_OWNER_INPUT_MAX];
static u32 abk_drv_owner_input_nr;
static struct abk_drv_owner_name abk_drv_owner_modules[ABK_DRV_OWNER_MODULE_MAX];
static u32 abk_drv_owner_module_nr;
static DEFINE_SPINLOCK(abk_drv_owner_lock);

/* Use the same effective caller identity for recording and for filtering, so
 * isolated workers and their host app are treated as the same owner. */
static uid_t abk_drv_effective_caller_uid(void)
{
	return susfs_abk_effective_caller_uid(current_uid().val);
}

static void abk_drv_owner_char_drop_overlap(u32 major, u32 minor, u32 count)
{
	u32 i = 0;
	u32 end = minor + count; /* exclusive */

	while (i < abk_drv_owner_char_nr) {
		struct abk_drv_owner_char *e = &abk_drv_owner_chars[i];
		u32 eend = e->minor + e->count;
		bool overlaps = e->major == major &&
				minor < eend && e->minor < end;

		if (!overlaps) {
			i++;
			continue;
		}
		/* A successful cdev_add cannot overlap a live cdev, so an old
		 * overlapping entry belongs to a removed device. */
		abk_drv_owner_char_nr--;
		if (i != abk_drv_owner_char_nr)
			memmove(&abk_drv_owner_chars[i],
				&abk_drv_owner_chars[abk_drv_owner_char_nr],
				sizeof(abk_drv_owner_chars[0]));
	}
}

void susfs_abk_note_char_owner(dev_t dev, unsigned int count)
{
	u32 major = (u32)(dev >> 20);
	u32 minor = (u32)(dev & 0xfffffU);
	uid_t uid = abk_drv_effective_caller_uid();
	unsigned long flags;
	struct abk_drv_owner_char *e;

	if (!count)
		return;
	spin_lock_irqsave(&abk_drv_owner_lock, flags);
	abk_drv_owner_char_drop_overlap(major, minor, count);
	if (uid >= 10000) {
		if (abk_drv_owner_char_nr >= ABK_DRV_OWNER_CHAR_MAX) {
			memmove(&abk_drv_owner_chars[0],
				&abk_drv_owner_chars[1],
				(ABK_DRV_OWNER_CHAR_MAX - 1) *
				sizeof(abk_drv_owner_chars[0]));
			abk_drv_owner_char_nr = ABK_DRV_OWNER_CHAR_MAX - 1;
		}
		e = &abk_drv_owner_chars[abk_drv_owner_char_nr++];
		e->major = major;
		e->minor = minor;
		e->count = count;
		e->uid = uid;
	}
	spin_unlock_irqrestore(&abk_drv_owner_lock, flags);
}

void susfs_abk_forget_char_owner(dev_t dev, unsigned int count)
{
	u32 major = (u32)(dev >> 20);
	u32 minor = (u32)(dev & 0xfffffU);
	unsigned long flags;

	if (!count)
		return;
	spin_lock_irqsave(&abk_drv_owner_lock, flags);
	abk_drv_owner_char_drop_overlap(major, minor, count);
	spin_unlock_irqrestore(&abk_drv_owner_lock, flags);
}

static void abk_drv_owner_name_upsert(struct abk_drv_owner_name *tab,
				      u32 *nr, u32 max,
				      const char *name, uid_t uid)
{
	char tmp[ABK_DRV_NAME_LEN];
	unsigned long flags;
	u32 i;

	if (!abk_drv_copy_name(tmp, name))
		return;
	spin_lock_irqsave(&abk_drv_owner_lock, flags);
	for (i = 0; i < *nr; i++) {
		if (!strcmp(tab[i].name, tmp)) {
			if (uid >= 10000) {
				tab[i].uid = uid;
			} else {
				(*nr)--;
				if (i != *nr)
					memmove(&tab[i], &tab[*nr],
						sizeof(tab[0]));
			}
			spin_unlock_irqrestore(&abk_drv_owner_lock, flags);
			return;
		}
	}
	if (uid >= 10000) {
		if (*nr >= max) {
			memmove(&tab[0], &tab[1],
				(max - 1) * sizeof(tab[0]));
			*nr = max - 1;
		}
		memcpy(tab[*nr].name, tmp, sizeof(tab[*nr].name));
		tab[*nr].uid = uid;
		(*nr)++;
	}
	spin_unlock_irqrestore(&abk_drv_owner_lock, flags);
}

void susfs_abk_note_input_owner(const char *name)
{
	abk_drv_owner_name_upsert(abk_drv_owner_inputs,
				  &abk_drv_owner_input_nr,
				  ABK_DRV_OWNER_INPUT_MAX, name,
				  abk_drv_effective_caller_uid());
}

void susfs_abk_note_module_owner(const char *name)
{
	abk_drv_owner_name_upsert(abk_drv_owner_modules,
				  &abk_drv_owner_module_nr,
				  ABK_DRV_OWNER_MODULE_MAX, name,
				  abk_drv_effective_caller_uid());
}

static bool abk_drv_owner_char_matches(u32 packed, uid_t caller)
{
	u32 major = packed >> 20;
	u32 minor = packed & 0xfffffU;
	unsigned long flags;
	u32 i;
	bool ok = false;

	spin_lock_irqsave(&abk_drv_owner_lock, flags);
	for (i = 0; i < abk_drv_owner_char_nr; i++) {
		struct abk_drv_owner_char *e = &abk_drv_owner_chars[i];

		if (e->major == major && e->uid == caller &&
		    minor >= e->minor && minor - e->minor < e->count) {
			ok = true;
			break;
		}
	}
	spin_unlock_irqrestore(&abk_drv_owner_lock, flags);
	return ok;
}

static bool abk_drv_owner_name_matches(struct abk_drv_owner_name *tab,
				       u32 *nr, const char *name,
				       uid_t caller)
{
	unsigned long flags;
	u32 i;
	bool ok = false;

	spin_lock_irqsave(&abk_drv_owner_lock, flags);
	for (i = 0; i < *nr; i++) {
		if (tab[i].uid == caller && !strcmp(tab[i].name, name)) {
			ok = true;
			break;
		}
	}
	spin_unlock_irqrestore(&abk_drv_owner_lock, flags);
	return ok;
}

static bool abk_drv_sysfs_is_hidden(struct inode *inode)
{
	struct abk_drv_allowlist *p;
	struct kernfs_node *kn;
	struct kernfs_node *root_kn;
	struct kernfs_root *root;
	char path[160];
	char name[ABK_DRV_NAME_LEN];
	u32 packed = 0;
	int len;
	size_t n;
	bool hidden = false;
	uid_t owner_uid;

	if (!inode || !inode->i_sb || inode->i_sb->s_magic != SYSFS_MAGIC)
		return false;
	if (!abk_drv_current_is_filtered())
		return false;
	owner_uid = abk_drv_effective_caller_uid();
	kn = inode->i_private;
	if (!kn)
		return false;
	root = kernfs_root_from_sb(inode->i_sb);
	if (!root)
		return false;
	root_kn = kernfs_root_to_node(root);
	if (!root_kn)
		return false;
	len = kernfs_path_from_node(kn, root_kn, path, sizeof(path));
	if (len <= 0 || len >= (int)sizeof(path))
		return false;
	if (!strncmp(path, "/module/", 8)) {
		const char *s = path + 8;

		n = 0;
		while (s[n] && s[n] != '/' && n + 1 < sizeof(name)) {
			name[n] = s[n];
			n++;
		}
		name[n] = '\0';
		if (n == 0)
			return false;
		rcu_read_lock();
		p = rcu_dereference(abk_drv_allowlist_ptr);
		if (p)
			hidden = !abk_drv_module_allowed(p, name);
		rcu_read_unlock();
		if (hidden &&
		    abk_drv_owner_name_matches(abk_drv_owner_modules,
						&abk_drv_owner_module_nr,
						name, owner_uid))
			hidden = false;
		return hidden;
	}
	if (!strncmp(path, "/dev/char/", 10)) {
		const char *s = path + 10;

		n = 0;
		while (s[n] && s[n] != '/' && n + 1 < sizeof(name)) {
			name[n] = s[n];
			n++;
		}
		name[n] = '\0';
		if (n == 0 || (s[n] && s[n] != '/'))
			return false;
		if (!abk_drv_parse_dev(name, &packed))
			return false;
		rcu_read_lock();
		p = rcu_dereference(abk_drv_allowlist_ptr);
		if (p)
			hidden = !abk_drv_char_allowed(p, packed);
		rcu_read_unlock();
		if (hidden && abk_drv_owner_char_matches(packed, owner_uid))
			hidden = false;
		return hidden;
	}
	if (!strncmp(path, "/class/input/", 13)) {
		const char *s = path + 13;

		n = 0;
		while (s[n] && s[n] != '/' && n + 1 < sizeof(name)) {
			name[n] = s[n];
			n++;
		}
		name[n] = '\0';
		if (n == 0)
			return false;
		rcu_read_lock();
		p = rcu_dereference(abk_drv_allowlist_ptr);
		if (p)
			hidden = !abk_drv_input_allowed(p, name);
		rcu_read_unlock();
		if (hidden &&
		    abk_drv_owner_name_matches(abk_drv_owner_inputs,
						&abk_drv_owner_input_nr,
						name, owner_uid))
			hidden = false;
		return hidden;
	}
	return false;
}

'''

LOADER_ANCHOR = "static int susfs_load_policy_file(void)\n"

CHECK_OLD = (
    "\tif (susfs_is_uid_allowed_for_sus_path(uid))\n"
    "\t\treturn false;\n"
)
CHECK_NEW = (
    CHECK_OLD
    + "\n"
    + "\t/* ABK " + MARKER + ": hide non-baseline sysfs driver entries from app uids. */\n"
    + "\tif (abk_drv_sysfs_is_hidden(inode))\n"
    + "\t\treturn true;\n"
)

LOADER_DECL_OLD = (
    "\tint failed = 0;   /* rule exists but could not be installed */\n"
    "\tu8 *abk_proc_new = NULL;\n"
    "\tbool abk_proc_saw = false;\n"
)
LOADER_DECL_NEW = (
    LOADER_DECL_OLD
    + "\tstruct abk_drv_allowlist *abk_drv_new = NULL;\n"
    + "\tbool abk_drv_saw = false;\n"
)

MODE_ANCHOR = "\t\t/* The loop list is path-driven and is what re-flags an inode after it\n"
MODE_NEW = (
    "\t\tif (mode == 7 || mode == 8 || mode == 9) {\n"
    "\t\t\tbool abk_ok = false;\n"
    "\n"
    "\t\t\tif (!abk_drv_new) {\n"
    "\t\t\t\tabk_drv_new = kvzalloc(sizeof(*abk_drv_new), GFP_KERNEL);\n"
    "\t\t\t\tif (!abk_drv_new) {\n"
    "\t\t\t\t\tfailed++;\n"
    "\t\t\t\t\tline = next;\n"
    "\t\t\t\t\tcontinue;\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
    "\t\t\tif (mode == 7)\n"
    "\t\t\t\tabk_ok = abk_drv_allow_add_module(abk_drv_new, target);\n"
    "\t\t\telse if (mode == 8)\n"
    "\t\t\t\tabk_ok = abk_drv_allow_add_char(abk_drv_new, target);\n"
    "\t\t\telse\n"
    "\t\t\t\tabk_ok = abk_drv_allow_add_input(abk_drv_new, target);\n"
    "\t\t\tif (abk_ok) {\n"
    "\t\t\t\tabk_drv_saw = true;\n"
    "\t\t\t\tapplied++;\n"
    "\t\t\t} else {\n"
    "\t\t\t\tfailed++;\n"
    "\t\t\t}\n"
    "\t\t\tline = next;\n"
    "\t\t\tcontinue;\n"
    "\t\t}\n"
    "\n"
    + MODE_ANCHOR
)

COMMIT_ANCHOR = (
    "\tkvfree(buf);\n"
    "\tSUSFS_LOGI(\"policy: applied %d, deferred %d, failed %d\\n\", "
    "applied, deferred, failed);\n"
)
COMMIT_NEW = (
    "\tif (abk_drv_new) {\n"
    "\t\tif (abk_drv_saw)\n"
    "\t\t\tabk_drv_allow_commit(abk_drv_new);\n"
    "\t\telse\n"
    "\t\t\tkvfree(abk_drv_new);\n"
    "\t}\n"
    "\n"
    + COMMIT_ANCHOR
)


def die(msg):
    sys.stderr.write("[patch] ERROR: " + msg + "\n")
    sys.exit(1)


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def save(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def replace_once(text, old, new, where):
    if old not in text:
        die("anchor not found: " + where)
    if text.count(old) != 1:
        die("anchor matched %d times: %s" % (text.count(old), where))
    return text.replace(old, new, 1)


def patch_susfs(path):
    text = load(path)
    if MARKER in text:
        return

    if "#include <linux/kernfs.h>" not in text:
        include_anchor = "#include <linux/fs.h>\n"
        if text.count(include_anchor) != 1:
            die("fs.h include anchor matched %d times in %s" %
                (text.count(include_anchor), path))
        text = text.replace(
            include_anchor, include_anchor + INCLUDES, 1
        )
    if "#include <linux/magic.h>" not in text:
        include_anchor = "#include <linux/fs.h>\n"
        text = replace_once(
            text, include_anchor, include_anchor + INCLUDES, "magic.h include"
        )

    # The helper must be defined before the policy loader (which consumes modes
    # 7/8/9) and before susfs_is_inode_sus_path (which calls the filter).
    # susfs_abk_effective_caller_uid / susfs_abk_proc_uid_flags are declared in
    # <linux/susfs.h> by the earlier patches, so forward references are fine.
    text = replace_once(
        text, LOADER_ANCHOR, HELPER + LOADER_ANCHOR, "policy loader definition"
    )
    text = replace_once(text, CHECK_OLD, CHECK_NEW, "susfs_is_inode_sus_path hook")
    text = replace_once(
        text, LOADER_DECL_OLD, LOADER_DECL_NEW, "policy loader declarations"
    )
    text = replace_once(text, MODE_ANCHOR, MODE_NEW, "policy loader modes")
    text = replace_once(
        text, COMMIT_ANCHOR, COMMIT_NEW, "policy loader commit"
    )
    save(path, text)


def patch_owner_tracking(root):
    """Record the creating process UID for sysfs driver entries it creates.

    The sysfs filter in susfs.c then exempts the creator from seeing its own
    entries as hidden.  The hook prototypes are declared in <linux/susfs.h>,
    which is verified before any hook is installed.
    """
    base = os.path.join(root, "common")
    if not os.path.isdir(os.path.join(base, "fs")):
        base = root

    header_path = os.path.join(base, "include", "linux", "susfs.h")
    if not os.path.isfile(header_path):
        die("include/linux/susfs.h not found under " + root)
    owner_checks = (
        (header_path, (
            "void susfs_abk_note_char_owner(dev_t dev, unsigned int count);",
            "void susfs_abk_forget_char_owner(dev_t dev, unsigned int count);",
            "void susfs_abk_note_input_owner(const char *name);",
            "void susfs_abk_note_module_owner(const char *name);",
        )),
        (os.path.join(base, "fs", "char_dev.c"), (
            "susfs_abk_note_char_owner(dev, count);",
            "susfs_abk_forget_char_owner(p->dev, p->count);",
        )),
        (os.path.join(base, "drivers", "input", "input.c"), (
            "susfs_abk_note_input_owner(dev_name(&dev->dev));",
        )),
        (os.path.join(base, "drivers", "input", "evdev.c"), (
            "susfs_abk_note_input_owner(dev_name(&evdev->dev));",
        )),
        (os.path.join(base, "kernel", "module", "main.c"), (
            "susfs_abk_note_module_owner(mod->name);",
        )),
    )
    if all(OWNER_MARKER in load(path) for path, _ in owner_checks):
        for path, tokens in owner_checks:
            text = load(path)
            for token in tokens:
                if token not in text:
                    die("verification failed: %s missing in %s" % (token, path))
        print("[patch] owner tracking hooks already installed in susfs.h/char_dev/input/evdev/module")
        return

    text = load(header_path)
    text = replace_once(
        text,
        "/* susfs_init */\nvoid susfs_init(void);\n\n#endif\n",
        "/* susfs_init */\nvoid susfs_init(void);\n\n"
        "/* ABK_DRV_OWNER_HOOK: sysfs driver entry ownership tracking (modes 7/8/9). */\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "void susfs_abk_note_char_owner(dev_t dev, unsigned int count);\n"
        "void susfs_abk_forget_char_owner(dev_t dev, unsigned int count);\n"
        "void susfs_abk_note_input_owner(const char *name);\n"
        "void susfs_abk_note_module_owner(const char *name);\n"
        "#endif\n\n"
        "#endif\n",
        "include/linux/susfs.h ABK driver owner prototypes",
    )
    for token in owner_checks[0][1]:
        if token not in text:
            die("verification failed: %s missing in %s" % (token, header_path))
    save(header_path, text)

    char_path = os.path.join(base, "fs", "char_dev.c")
    text = load(char_path)
    text = replace_once(
        text,
        "int cdev_add(struct cdev *p, dev_t dev, unsigned count)\n{\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "#include <linux/susfs.h> /* ABK_DRV_OWNER_HOOK */\n"
        "#endif\n\n"
        "int cdev_add(struct cdev *p, dev_t dev, unsigned count)\n{\n",
        "char_dev.c cdev_add include",
    )
    text = replace_once(
        text,
        "\tkobject_get(p->kobj.parent);\n\n\treturn 0;\n}\n",
        "\tkobject_get(p->kobj.parent);\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tsusfs_abk_note_char_owner(dev, count);\n"
        "#endif\n\n"
        "\treturn 0;\n}\n",
        "char_dev.c cdev_add owner hook",
    )
    text = replace_once(
        text,
        "void cdev_del(struct cdev *p)\n{\n"
        "\tcdev_unmap(p->dev, p->count);\n"
        "\tkobject_put(&p->kobj);\n}\n",
        "void cdev_del(struct cdev *p)\n{\n"
        "\tcdev_unmap(p->dev, p->count);\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tsusfs_abk_forget_char_owner(p->dev, p->count);\n"
        "#endif\n"
        "\tkobject_put(&p->kobj);\n}\n",
        "char_dev.c cdev_del owner hook",
    )
    save(char_path, text)

    input_path = os.path.join(base, "drivers", "input", "input.c")
    text = load(input_path)
    text = replace_once(
        text,
        "int input_register_device(struct input_dev *dev)\n{\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "#include <linux/susfs.h> /* ABK_DRV_OWNER_HOOK */\n"
        "#endif\n\n"
        "int input_register_device(struct input_dev *dev)\n{\n",
        "input.c input_register_device include",
    )
    text = replace_once(
        text,
        "\terror = device_add(&dev->dev);\n"
        "\tif (error)\n"
        "\t\tgoto err_free_vals;\n\n"
        "\tpath = kobject_get_path(&dev->dev.kobj, GFP_KERNEL);\n",
        "\terror = device_add(&dev->dev);\n"
        "\tif (error)\n"
        "\t\tgoto err_free_vals;\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tsusfs_abk_note_input_owner(dev_name(&dev->dev));\n"
        "#endif\n\n"
        "\tpath = kobject_get_path(&dev->dev.kobj, GFP_KERNEL);\n",
        "input.c input_register_device owner hook",
    )
    save(input_path, text)

    evdev_path = os.path.join(base, "drivers", "input", "evdev.c")
    text = load(evdev_path)
    text = replace_once(
        text,
        "static int evdev_connect(struct input_handler *handler, struct input_dev *dev,\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "#include <linux/susfs.h> /* ABK_DRV_OWNER_HOOK */\n"
        "#endif\n\n"
        "static int evdev_connect(struct input_handler *handler, struct input_dev *dev,\n",
        "evdev.c evdev_connect include",
    )
    text = replace_once(
        text,
        "\terror = cdev_device_add(&evdev->cdev, &evdev->dev);\n"
        "\tif (error)\n"
        "\t\tgoto err_cleanup_evdev;\n\n"
        "\treturn 0;\n",
        "\terror = cdev_device_add(&evdev->cdev, &evdev->dev);\n"
        "\tif (error)\n"
        "\t\tgoto err_cleanup_evdev;\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tsusfs_abk_note_input_owner(dev_name(&evdev->dev));\n"
        "#endif\n\n"
        "\treturn 0;\n",
        "evdev.c evdev_connect owner hook",
    )
    save(evdev_path, text)

    module_path = os.path.join(base, "kernel", "module", "main.c")
    text = load(module_path)
    text = replace_once(
        text,
        "static noinline int do_init_module(struct module *mod)\n{\n"
        "\tint ret = 0;\n"
        "\tstruct mod_initfree *freeinit;\n\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "#include <linux/susfs.h> /* ABK_DRV_OWNER_HOOK */\n"
        "#endif\n\n"
        "static noinline int do_init_module(struct module *mod)\n{\n"
        "\tint ret = 0;\n"
        "\tstruct mod_initfree *freeinit;\n\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tsusfs_abk_note_module_owner(mod->name);\n"
        "#endif\n\n",
        "kernel/module/main.c do_init_module owner hook",
    )
    save(module_path, text)
    print("[patch] owner tracking hooks installed in susfs.h/char_dev/input/evdev/module")


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_drv_allowlist.py <kernel_root>\n")
        return 2
    root = sys.argv[1]
    susfs = os.path.join(root, "common", "fs", "susfs.c")
    if not os.path.isfile(susfs):
        susfs = os.path.join(root, "fs", "susfs.c")
    if not os.path.isfile(susfs):
        die("fs/susfs.c not found under " + root)
    patch_susfs(susfs)
    patch_owner_tracking(root)
    text = load(susfs)
    for token in (
        MARKER,
        "abk_drv_sysfs_is_hidden",
        "abk_drv_allow_add_module",
        "abk_drv_allow_add_char",
        "abk_drv_allow_add_input",
        "abk_drv_allow_commit",
        "susfs_abk_note_char_owner",
        "susfs_abk_forget_char_owner",
        "susfs_abk_note_input_owner",
        "susfs_abk_note_module_owner",
        "abk_drv_owner_char_matches",
        "abk_drv_owner_name_matches",
        "mode == 7 || mode == 8 || mode == 9",
    ):
        if token not in text:
            die("verification failed: %s missing in %s" % (token, susfs))
    print("[patch] dynamic sysfs driver allowlist installed (modes 7/8/9)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
