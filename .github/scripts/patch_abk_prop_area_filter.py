#!/usr/bin/env python3
"""ABK: hide bionic property-area holes from unprivileged detectors.

Usage:
    patch_abk_prop_area_filter.py <kernel_root>

Problem (2026-12-21):

    Custom ROM probes (e.g. Duck Detector) open /dev/__properties__/<context> and use
    pread64() to parse the raw bionic property area.  A deleted property leaves an
    allocation hole inside bytes_used; a strictly laid-out area contains no such gap, so
    the hole is reported as an aftermarket-firmware / resetprop-style modification signal.
    The normal libc property API uses mmap(), not this read path.

    This patch intercepts vfs_read() for property-context area files (files directly under
    a directory named __properties__ whose names start with "u:") for ordinary app uids
    that are not in the KernelSU allowlist.  The kernel returns a minimal, valid, empty
    property area (root node + dirty backup, bytes_used == 112) instead of the real bytes.
    The context catalog (property_info) and properties_serial are left untouched; libc's
    mmap-based property access is unaffected.  system apps, root and KernelSU-allowlisted
    apps keep the real read view.

    This is not detector-specific: every unprivileged reader of a property-area context
    file gets the same clean view.  It addresses read/pread64 (the path used by current
    integrity probes); raw mmap inspection is not changed.

Touched file: fs/read_write.c.  Re-running is a no-op; missing anchors abort with exit
code 2.
"""
import os
import sys

MARKER = "PROP_AREA_FILTER_ABK"
REL_SRC = os.path.join("fs", "read_write.c")

INCLUDE_ANCHOR = "#include <linux/fs.h>\n"
INCLUDE_ADD = (
    INCLUDE_ANCHOR
    + "#include <linux/cred.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/string.h> /* ABK " + MARKER + " */\n"
)

HELPER = r'''
/* ABK PROP_AREA_FILTER_ABK: return a clean property-area snapshot to unprivileged
 * raw read/pread64 users, hiding bionic allocation holes.  libc's mmap() property view
 * stays real; system, root and KernelSU-allowlisted readers keep the real bytes.
 */
#if IS_ENABLED(CONFIG_KSU)
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
#endif

static inline bool abk_prop_hide_active(void)
{
	uid_t uid = current_uid().val;

	if (uid < 10000)
		return false;
#if IS_ENABLED(CONFIG_KSU)
	if (__ksu_is_allow_uid_for_current(uid))
		return false;
#endif
	return true;
}

static bool abk_prop_is_area_file(struct file *file)
{
	struct dentry *dentry;
	struct dentry *parent;
	const char *name;
	const char *parent_name;

	if (!file || !file->f_path.dentry)
		return false;
	dentry = file->f_path.dentry;
	parent = dentry->d_parent;
	if (!parent)
		return false;
	name = dentry->d_name.name;
	parent_name = parent->d_name.name;
	if (!name || !parent_name)
		return false;
	/* Only /dev/__properties__ style context areas; leave property_info and
	 * properties_serial alone.
	 */
	if (strcmp(parent_name, "__properties__") != 0)
		return false;
	if (strncmp(name, "u:", 2) != 0)
		return false;
	return true;
}

static ssize_t abk_prop_area_read(struct file *file, char __user *buf,
				  size_t count, loff_t *pos)
{
	loff_t start = pos ? *pos : 0;
	loff_t end = i_size_read(file_inode(file));
	size_t n = count;
	size_t head = 0;
	u32 hdr[32] = {0};

	if (start < 0)
		return -EINVAL;
	if (start >= end)
		n = 0;
	else if (n > (size_t)(end - start))
		n = (size_t)(end - start);

	/* Minimal valid bionic area: header, empty root trie node and Android 11+
	 * dirty-value backup.  bytes_used = sizeof(root node) + PROP_VALUE_MAX
	 * (20 + 92 = 112); no property or trie allocations, hence no holes.
	 */
	hdr[0] = 112;
	hdr[2] = 0x504f5250U;	/* PROP_AREA_MAGIC */
	hdr[3] = 0xfc6ed0abU;	/* PROP_AREA_VERSION */

	if (n && start < 128) {
		size_t h = min_t(size_t, n, 128 - (size_t)start);

		if (copy_to_user(buf, (u8 *)hdr + (size_t)start, h))
			return -EFAULT;
		head = h;
	}
	if (n > head && clear_user(buf + head, n - head))
		return -EFAULT;

	if (pos)
		*pos = start + n;
	if (n > 0) {
		fsnotify_access(file);
		add_rchar(current, n);
	}
	inc_syscr(current);
	return n;
}
'''

VFS_READ_OLD = (
    "\tif (count > MAX_RW_COUNT)\n"
    "\t\tcount =  MAX_RW_COUNT;\n"
    "\n"
    "\tif (file->f_op->read)\n"
)
VFS_READ_NEW = (
    "\tif (count > MAX_RW_COUNT)\n"
    "\t\tcount =  MAX_RW_COUNT;\n"
    "\n"
    "\tif (abk_prop_hide_active() && abk_prop_is_area_file(file))\n"
    "\t\treturn abk_prop_area_read(file, buf, count, pos);\n"
    "\n"
    "\tif (file->f_op->read)\n"
)

VFS_READ_ANCHOR = (
    "ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)\n"
    "{\n"
)


def die(msg):
    sys.stderr.write("::error::" + msg + "\n")
    sys.exit(2)


def resolve(root):
    for base in (os.path.join(root, "common"), root):
        p = os.path.join(base, REL_SRC)
        if os.path.isfile(p):
            return p
    die("expected file not found: " + REL_SRC + " (looked in <root>/common and <root>)")


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_prop_area_filter.py <kernel_root>\n")
        return 2

    path = resolve(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER in text:
        print("[skip] " + REL_SRC + " (already patched)")
        return 0

    for label, needle in (
        ("vfs_read read-block", VFS_READ_OLD),
        ("vfs_read definition", VFS_READ_ANCHOR),
        ("fs include", INCLUDE_ANCHOR),
    ):
        if text.count(needle) != 1:
            die("anchor '%s' matched %d times (expected 1) in %s"
                % (label, text.count(needle), path))

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(VFS_READ_ANCHOR, HELPER + "\n" + VFS_READ_ANCHOR, 1)
    text = text.replace(VFS_READ_OLD, VFS_READ_NEW, 1)

    if text.count(MARKER) < 3:
        die("verification failed: marker missing in %s" % path)
    if text.count("abk_prop_area_read(") != 2:
        die("verification failed: expected helper definition plus vfs_read call")
    if text.count("abk_prop_is_area_file(") != 2:
        die("verification failed: expected helper definition plus vfs_read call")
    if text.count(VFS_READ_NEW) != 1:
        die("verification failed: vfs_read filter block missing")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)

    print("[patch] " + REL_SRC + " (unprivileged raw property-area reads return a clean "
          "minimal area; system/root/allowlist and libc mmap keep the real view)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
