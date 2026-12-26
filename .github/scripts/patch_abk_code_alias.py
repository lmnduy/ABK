#!/usr/bin/env python3
"""ABK: per-process private code-page alias for ordinary apps (ABK_CODE_ALIAS).

Usage:
    patch_abk_code_alias.py <kernel_root>

The hook engine keeps the target ArtMethod untouched.  Userspace supplies only
the post-hook code bytes (a NativeCodeBlob trampoline) and the original quick
entry address.  The kernel:

  1. validates the caller is an ordinary, non-allowlisted app uid;
  2. faults the original executable page through get_user_pages(FOLL_FORCE |
     FOLL_WRITE), which performs the normal private COW and gives this mm a
     private anonymous page; PageAnon() must be true before anything is written;
  3. overlays the supplied hook bytes at the entry offset in that private page;
  4. flushes the instruction cache.

The VMA, file, page tables' permissions and /proc maps identity stay original,
and only the calling process's private page is changed.  Root, system uids and
KSU-allowlisted apps are rejected, and other processes keep the original page.
No physical page is shared between processes.

ABI: prctl(ABK_PR_CODE_ALIAS, entry_va, blob_va, blob_len, 0)
     entry_va = original method quick-entry address in the calling process
     blob_va  = userspace pointer to hook result bytes
     blob_len = number of bytes to overlay (<= PAGE_SIZE - page offset)
"""
import os
import sys

MARKER = "ABK_CODE_ALIAS"
PRCTL_OPTION = "0x41424B43"  # 'ABKC'

HEADER = """/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_ABK_CODE_ALIAS_H
#define _LINUX_ABK_CODE_ALIAS_H

/* ABK_CODE_ALIAS: per-process private code-page alias. */
#define ABK_PR_CODE_ALIAS %s

long abk_code_alias(unsigned long entry_va, unsigned long blob_va,
		    unsigned long blob_len, unsigned long flags);

#endif /* _LINUX_ABK_CODE_ALIAS_H */
""" % PRCTL_OPTION

SOURCE = r"""// SPDX-License-Identifier: GPL-2.0-only
/*
 * ABK_CODE_ALIAS: turn one original executable code page into a private
 * anonymous page and overlay hook bytes at a method's original quick entry.
 *
 * The target ArtMethod is never modified.  get_user_pages(FOLL_FORCE) does
 * the normal private COW for us, so the replacement page has normal anon
 * rmap/refcount/COW/fork semantics.  Only the calling process mm and only
 * ordinary non-allowlisted app uids are accepted.
 */
#include <linux/abk_code_alias.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/mm_inline.h>
#include <linux/highmem.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/page-flags.h>
#include <asm/cacheflush.h>

#if IS_ENABLED(CONFIG_KSU)
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
#endif

long abk_code_alias(unsigned long entry_va, unsigned long blob_va,
		    unsigned long blob_len, unsigned long flags)
{
	struct vm_area_struct *vma = NULL;
	struct page *page = NULL;
	void *patch;
	void *kaddr;
	long got;
	long ret = -EINVAL;
	uid_t uid = current_uid().val;
	unsigned long page_addr = entry_va & PAGE_MASK;
	unsigned long offset = entry_va & ~PAGE_MASK;

	if (flags != 0 || !blob_len || blob_len > PAGE_SIZE ||
	    offset + blob_len > PAGE_SIZE)
		return -EINVAL;

	/* ABK_CODE_ALIAS: only ordinary, non-allowlisted app uids. */
	if (uid < 10000)
		return -EPERM;
#if IS_ENABLED(CONFIG_KSU)
	if (__ksu_is_allow_uid_for_current(uid))
		return -EPERM;
#endif

	patch = memdup_user((const void __user *)blob_va, blob_len);
	if (IS_ERR(patch))
		return PTR_ERR(patch);

	/*
	 * FOLL_FORCE|FOLL_WRITE on the private executable VMA takes the normal
	 * COW path.  We reject the operation unless the returned page is and
	 * remains an anonymous page; the original file page is never written.
	 */
	got = get_user_pages(page_addr, 1, FOLL_WRITE | FOLL_FORCE, &page, &vma);
	if (got != 1) {
		ret = got < 0 ? got : -EFAULT;
		goto out;
	}

	if (!vma || !(vma->vm_flags & VM_EXEC) ||
	    (vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) ||
	    !(vma->vm_flags & VM_MAYWRITE)) {
		ret = -EPERM;
		goto put_page_out;
	}

	if (!PageAnon(page)) {
		ret = -EPERM;
		goto put_page_out;
	}

	kaddr = kmap_local_page(page);
	memcpy((char *)kaddr + offset, patch, blob_len);
	flush_icache_range((unsigned long)kaddr,
			   (unsigned long)kaddr + PAGE_SIZE);
	kunmap_local(kaddr);
	set_page_dirty_lock(page);
	ret = 0;

put_page_out:
	put_page(page);
out:
	kfree(patch);
	return ret;
}
EXPORT_SYMBOL_GPL(abk_code_alias);
"""

PRCTL_INCLUDE = "#include <linux/abk_code_alias.h> /* ABK_CODE_ALIAS */\n"
PRCTL_ANCHOR = (
    "\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);\n"
    "\tif (error != -ENOSYS)\n"
    "\t\treturn error;\n\n"
    "\terror = 0;\n"
)
PRCTL_REPLACE = (
    "\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);\n"
    "\tif (error != -ENOSYS)\n"
    "\t\treturn error;\n\n"
    "\t/* ABK_CODE_ALIAS: ordinary-app per-process private code page overlay. */\n"
    "\tif (option == ABK_PR_CODE_ALIAS)\n"
    "\t\treturn abk_code_alias(arg2, arg3, arg4, arg5);\n\n"
    "\terror = 0;\n"
)


def find_common(root):
    for candidate in (root, os.path.join(root, "common")):
        if os.path.isfile(os.path.join(candidate, "kernel", "sys.c")):
            return candidate
    return None


def read(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def save(path, text):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_code_alias.py <kernel_root>\n")
        return 2
    common = find_common(sys.argv[1])
    if not common:
        sys.stderr.write("cannot find common kernel tree under %s\n" % sys.argv[1])
        return 2

    header_path = os.path.join(common, "include", "linux", "abk_code_alias.h")
    source_path = os.path.join(common, "mm", "abk_code_alias.c")
    makefile_path = os.path.join(common, "mm", "Makefile")
    sys_path = os.path.join(common, "kernel", "sys.c")

    os.makedirs(os.path.dirname(header_path), exist_ok=True)
    if not os.path.isfile(header_path) or MARKER not in read(header_path):
        save(header_path, HEADER)
        print("[ABK] wrote include/linux/abk_code_alias.h")
    if not os.path.isfile(source_path) or MARKER not in read(source_path):
        save(source_path, SOURCE)
        print("[ABK] wrote mm/abk_code_alias.c")

    makefile = read(makefile_path)
    if "abk_code_alias.o" not in makefile:
        if not makefile.endswith("\n"):
            makefile += "\n"
        makefile += "obj-y += abk_code_alias.o\n"
        save(makefile_path, makefile)
        print("[ABK] mm/Makefile: added abk_code_alias.o")

    sys_c = read(sys_path)
    if "ABK_CODE_ALIAS" not in sys_c:
        if PRCTL_ANCHOR not in sys_c:
            sys.stderr.write("prctl switch anchor not found in kernel/sys.c\n")
            return 1
        if sys_c.count(PRCTL_ANCHOR) != 1:
            sys.stderr.write("prctl switch anchor is not unique\n")
            return 1
        sys_c = sys_c.replace(PRCTL_ANCHOR, PRCTL_REPLACE, 1)
        include_anchor = "#include <linux/uaccess.h>\n"
        if sys_c.count(include_anchor) != 1:
            sys.stderr.write("kernel/sys.c uaccess include anchor not unique\n")
            return 1
        sys_c = sys_c.replace(
            include_anchor, include_anchor + PRCTL_INCLUDE, 1
        )
        save(sys_path, sys_c)
        print("[ABK] kernel/sys.c: added ABK_PR_CODE_ALIAS dispatch")

    # Verification is deliberately cheap; compile remains the final proof.
    header = read(header_path)
    source = read(source_path)
    sys_c = read(sys_path)
    makefile = read(makefile_path)
    if (PRCTL_OPTION not in header or "get_user_pages" not in source or
            "PageAnon(page)" not in source or "abk_code_alias.o" not in makefile
            or "ABK_PR_CODE_ALIAS" not in sys_c):
        sys.stderr.write("ABK_CODE_ALIAS verification failed\n")
        return 1
    print("[ABK] ABK_CODE_ALIAS installed: prctl(%s), private COW page, uid gate" % PRCTL_OPTION)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
