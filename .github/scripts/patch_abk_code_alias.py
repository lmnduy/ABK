#!/usr/bin/env python3
"""ABK: per-process execute/read dual-view code-page alias (ABK_CODE_ALIAS).

Usage:
    patch_abk_code_alias.py <kernel_root>

ABI: prctl(ABK_PR_CODE_ALIAS, entry_va, blob_va, blob_len, 0)
     entry_va = original method quick-entry address in the calling process
     blob_va  = userspace pointer to the post-hook code bytes
     blob_len = number of bytes to overlay (<= PAGE_SIZE - page offset)

The target ArtMethod and all VMA/file metadata stay untouched.  For an
ordinary, non-allowlisted app process the kernel creates a private patched page
and keeps a reference to the original executable page.  The PTE at the
original entry page alternates between two views:

  * execute view: patched private page mapped execute-only (PTE_USER clear);
    EL0 instruction fetch works, EL0 data loads fault;
  * read view: original page mapped readable but non-executable (PTE_UXN set);
    CRC / data inspection reads the original machine code.

The arm64 page-fault path calls abk_code_alias_handle_fault() before normal
handling.  An instruction-abort on the read view switches the PTE back to the
execute view; a data-read abort on the execute view switches it to the read
view.  page-table changes use the normal break-before-make + TLB invalidation
sequence.  Per-mm mmu_notifier release frees the two page references.

Only uid >= 10000 and not KSU-allowlisted may request it.  Root/system/
allowlisted apps and all other processes keep the original page.
"""
import os
import sys

MARKER = "ABK_CODE_ALIAS"
PRCTL_OPTION = "0x41424B43"  # 'ABKC'

HEADER = """/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_ABK_CODE_ALIAS_H
#define _LINUX_ABK_CODE_ALIAS_H

/* ABK_CODE_ALIAS: per-process execute/read dual-view code page. */
#define ABK_PR_CODE_ALIAS %s

struct pt_regs;

long abk_code_alias(unsigned long entry_va, unsigned long blob_va,
		    unsigned long blob_len, unsigned long flags);
int abk_code_alias_handle_fault(unsigned long far, unsigned long esr,
				 struct pt_regs *regs);

#endif /* _LINUX_ABK_CODE_ALIAS_H */
""" % PRCTL_OPTION

SOURCE = r"""// SPDX-License-Identifier: GPL-2.0-only
/*
 * ABK_CODE_ALIAS: per-process execute/read dual-view code page.
 *
 * The target ArtMethod is never modified.  We make a private COW copy of its
 * original quick-entry page, overlay the post-hook code bytes, and map that
 * page as an execute-only (XOM) PTE.  The original page is retained.  A data
 * read of the shadow page faults and the fault handler switches the PTE to
 * the original readable non-exec page; an instruction fetch on that read view
 * faults and switches back to the execute-only patched view.
 *
 * Only a normal, non-allowlisted app uid may install the alias.  The first
 * page of each alias is per-mm; no physical page is shared between processes.
 */
/* qcom/Android 6.1 clang17 otherwise warns on dead _NSIG_WORDS arms. */
#pragma GCC diagnostic ignored "-Warray-bounds"
#include <linux/abk_code_alias.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/mm_inline.h>
#include <linux/mmap_lock.h>
#include <linux/highmem.h>
#include <linux/page-flags.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/mmu_notifier.h>
#include <linux/rmap.h>
#include <asm/cacheflush.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/esr.h>
#include <asm/ptrace.h>
#include <asm/uaccess.h>

#if IS_ENABLED(CONFIG_KSU)
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
#endif

struct abk_code_alias {
	struct mmu_notifier mn;
	struct list_head list;
	struct mm_struct *mm;
	unsigned long addr;
	struct page *orig_page;
	struct page *patched_page;
	pgprot_t prot;
};

static LIST_HEAD(abk_code_alias_list);
static DEFINE_SPINLOCK(abk_code_alias_lock);

static struct abk_code_alias *
abk_code_alias_lookup(struct mm_struct *mm, unsigned long addr)
{
	struct abk_code_alias *a, *found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&abk_code_alias_lock, flags);
	list_for_each_entry(a, &abk_code_alias_list, list) {
		if (a->mm == mm && a->addr == addr) {
			found = a;
			break;
		}
	}
	spin_unlock_irqrestore(&abk_code_alias_lock, flags);
	return found;
}

static pte_t abk_code_alias_make_pte(struct abk_code_alias *a,
				     struct page *page, bool exec)
{
	pte_t pte = mk_pte(page, a->prot);

	if (exec) {
		/* arm64 XOM: execute-only user mapping has PTE_USER clear. */
		pte = clear_pte_bit(pte, __pgprot(PTE_USER));
		pte = clear_pte_bit(pte, __pgprot(PTE_UXN));
	} else {
		/* original bytes, readable but never executable */
		pte = set_pte_bit(pte, __pgprot(PTE_UXN));
	}
	return pte;
}

/*
 * A PTE swap changes which physical page is mapped.  page_add_*_rmap() /
 * page_remove_rmap() keep _mapcount and the rmap LRU counters consistent;
 * omitting them leaves "Bad page map" / mapcount -1 warnings at exit_mmap().
 * The anon patched page is fully unmapped before the swap, so re-adding it
 * uses page_add_new_anon_rmap() (its _mapcount is -1 at that point).
 */
static void abk_code_alias_add_rmap(struct page *page,
				    struct vm_area_struct *vma,
				    unsigned long addr)
{
	if (PageAnon(page))
		page_add_new_anon_rmap(page, vma, addr);
	else
		page_add_file_rmap(page, vma, false);
}

/*
 * Replace the current present PTE for one page with new_page/newpte.
 * expected is the PFN currently expected in the PTE.  The mapping ref for
 * new_page is taken here and the old mapping ref is dropped here.
 */
static bool abk_code_alias_swap_pte(struct vm_area_struct *vma,
				    unsigned long page_addr,
				    struct page *expected,
				    struct page *new_page, pte_t newpte)
{
	struct mm_struct *mm = vma->vm_mm;
	pte_t *ptep;
	spinlock_t *ptl;

	if (follow_pte(mm, page_addr, &ptep, &ptl))
		return false;
	if (pte_pfn(*ptep) != page_to_pfn(expected)) {
		pte_unmap_unlock(ptep, ptl);
		return false;
	}

	/* Break-before-make for the executable mapping, then install new view. */
	get_page(new_page);
	ptep_get_and_clear(mm, page_addr, ptep);
	if (expected != new_page)
		page_remove_rmap(expected, vma, false);
	flush_tlb_page(vma, page_addr);
	if (expected != new_page)
		abk_code_alias_add_rmap(new_page, vma, page_addr);
	set_pte_at(mm, page_addr, ptep, newpte);
	flush_tlb_page(vma, page_addr);
	pte_unmap_unlock(ptep, ptl);
	put_page(expected);
	return true;
}

static void abk_code_alias_release(struct mmu_notifier *mn,
				   struct mm_struct *mm)
{
	struct abk_code_alias *a = container_of(mn, struct abk_code_alias, mn);
	unsigned long flags;

	spin_lock_irqsave(&abk_code_alias_lock, flags);
	list_del(&a->list);
	spin_unlock_irqrestore(&abk_code_alias_lock, flags);

	put_page(a->orig_page);
	put_page(a->patched_page);
	kfree(a);
}

static const struct mmu_notifier_ops abk_code_alias_mn_ops = {
	.release = abk_code_alias_release,
};

/*
 * Called at the very start of arm64 do_page_fault(), after kprobe handling.
 * Return true when this fault was a dual-view permission fault and the PTE
 * has been switched for the instruction to retry.
 */
int abk_code_alias_handle_fault(unsigned long far, unsigned long esr,
				struct pt_regs *regs)
{
	struct mm_struct *mm = current->mm;
	struct abk_code_alias *a;
	struct vm_area_struct *vma;
	unsigned long addr = untagged_addr(far);
	unsigned long page_addr = addr & PAGE_MASK;
	bool instruction, data_read;
	bool switched = false;

	if (!mm || !user_mode(regs))
		return 0;

	instruction = (ESR_ELx_EC(esr) == ESR_ELx_EC_IABT_LOW);
	data_read = (ESR_ELx_EC(esr) == ESR_ELx_EC_DABT_LOW) &&
		    !(esr & ESR_ELx_WNR);
	if (!instruction && !data_read)
		return 0;

	a = abk_code_alias_lookup(mm, page_addr);
	if (!a)
		return 0;

	mmap_read_lock(mm);
	vma = find_vma(mm, page_addr);
	if (vma && page_addr >= vma->vm_start && page_addr < vma->vm_end &&
	    (vma->vm_flags & VM_EXEC) &&
	    !(vma->vm_flags & (VM_SHARED | VM_MAYSHARE))) {
		if (instruction) {
			pte_t pte = abk_code_alias_make_pte(a, a->patched_page,
							    true);
			switched = abk_code_alias_swap_pte(vma, page_addr,
							   a->orig_page,
							   a->patched_page,
							   pte);
		} else {
			pte_t pte = abk_code_alias_make_pte(a, a->orig_page,
							    false);
			switched = abk_code_alias_swap_pte(vma, page_addr,
							   a->patched_page,
							   a->orig_page,
							   pte);
		}
	}
	mmap_read_unlock(mm);
	return switched ? 1 : 0;
}

long abk_code_alias(unsigned long entry_va, unsigned long blob_va,
		    unsigned long blob_len, unsigned long flags)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma = NULL;
	struct abk_code_alias *a;
	struct page *orig_page = NULL, *patched_page = NULL;
	void *patch, *kaddr;
	long got, ret = -EINVAL;
	uid_t uid = current_uid().val;
	unsigned long page_addr = entry_va & PAGE_MASK;
	unsigned long offset = entry_va & ~PAGE_MASK;
	unsigned long irq_flags;

	if (flags != 0 || !blob_len || blob_len > PAGE_SIZE ||
	    offset + blob_len > PAGE_SIZE || !mm)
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

	/* Further hooks in the same page just add bytes to the patched page. */
	a = abk_code_alias_lookup(mm, page_addr);
	if (a) {
		kaddr = kmap_local_page(a->patched_page);
		memcpy((char *)kaddr + offset, patch, blob_len);
		flush_icache_range((unsigned long)kaddr,
				   (unsigned long)kaddr + PAGE_SIZE);
		kunmap_local(kaddr);
		set_page_dirty_lock(a->patched_page);
		kfree(patch);
		return 0;
	}

	/*
	 * Keep the original file/COW page as the read view, and let the normal
	 * private COW path create the per-process patched page.
	 */
	got = get_user_pages(page_addr, 1, 0, &orig_page, &vma);
	if (got != 1) {
		ret = got < 0 ? got : -EFAULT;
		goto out;
	}
	got = get_user_pages(page_addr, 1, FOLL_WRITE | FOLL_FORCE,
			     &patched_page, NULL);
	if (got != 1) {
		ret = got < 0 ? got : -EFAULT;
		goto put_orig;
	}
	if (!PageAnon(patched_page) || patched_page == orig_page) {
		/* Cannot provide an original read view for this mapping. */
		ret = -EOPNOTSUPP;
		goto put_patched;
	}

	kaddr = kmap_local_page(patched_page);
	memcpy((char *)kaddr + offset, patch, blob_len);
	flush_icache_range((unsigned long)kaddr,
			   (unsigned long)kaddr + PAGE_SIZE);
	kunmap_local(kaddr);
	set_page_dirty_lock(patched_page);

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a) {
		ret = -ENOMEM;
		goto put_patched;
	}
	a->mn.ops = &abk_code_alias_mn_ops;
	a->mm = mm;
	a->addr = page_addr;
	a->orig_page = orig_page;
	a->patched_page = patched_page;
	INIT_LIST_HEAD(&a->list);

	/*
	 * Register cleanup, publish the entry and switch the PTE under the
	 * mmap write lock.  mmu_notifier_register() requires this lock.
	 */
	mmap_write_lock(mm);
	vma = find_vma(mm, page_addr);
	if (!vma || page_addr < vma->vm_start || page_addr >= vma->vm_end ||
	    !(vma->vm_flags & VM_EXEC) ||
	    (vma->vm_flags & (VM_SHARED | VM_MAYSHARE))) {
		ret = -EACCES;
		mmap_write_unlock(mm);
		kfree(a);
		goto put_patched;
	}
	a->prot = vma->vm_page_prot;
	/*
	 * We already hold mmap_write_lock here.  mmu_notifier_register()
	 * takes that lock itself, so use the locked helper.
	 */
	ret = __mmu_notifier_register(&a->mn, mm);
	if (ret) {
		mmap_write_unlock(mm);
		kfree(a);
		goto put_patched;
	}
	spin_lock_irqsave(&abk_code_alias_lock, irq_flags);
	list_add_tail(&a->list, &abk_code_alias_list);
	spin_unlock_irqrestore(&abk_code_alias_lock, irq_flags);

	{
		pte_t pte = abk_code_alias_make_pte(a, patched_page, true);
		bool ok = abk_code_alias_swap_pte(vma, page_addr,
						  patched_page, patched_page,
						  pte);
		if (!ok) {
			/* Leave the entry for mm release; do not claim success. */
			ret = -EFAULT;
		} else {
			ret = 0;
		}
	}
	mmap_write_unlock(mm);
	if (!ret) {
		pr_info_ratelimited("ABK_CODE_ALIAS: uid=%u page=%lx entry=%lx len=%lu\\n",
				    uid, page_addr, entry_va, blob_len);
	}
	kfree(patch);
	if (ret)
		goto put_patched_kept;

	return ret;

put_patched:
	put_page(patched_page);
put_orig:
	put_page(orig_page);
out:
	kfree(patch);
	return ret;

put_patched_kept:
	/* Entry is already registered and will be released with the mm. */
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
    "\t/* ABK_CODE_ALIAS: ordinary-app per-process dual-view code page. */\n"
    "\tif (option == ABK_PR_CODE_ALIAS)\n"
    "\t\treturn abk_code_alias(arg2, arg3, arg4, arg5);\n\n"
    "\terror = 0;\n"
)
FAULT_ANCHOR = (
    "\tif (kprobe_page_fault(regs, esr))\n"
    "\t\treturn 0;\n"
)
FAULT_REPLACE = (
    FAULT_ANCHOR
    + "\n"
    + "\t/* ABK_CODE_ALIAS: execute/read dual-view shadow page fault. */\n"
    + "\tif (abk_code_alias_handle_fault(far, esr, regs))\n"
    + "\t\treturn 0;\n"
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
    fault_path = os.path.join(common, "arch", "arm64", "mm", "fault.c")

    os.makedirs(os.path.dirname(header_path), exist_ok=True)
    save(header_path, HEADER)
    save(source_path, SOURCE)

    makefile = read(makefile_path)
    if "abk_code_alias.o" not in makefile:
        if not makefile.endswith("\n"):
            makefile += "\n"
        makefile += "obj-y += abk_code_alias.o\n"
        save(makefile_path, makefile)

    sys_c = read(sys_path)
    if "ABK_CODE_ALIAS" not in sys_c:
        if sys_c.count(PRCTL_ANCHOR) != 1:
            sys.stderr.write("prctl switch anchor not unique in kernel/sys.c\n")
            return 1
        sys_c = sys_c.replace(PRCTL_ANCHOR, PRCTL_REPLACE, 1)
        include_anchor = "#include <linux/uaccess.h>\n"
        if sys_c.count(include_anchor) != 1:
            sys.stderr.write("kernel/sys.c uaccess include anchor not unique\n")
            return 1
        sys_c = sys_c.replace(include_anchor, include_anchor + PRCTL_INCLUDE, 1)
        save(sys_path, sys_c)

    fault = read(fault_path)
    if "ABK_CODE_ALIAS" not in fault:
        if fault.count(FAULT_ANCHOR) != 1:
            sys.stderr.write("do_page_fault kprobe anchor not unique in arch/arm64/mm/fault.c\n")
            return 1
        fault = fault.replace(FAULT_ANCHOR, FAULT_REPLACE, 1)
        include_anchor = "#include <linux/uaccess.h>\n"
        if fault.count(include_anchor) != 1:
            sys.stderr.write("fault.c uaccess include anchor not unique\n")
            return 1
        fault = fault.replace(include_anchor,
                              include_anchor + PRCTL_INCLUDE, 1)
        save(fault_path, fault)

    # Verification is deliberately cheap; compile remains the final proof.
    header = read(header_path)
    source = read(source_path)
    sys_c = read(sys_path)
    makefile = read(makefile_path)
    fault = read(fault_path)
    if (PRCTL_OPTION not in header or
            "get_user_pages" not in source or
            "PageAnon(patched_page)" not in source or
            "abk_code_alias_handle_fault" not in header or
            "abk_code_alias_handle_fault" not in fault or
            "abk_code_alias.o" not in makefile or
            "ABK_PR_CODE_ALIAS" not in sys_c):
        sys.stderr.write("ABK_CODE_ALIAS verification failed\n")
        return 1
    print("[ABK] ABK_CODE_ALIAS installed: prctl(%s), XOM execute view + original read view, uid gate" % PRCTL_OPTION)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
