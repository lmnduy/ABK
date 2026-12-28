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
sequence.  exit_mmap()/dup_mmap() hooks release and propagate the entries for
each mm (including forked children).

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
struct mm_struct;

long abk_code_alias(unsigned long entry_va, unsigned long blob_va,
		    unsigned long blob_len, unsigned long flags);
int abk_code_alias_handle_fault(unsigned long far, unsigned long esr,
				 struct pt_regs *regs);
void abk_code_alias_exit_mm(struct mm_struct *mm);
int abk_code_alias_fork(struct mm_struct *oldmm, struct mm_struct *newmm);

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
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/mutex.h>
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
	struct list_head list;
	struct mm_struct *mm;
	unsigned long addr;
	struct page *orig_page;
	struct page *patched_page;
	pgprot_t prot;
	/* Identity of the original VMA this alias was installed for. */
	struct file *file;
	pgoff_t pgoff;
};

static LIST_HEAD(abk_code_alias_list);
static DEFINE_SPINLOCK(abk_code_alias_lock);
/* Serialize prctl installs/updates so two threads cannot add the same page twice. */
static DEFINE_MUTEX(abk_code_alias_install_lock);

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
 * A VMA can be split, mprotected, munmapped and replaced while the alias
 * entry is alive.  Never switch a PTE unless the faulting VMA still maps the
 * same file at the same page offset and still has the executable, private
 * shape the alias was installed for.
 */
static bool abk_code_alias_vma_matches(struct abk_code_alias *a,
				       struct vm_area_struct *vma,
				       unsigned long page_addr)
{
	unsigned long pgoff;

	if (!vma || page_addr < vma->vm_start || page_addr >= vma->vm_end)
		return false;
	if (!(vma->vm_flags & VM_EXEC) ||
	    (vma->vm_flags & (VM_SHARED | VM_MAYSHARE)))
		return false;
	if (!a->file || vma->vm_file != a->file)
		return false;
	pgoff = vma->vm_pgoff + ((page_addr - vma->vm_start) >> PAGE_SHIFT);
	return pgoff == a->pgoff;
}

/*
 * Replace the current present PTE for one page with new_page/newpte.
 * expected is the PFN currently expected in the PTE.  The mapping ref for
 * new_page is taken here and the old mapping ref is dropped here.
 *
 * A PTE swap changes which physical page is mapped.  page_remove_rmap() /
 * page_add_*_rmap() keep _mapcount and the rmap counters consistent.  The
 * patched anon page can be mapped by more than one PTE after fork, so use
 * page_add_anon_rmap() (with the page locked) rather than the new-page-only
 * page_add_new_anon_rmap(), whose _mapcount == -1 assumption would be wrong.
 */
static bool abk_code_alias_swap_pte(struct vm_area_struct *vma,
				    unsigned long page_addr,
				    struct page *expected,
				    struct page *new_page, pte_t newpte)
{
	struct mm_struct *mm = vma->vm_mm;
	pte_t *ptep;
	spinlock_t *ptl;
	bool lock_new_anon = expected != new_page && PageAnon(new_page);

	if (lock_new_anon)
		lock_page(new_page);
	if (follow_pte(mm, page_addr, &ptep, &ptl)) {
		if (lock_new_anon)
			unlock_page(new_page);
		return false;
	}
	if (!pte_present(*ptep) || pte_pfn(*ptep) != page_to_pfn(expected)) {
		pte_unmap_unlock(ptep, ptl);
		if (lock_new_anon)
			unlock_page(new_page);
		return false;
	}

	/* Break-before-make for the executable mapping, then install new view. */
	get_page(new_page);
	ptep_get_and_clear(mm, page_addr, ptep);
	if (expected != new_page) {
		/* Moving the PTE between anon and shmem changes the mm RSS class. */
		dec_mm_counter(mm, mm_counter(expected));
		inc_mm_counter(mm, mm_counter(new_page));
		page_remove_rmap(expected, vma, false);
		if (PageAnon(new_page)) {
			ClearPageAnonExclusive(new_page);
			page_add_anon_rmap(new_page, vma, page_addr, RMAP_NONE);
		} else {
			page_add_file_rmap(new_page, vma, false);
		}
	}
	flush_tlb_page(vma, page_addr);
	set_pte_at(mm, page_addr, ptep, newpte);
	flush_tlb_page(vma, page_addr);
	pte_unmap_unlock(ptep, ptl);
	put_page(expected);
	if (lock_new_anon)
		unlock_page(new_page);
	return true;
}

/*
 * Called from exit_mmap() before PTE teardown.  At this point the mm has no
 * users, so no fault handler can look up its entries.  Move this mm's entries
 * to a local list under the spinlock, then release their pins outside it.
 */
void abk_code_alias_exit_mm(struct mm_struct *mm)
{
	struct abk_code_alias *a, *tmp;
	LIST_HEAD(dead);
	unsigned long flags;

	spin_lock_irqsave(&abk_code_alias_lock, flags);
	list_for_each_entry_safe(a, tmp, &abk_code_alias_list, list) {
		if (a->mm == mm)
			list_move_tail(&a->list, &dead);
	}
	spin_unlock_irqrestore(&abk_code_alias_lock, flags);

	list_for_each_entry_safe(a, tmp, &dead, list) {
		list_del_init(&a->list);
		put_page(a->orig_page);
		put_page(a->patched_page);
		if (a->file)
			fput(a->file);
		kfree(a);
	}
}

/*
 * Called from dup_mmap() after the PTE tables were copied.  The child has the
 * same currently-selected view PTE as the parent (possibly XOM patched or
 * original read).  Clone every parent alias entry so the child's fault handler
 * can switch its own PTE and keep its own page pins.  dup_mmap() holds the
 * parent's mmap write lock; adding the child entries is serialized by
 * abk_code_alias_lock.
 */
int abk_code_alias_fork(struct mm_struct *oldmm, struct mm_struct *newmm)
{
	struct abk_code_alias *a, *child;
	struct abk_code_alias **parents;
	unsigned long flags;
	int count = 0, i = 0, ret = 0;

	spin_lock_irqsave(&abk_code_alias_lock, flags);
	list_for_each_entry(a, &abk_code_alias_list, list) {
		if (a->mm == oldmm)
			count++;
	}
	spin_unlock_irqrestore(&abk_code_alias_lock, flags);
	if (!count)
		return 0;

	parents = kcalloc(count, sizeof(*parents), GFP_KERNEL);
	if (!parents)
		return -ENOMEM;
	spin_lock_irqsave(&abk_code_alias_lock, flags);
	list_for_each_entry(a, &abk_code_alias_list, list) {
		if (a->mm == oldmm && i < count)
			parents[i++] = a;
	}
	spin_unlock_irqrestore(&abk_code_alias_lock, flags);

	for (i = 0; i < count; i++) {
		a = parents[i];
		child = kzalloc(sizeof(*child), GFP_KERNEL);
		if (!child) {
			ret = -ENOMEM;
			break;
		}
		get_page(a->orig_page);
		get_page(a->patched_page);
		child->mm = newmm;
		child->addr = a->addr;
		child->orig_page = a->orig_page;
		child->patched_page = a->patched_page;
		child->prot = a->prot;
		child->file = a->file;
		if (child->file)
			get_file(child->file);
		child->pgoff = a->pgoff;
		INIT_LIST_HEAD(&child->list);

		spin_lock_irqsave(&abk_code_alias_lock, flags);
		list_add_tail(&child->list, &abk_code_alias_list);
		spin_unlock_irqrestore(&abk_code_alias_lock, flags);
	}
	kfree(parents);
	return ret;
}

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
	if (abk_code_alias_vma_matches(a, vma, page_addr)) {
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
	bool listed = false;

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

	/* Serialize installs so two threads cannot register the same page twice. */
	mutex_lock(&abk_code_alias_install_lock);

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
		mutex_unlock(&abk_code_alias_install_lock);
		return 0;
	}

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a) {
		ret = -ENOMEM;
		goto out;
	}

	/*
	 * Validate and mutate the VMA under its write lock.  An mmap/munmap or
	 * replacement between the GUP COW and the PTE publish used to leave an
	 * untracked COW page behind; holding the lock across the COW, validation,
	 * list publication and PTE install makes the operation atomic per mm.
	 */
	mmap_write_lock(mm);
	vma = find_vma(mm, page_addr);
	if (!vma || page_addr < vma->vm_start || page_addr >= vma->vm_end ||
	    !(vma->vm_flags & VM_EXEC) ||
	    (vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) || !vma->vm_file) {
		ret = -EACCES;
		mmap_write_unlock(mm);
		goto out_free_a;
	}
	a->mm = mm;
	a->addr = page_addr;
	a->prot = vma->vm_page_prot;
	a->file = get_file(vma->vm_file);
	a->pgoff = vma->vm_pgoff + ((page_addr - vma->vm_start) >> PAGE_SHIFT);
	INIT_LIST_HEAD(&a->list);

	got = get_user_pages(page_addr, 1, 0, &orig_page, NULL);
	if (got != 1) {
		ret = got < 0 ? got : -EFAULT;
		mmap_write_unlock(mm);
		fput(a->file);
		a->file = NULL;
		goto out_free_a;
	}
	got = get_user_pages(page_addr, 1, FOLL_WRITE | FOLL_FORCE,
			     &patched_page, NULL);
	if (got != 1) {
		ret = got < 0 ? got : -EFAULT;
		mmap_write_unlock(mm);
		fput(a->file);
		a->file = NULL;
		goto put_orig_unlock;
	}
	/*
	 * Keep the original file page as the read view and the normal private
	 * COW page as the executable patched view.
	 */
	if (!PageAnon(patched_page) || patched_page == orig_page) {
		ret = -EOPNOTSUPP;
		mmap_write_unlock(mm);
		fput(a->file);
		a->file = NULL;
		goto put_patched_unlock;
	}
	a->orig_page = orig_page;
	a->patched_page = patched_page;

	spin_lock_irqsave(&abk_code_alias_lock, irq_flags);
	list_add_tail(&a->list, &abk_code_alias_list);
	spin_unlock_irqrestore(&abk_code_alias_lock, irq_flags);
	listed = true;

	{
		pte_t pte = abk_code_alias_make_pte(a, patched_page, true);
		bool ok = abk_code_alias_swap_pte(vma, page_addr,
						  patched_page, patched_page,
						  pte);
		if (!ok) {
			/*
			 * The PTE was not the expected COW page (another fault or
			 * remap won).  Do not publish a dangling alias; drop the
			 * entry and its pins.  The COW page itself stays mapped
			 * with its original bytes, never the hook blob.
			 */
			spin_lock_irqsave(&abk_code_alias_lock, irq_flags);
			list_del_init(&a->list);
			spin_unlock_irqrestore(&abk_code_alias_lock, irq_flags);
			listed = false;
			ret = -EFAULT;
		} else {
			/*
			 * Copy the hook bytes only after the PTE is installed.  If
			 * the swap fails, the COW page still contains the original
			 * code with no untracked hook bytes left behind.
			 */
			kaddr = kmap_local_page(patched_page);
			memcpy((char *)kaddr + offset, patch, blob_len);
			flush_icache_range((unsigned long)kaddr,
					   (unsigned long)kaddr + PAGE_SIZE);
			kunmap_local(kaddr);
			set_page_dirty_lock(patched_page);
			ret = 0;
		}
	}
	mmap_write_unlock(mm);
	if (!ret) {
		pr_info_ratelimited("ABK_CODE_ALIAS: uid=%u page=%lx entry=%lx len=%lu\\n",
				    uid, page_addr, entry_va, blob_len);
		kfree(patch);
		mutex_unlock(&abk_code_alias_install_lock);
		return 0;
	}

	if (listed) {
		spin_lock_irqsave(&abk_code_alias_lock, irq_flags);
		list_del_init(&a->list);
		spin_unlock_irqrestore(&abk_code_alias_lock, irq_flags);
	}
	/* Failed after both pages were pinned: release the alias and its pins. */
	put_page(patched_page);
	put_page(orig_page);
	fput(a->file);
	kfree(a);
out:
	kfree(patch);
	mutex_unlock(&abk_code_alias_install_lock);
	return ret;

out_free_a:
	kfree(a);
	goto out;

put_patched_unlock:
	put_page(patched_page);
put_orig_unlock:
	put_page(orig_page);
	kfree(a);
	goto out;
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
FORK_ANCHOR = "\tretval = arch_dup_mmap(oldmm, mm);\nloop_out:\n"
FORK_REPLACE = (
    "\tretval = arch_dup_mmap(oldmm, mm);\n"
    "\tif (!retval)\n"
    "\t\tretval = abk_code_alias_fork(oldmm, mm);\n"
    "loop_out:\n"
)
MMAP_ANCHOR = "\tmmu_notifier_release(mm);\n"
MMAP_REPLACE = (
    "\t/* ABK_CODE_ALIAS: release per-mm dual-view pages before PTE teardown. */\n"
    "\tabk_code_alias_exit_mm(mm);\n"
    + MMAP_ANCHOR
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
    fork_path = os.path.join(common, "kernel", "fork.c")
    mmap_path = os.path.join(common, "mm", "mmap.c")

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

    fork_c = read(fork_path)
    if "ABK_CODE_ALIAS" not in fork_c:
        if fork_c.count(FORK_ANCHOR) != 1:
            sys.stderr.write("arch_dup_mmap anchor not unique in kernel/fork.c\n")
            return 1
        fork_c = fork_c.replace(FORK_ANCHOR, FORK_REPLACE, 1)
        include_anchor = "#include <linux/uaccess.h>\n"
        if fork_c.count(include_anchor) != 1:
            sys.stderr.write("fork.c uaccess include anchor not unique\n")
            return 1
        fork_c = fork_c.replace(include_anchor,
                                include_anchor + PRCTL_INCLUDE, 1)
        save(fork_path, fork_c)

    mmap_c = read(mmap_path)
    if "ABK_CODE_ALIAS" not in mmap_c:
        if mmap_c.count(MMAP_ANCHOR) != 1:
            sys.stderr.write("mmu_notifier_release anchor not unique in mm/mmap.c\n")
            return 1
        mmap_c = mmap_c.replace(MMAP_ANCHOR, MMAP_REPLACE, 1)
        include_anchor = "#include <linux/uaccess.h>\n"
        if mmap_c.count(include_anchor) != 1:
            sys.stderr.write("mm/mmap.c uaccess include anchor not unique\n")
            return 1
        mmap_c = mmap_c.replace(include_anchor,
                                include_anchor + PRCTL_INCLUDE, 1)
        save(mmap_path, mmap_c)

    # Verification is deliberately cheap; compile remains the final proof.
    header = read(header_path)
    source = read(source_path)
    sys_c = read(sys_path)
    makefile = read(makefile_path)
    fault = read(fault_path)
    fork_c = read(fork_path)
    mmap_c = read(mmap_path)
    if (PRCTL_OPTION not in header or
            "get_user_pages" not in source or
            "PageAnon(patched_page)" not in source or
            "abk_code_alias_handle_fault" not in header or
            "abk_code_alias_handle_fault" not in fault or
            "abk_code_alias_fork(oldmm, mm)" not in fork_c or
            "abk_code_alias_exit_mm(mm)" not in mmap_c or
            "abk_code_alias.o" not in makefile or
            "ABK_PR_CODE_ALIAS" not in sys_c):
        sys.stderr.write("ABK_CODE_ALIAS verification failed\n")
        return 1
    print("[ABK] ABK_CODE_ALIAS installed: prctl(%s), XOM execute view + original read view, uid gate" % PRCTL_OPTION)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
