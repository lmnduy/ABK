#!/usr/bin/env python3
"""ABK: hide ART/LSPosed memory evidence from unprivileged pipe readers.

Usage:
    patch_abk_pipe_mem_hide.py <kernel_root>

Problem (2026-12-21):

    Duck Detector and similar detectors read their own process memory through an
    unprivileged pipe write (PipeMemoryReader): they write a userspace address into a pipe
    and read it back.  Two probes matter here:

      * heap keyword scans find LSPosed/Xposed identifiers (org.lsposed, xposed, ...) in ART
        heap regions;
      * the native ART ClassLoader census follows ClassLinker::class_loaders_ and validates
        the class-loader vtable whose first method pointer lives in libart.so read-only memory.

    This app-uid filter applies the same policy as the existing ABK visibility patches:
    ordinary apps (uid >= 10000, not in the KernelSU allowlist) get a redacted pipe view.
    system apps, root and KernelSU-allowlisted apps keep the real view.

    For ordinary app writers:

      * pipe copies sourced from a libart.so/libartd.so mapping are zeroed, so an
        unprivileged ART registry census cannot validate or locate ClassLinker;
      * LSPosed/Xposed keywords in other user-backed pipe copies are replaced with NUL
        bytes before the copy becomes readable.

    Only the copy is changed; the writer's memory and the underlying mappings are untouched.
    The filter is deliberately not detector-specific: every unprivileged app gets the same
    view.  The kernel cannot intercept a process's direct loads from its own memory; this
    patch covers the pipe (copy_from_user) memory-read path used by current detectors.

Touched file: fs/pipe.c.  Re-running is a no-op; missing anchors abort with exit code 2.
"""
import os
import sys

MARKER = "PIPE_MEM_HIDE_ABK"
REL_SRC = os.path.join("fs", "pipe.c")

INCLUDE_ANCHOR = "#include <linux/mm.h>\n"
INCLUDE_ADD = (
    INCLUDE_ANCHOR
    + "#include <linux/cred.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/string.h> /* ABK " + MARKER + " */\n"
)

HELPER = r'''
/* ABK PIPE_MEM_HIDE_ABK: hide ART registry data and detector keywords from unprivileged
 * pipe-based self-memory reads.  Only the copied bytes are changed; userspace memory and
 * the mappings themselves stay untouched.  System (uid < 10000), root and KernelSU-
 * allowlisted readers retain the complete view.
 */
#if IS_ENABLED(CONFIG_KSU)
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
#endif

struct abk_pipe_keyword {
	const char *text;
	unsigned int len;
};

static const struct abk_pipe_keyword abk_pipe_keywords[] = {
	{ "lsposed", 7 },
	{ "xposed", 6 },
	{ "lspatch", 7 },
	{ "lsplant", 7 },
	{ "lsphooker", 9 },
	{ "handlehookedmethod", 18 },
};

#define ABK_PIPE_KEYWORD_OVERLAP 18

static inline bool abk_pipe_hide_active(void)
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

static inline char abk_pipe_lower(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c + ('a' - 'A');
	return c;
}

static void abk_pipe_redact_keywords(unsigned char *data, size_t len)
{
	size_t i = 0;

	while (i < len) {
		size_t k;
		bool matched = false;

		for (k = 0; k < sizeof(abk_pipe_keywords) / sizeof(abk_pipe_keywords[0]); k++) {
			const struct abk_pipe_keyword *kw = &abk_pipe_keywords[k];
			size_t j;

			if (i + kw->len > len)
				continue;
			if (abk_pipe_lower(data[i]) != kw->text[0])
				continue;
			for (j = 1; j < kw->len; j++) {
				if (abk_pipe_lower(data[i + j]) != kw->text[j])
					break;
			}
			if (j == kw->len) {
				memset(data + i, 0, kw->len);
				i += kw->len;
				matched = true;
				break;
			}
		}
		if (!matched)
			i++;
	}
}

static bool abk_pipe_src_is_libart(const struct iov_iter *from)
{
	unsigned long addr;
	struct vm_area_struct *vma;
	const char *name;
	bool is_libart = false;

	if (iter_is_ubuf(from)) {
		addr = (unsigned long)from->ubuf;
	} else if (iter_is_iovec(from)) {
		struct iovec iov = iov_iter_iovec(from);

		addr = (unsigned long)iov.iov_base;
	} else {
		return false;
	}

	if (!addr || !current->mm)
		return false;

	mmap_read_lock(current->mm);
	vma = find_vma(current->mm, addr);
	if (vma && addr >= vma->vm_start && vma->vm_file) {
		struct dentry *dentry = vma->vm_file->f_path.dentry;

		name = dentry ? dentry->d_name.name : NULL;
		if (name && (!strcmp(name, "libart.so") ||
			     !strcmp(name, "libartd.so")))
			is_libart = true;
	}
	mmap_read_unlock(current->mm);
	return is_libart;
}

static void abk_pipe_zero_page_range(struct page *page, unsigned int offset,
				     size_t len)
{
	unsigned char *data;

	if (!len)
		return;
	data = kmap_local_page(page);
	memset(data + offset, 0, len);
	kunmap_local(data);
}

static void abk_pipe_redact_page_range(struct page *page, unsigned int offset,
				       size_t len)
{
	unsigned char *data;

	if (!len)
		return;
	data = kmap_local_page(page);
	abk_pipe_redact_keywords(data + offset, len);
	kunmap_local(data);
}

static size_t abk_pipe_copy_page_from_iter(struct page *page, unsigned int offset,
					   size_t bytes, struct iov_iter *from)
{
	bool hide = abk_pipe_hide_active();
	bool user = user_backed_iter(from);
	bool libart = false;
	size_t copied;
	unsigned int start;

	if (hide && user)
		libart = abk_pipe_src_is_libart(from);

	copied = copy_page_from_iter(page, offset, bytes, from);
	if (!hide || !user || !copied)
		return copied;

	if (libart) {
		abk_pipe_zero_page_range(page, offset, copied);
		return copied;
	}

	/* Include a short tail of already-buffered bytes for merges so a keyword split
	 * between the previous small write and this write is still broken.
	 */
	start = offset;
	if (start > ABK_PIPE_KEYWORD_OVERLAP)
		start -= ABK_PIPE_KEYWORD_OVERLAP;
	else
		start = 0;
	abk_pipe_redact_page_range(page, start, offset + copied - start);
	return copied;
}
'''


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
        sys.stderr.write("usage: patch_abk_pipe_mem_hide.py <kernel_root>\n")
        return 2

    path = resolve(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER in text:
        print("[skip] " + REL_SRC + " (already patched)")
        return 0

    merge_old = "ret = copy_page_from_iter(buf->page, offset, chars, from);"
    merge_new = "ret = abk_pipe_copy_page_from_iter(buf->page, offset, chars, from);"
    new_old = "copied = copy_page_from_iter(page, 0, PAGE_SIZE, from);"
    new_new = "copied = abk_pipe_copy_page_from_iter(page, 0, PAGE_SIZE, from);"
    fn_anchor = (
        "static ssize_t\n"
        "pipe_write(struct kiocb *iocb, struct iov_iter *from)\n"
        "{\n"
    )

    for label, needle in (
        ("merge copy call", merge_old),
        ("new-page copy call", new_old),
        ("pipe_write definition", fn_anchor),
        ("mm include", INCLUDE_ANCHOR),
    ):
        if text.count(needle) != 1:
            die("anchor '%s' matched %d times (expected 1) in %s"
                % (label, text.count(needle), path))

    text = text.replace(merge_old, merge_new, 1)
    text = text.replace(new_old, new_new, 1)
    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(fn_anchor, HELPER + fn_anchor, 1)

    if text.count(MARKER) < 3:
        die("verification failed: marker missing in %s" % path)
    if text.count("abk_pipe_copy_page_from_iter(") != 3:
        die("verification failed: expected helper plus two call sites")
    if text.count("abk_pipe_hide_active(") != 2:
        die("verification failed: expected helper definition plus call")
    if "static ssize_t\npipe_write(struct kiocb *iocb, struct iov_iter *from)\n{\n" not in text:
        die("verification failed: pipe_write definition changed")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)

    print("[patch] " + REL_SRC + " (unprivileged pipe reads: ART/libart metadata and "
          "LSPosed/Xposed keywords filtered; system/root/allowlist keep full view)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
