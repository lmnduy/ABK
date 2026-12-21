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
    ordinary apps (uid >= 10000, not in the KernelSU allowlist) get a filtered pipe view.
    system apps, root and KernelSU-allowlisted apps keep the real view.

    For ordinary app writers:

      * pipe copies from a non-executable libart.so/libartd.so mapping of at most
        sizeof(unsigned long) bytes are zeroed, so an unprivileged ART registry
        census cannot validate the class-loader vtable.  Executable libart text and
        larger libart reads (ELF program headers, CRC chunks) are left intact;
      * for non-executable, non-libart user-backed pipe copies, the current copy is
        scanned in 30-byte steps with a 45-byte window (30 data bytes + 15 lookahead
        bytes).  Executable mappings are never keyword-filtered: the Memory card
        compares its own and libc/libart/linker executable text against backing ELF
        files, and altering it causes false integrity findings;
        Any keyword whose start falls in the first 30 bytes is complete inside that
        window; a start in the last 15 bytes is the next window's first bytes.
        When a window contains a hit, only that window is zeroed (30 bytes, extended
        through the matched keyword end if it lies in the lookahead), and the remaining
        lookahead bytes are reused by the next window.  This keeps clearing bounded to
        the current copy, avoids a fixed-size zero block, and covers every start without
        carrying state across windows.  Each keyword has its own state, 256-entry mask
        and exact length; each byte performs six fixed state updates, so a hit uses the
        matching keyword's own length and cannot be misattributed to another keyword
        ending at the same position.  The longest detector token
        (handlehookedmethod) is covered by its 12-byte prefix handlehooked so the
        30+15 window is sufficient.  Only current-copy bytes are ever modified;
        previous buffered bytes are never touched.

    A content scan is intentionally kept instead of zeroing every ART-heap pipe
    write: ordinary apps also carry normal Java byte arrays through pipes, and a
    region-wide zero would break that traffic.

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

# Keep this list in sync with the detector's family, not with a detector package name.
KEYWORDS = (
    "lsposed",
    "xposed",
    "lspatch",
    "lsplant",
    "lsphooker",
    # handlehookedmethod (18 bytes) is covered by this 12-byte prefix; the full
    # token cannot survive when the prefix window is cleared.  Keeping the longest
    # match at 12 bytes lets the 30+15 scan window complete every keyword.
    "handlehooked",
)
KEYWORD_MAX = max(len(keyword) for keyword in KEYWORDS)
SCAN_STEP = 30
SCAN_WINDOW = 45
if KEYWORD_MAX > SCAN_WINDOW - SCAN_STEP:
    raise SystemExit("keyword family exceeds the 30-byte step with 45-byte window")


KEYWORD_COUNT = len(KEYWORDS)
KEYWORD_LENGTHS = tuple(len(keyword) for keyword in KEYWORDS)
KEYWORD_END = tuple(1 << (length - 1) for length in KEYWORD_LENGTHS)

KEYWORD_MASKS = []
for keyword in KEYWORDS:
    masks = [0] * 256
    for pos, char in enumerate(keyword):
        masks[ord(char)] |= 1 << pos
        masks[ord(char.upper())] |= 1 << pos
    KEYWORD_MASKS.append(masks)

KEYWORD_TABLE_C = "\n".join(
    "\t{\n"
    + "\n".join(
        "\t\t" + ", ".join("0x%08xU" % mask for mask in masks[base:base + 8]) + ","
        for base in range(0, 256, 8)
    )
    + "\n\t},"
    for masks in KEYWORD_MASKS
)
if KEYWORD_TABLE_C.count("0x") != KEYWORD_COUNT * 256:
    raise SystemExit("generated keyword mask table has an unexpected size")
KEYWORD_LENGTHS_C = "\t" + ", ".join(str(length) for length in KEYWORD_LENGTHS) + ","
KEYWORD_END_C = "\t" + ", ".join("0x%08xU" % end for end in KEYWORD_END) + ","

HELPER = (
    r'''
/* ABK PIPE_MEM_HIDE_ABK: hide ART registry data and detector keywords from unprivileged
 * pipe-based self-memory reads.  Only the copied bytes are changed; userspace memory and
 * the mappings themselves stay untouched.  System (uid < 10000), root and KernelSU-
 * allowlisted readers retain the complete view.
 */
#if IS_ENABLED(CONFIG_KSU)
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
#endif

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

/* Each keyword has its own u32 case-insensitive Shift-And state and its own 256-entry
 * character mask.  The loop below updates all six states for every byte with a fixed
 * amount of work, so no keyword can be misattributed to another keyword that ends at
 * the same position, and the supplied length is always the exact matching word length.
 */
#define ABK_PIPE_KEYWORD_COUNT ''' + str(KEYWORD_COUNT) + r'''
static const u32 abk_pipe_keyword_masks[ABK_PIPE_KEYWORD_COUNT][256] = {
''' + KEYWORD_TABLE_C + r'''
};
static const u8 abk_pipe_keyword_lengths[ABK_PIPE_KEYWORD_COUNT] = {
''' + KEYWORD_LENGTHS_C + r'''
};
static const u32 abk_pipe_keyword_end[ABK_PIPE_KEYWORD_COUNT] = {
''' + KEYWORD_END_C + r'''
};
#define ABK_PIPE_SCAN_STEP 30
#define ABK_PIPE_SCAN_WINDOW 45
#define ABK_PIPE_SCAN_TAIL (ABK_PIPE_SCAN_WINDOW - ABK_PIPE_SCAN_STEP)

#define ABK_PIPE_SRC_LIBART 0x1U
#define ABK_PIPE_SRC_EXEC 0x2U

static unsigned int abk_pipe_src_flags(const struct iov_iter *from)
{
	unsigned long addr;
	struct vm_area_struct *vma;
	const char *name;
	unsigned int flags = 0;

	if (iter_is_ubuf(from)) {
		addr = (unsigned long)from->ubuf;
	} else if (iter_is_iovec(from)) {
		struct iovec iov = iov_iter_iovec(from);

		addr = (unsigned long)iov.iov_base;
	} else {
		return 0;
	}

	if (!addr || !current->mm)
		return 0;

	mmap_read_lock(current->mm);
	vma = find_vma(current->mm, addr);
	if (vma && addr >= vma->vm_start) {
		if (vma->vm_flags & VM_EXEC)
			flags |= ABK_PIPE_SRC_EXEC;
		if (vma->vm_file) {
			struct dentry *dentry = vma->vm_file->f_path.dentry;

			name = dentry ? dentry->d_name.name : NULL;
			if (name && (!strcmp(name, "libart.so") ||
				     !strcmp(name, "libartd.so")))
				flags |= ABK_PIPE_SRC_LIBART;
		}
	}
	mmap_read_unlock(current->mm);
	return flags;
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

static unsigned long abk_pipe_ubuf_addr(const struct iov_iter *from)
{
	if (iter_is_ubuf(from))
		return (unsigned long)from->ubuf;
	return 0;
}

static void abk_pipe_filter_page_range(struct page *page, unsigned int page_offset,
				       size_t copy_len, const unsigned char *tail,
				       size_t tail_len)
{
	unsigned char *data;
	size_t window_start;

	if (!copy_len)
		return;
	data = kmap_local_page(page);
	/* 30-byte steps over a 45-byte window.  With the keyword family capped at
	 * 12 bytes, every match starting in the first 30 bytes ends inside this
	 * window; a start in the trailing 15 bytes is handled by the next window.
	 * Thus per-window state can be reset without missing a boundary match.
	 */
	for (window_start = 0; window_start < copy_len;
	     window_start += ABK_PIPE_SCAN_STEP) {
		u32 states[ABK_PIPE_KEYWORD_COUNT] = { 0 };
		size_t max_end = 0;
		size_t scan_end = window_start + ABK_PIPE_SCAN_WINDOW;
		size_t data_end = copy_len + tail_len;
		size_t i;

		if (scan_end > data_end)
			scan_end = data_end;
		for (i = window_start; i < scan_end; i++) {
			unsigned int byte;
			unsigned int k;

			if (i < copy_len)
				byte = data[page_offset + i];
			else
				byte = tail[i - copy_len];
			for (k = 0; k < ABK_PIPE_KEYWORD_COUNT; k++) {
				u32 mask = abk_pipe_keyword_masks[k][byte];
				u32 next = ((states[k] << 1) & mask) |
					   (mask & 1U);
				size_t len;

				states[k] = next;
				if (!(next & abk_pipe_keyword_end[k]))
					continue;
				len = abk_pipe_keyword_lengths[k];
				if (i + 1 < len)
					continue;
				if (i + 1 - len >= window_start &&
				    i + 1 - len < window_start + ABK_PIPE_SCAN_STEP &&
				    i + 1 - len < copy_len && i + 1 > max_end)
					max_end = i + 1;
			}
		}
		if (max_end) {
			/* Zero only this checked window (extended through a keyword
			 * ending in lookahead).  Never touch bytes before the current
			 * copy; the remaining lookahead is reused by the next window.
			 */
			size_t clear_end = window_start + ABK_PIPE_SCAN_STEP;

			if (max_end > clear_end)
				clear_end = max_end;
			if (clear_end > copy_len)
				clear_end = copy_len;
			if (clear_end > window_start)
				memset(data + page_offset + window_start, 0,
				       clear_end - window_start);
		}
	}
	kunmap_local(data);
}

static size_t abk_pipe_copy_page_from_iter(struct page *page, unsigned int offset,
					   size_t bytes, struct iov_iter *from)
{
	unsigned char tail[ABK_PIPE_SCAN_TAIL];
	bool hide = abk_pipe_hide_active();
	bool user = user_backed_iter(from);
	bool libart = false;
	bool exec = false;
	unsigned int src_flags = 0;
	unsigned long src = 0;
	size_t copied;
	size_t tail_len = 0;

	if (hide && user) {
		src_flags = abk_pipe_src_flags(from);
		libart = (src_flags & ABK_PIPE_SRC_LIBART) != 0;
		exec = (src_flags & ABK_PIPE_SRC_EXEC) != 0;
		if (!libart && !exec)
			src = abk_pipe_ubuf_addr(from);
	}

	copied = copy_page_from_iter(page, offset, bytes, from);
	if (!hide || !user || !copied)
		return copied;

	/* libart: only the 8-byte non-executable pointer reads used by the ART
	 * ClassLoader vtable validation are zeroed.  Executable text and larger
	 * libart reads (ELF program headers, CRC chunks) must stay intact for the
	 * Memory card's self/system text and ELF integrity checks.
	 */
	if (libart) {
		if (!exec && copied <= sizeof(unsigned long))
			abk_pipe_zero_page_range(page, offset, copied);
		return copied;
	}

	/* Never keyword-filter executable mappings: Memory compares its own text
	 * and libc/libart/linker executable text against the backing ELF files.
	 */
	if (exec)
		return copied;

	if (src) {
		/* Read-only lookahead from the same user buffer, so a keyword
		 * starting at the end of this copy can be completed and broken
		 * inside the current copy.  It is never written back.
		 */
		unsigned long left = copy_from_user(tail,
			(void __user *)(src + copied), ABK_PIPE_SCAN_TAIL);

		tail_len = ABK_PIPE_SCAN_TAIL - left;
	}
	abk_pipe_filter_page_range(page, offset, copied, tail, tail_len);
	return copied;
}
'''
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
    if text.count("abk_pipe_src_flags(") != 2:
        die("verification failed: expected source-flag helper definition plus call")
    if "ABK_PIPE_SRC_EXEC" not in text or "VM_EXEC" not in text:
        die("verification failed: executable-mapping classification missing")
    if text.count("abk_pipe_filter_page_range(") != 2:
        die("verification failed: expected filter helper definition plus call")
    if text.count("abk_pipe_keyword_masks") != 2:
        die("verification failed: expected per-keyword mask table definition plus use")
    if "u32 states[ABK_PIPE_KEYWORD_COUNT]" not in text:
        die("verification failed: per-keyword u32 state array missing")
    if "ABK_PIPE_SCAN_TAIL (ABK_PIPE_SCAN_WINDOW - ABK_PIPE_SCAN_STEP)" not in text:
        die("verification failed: 15-byte lookahead definition missing")
    if "static ssize_t\npipe_write(struct kiocb *iocb, struct iov_iter *from)\n{\n" not in text:
        die("verification failed: pipe_write definition changed")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)

    print("[patch] " + REL_SRC + " (unprivileged pipe reads: 8-byte non-exec libart "
          "vtable reads are zeroed; executable mappings untouched; "
          "30-byte steps with 45-byte window; system/root/allowlist keep full view)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
