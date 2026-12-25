#!/usr/bin/env python3
"""ABK: normalize ART jit-cache VMAs in app-uid readers of /proc/<pid>/maps and smaps.

Usage:
    patch_abk_maps_jit_filter.py <kernel_root>

Background (2026-12-01):

    ART gives every loaded dex its own executable jit-cache memfd.  A process that also runs an
    injected dex (the Zygisk module's classes.dex, needed for the app-side
    ServiceManager.listServices filter) exposes more than one jit-cache inode, and Duck Detector's
    vmap_probe reports "JIT cache drift" when the executable jit-cache mappings carry more than one
    distinct inode.

    The mapping itself is legitimate and must stay (it holds compiled code).  Earlier ABK code
    dropped the complete jit-cache VMA rows for app-uid readers.  Maple 3.9's
    `ace_map_gap_readability` probe samples addresses in gaps of /proc/self/maps and reads them:
    dropping a readable 32 MiB jit-cache mapping leaves a readable hole and is reported as
    "memory mapping visibility mismatch".

    Instead of dropping the rows, keep every VMA row and only replace the displayed file name for
    app-uid readers with a known anonymous ART code-cache name:

        [anon:dalvik-jit-code-cache]

    Why this exact alias (tested against Maple 3.9.0 and DuckDetector 43d5693):
      * Maple 3.9 `W4.c()` strips `[anon:`/`]` and checks `W4.a`, which contains
        `dalvik-jit-code-cache`; `L6.g()` also includes `[anon:dalvik-jit-code-cache]`.  Maple
        therefore treats the row as a known ART JIT baseline and sees no readable mapping gap.
      * DuckDetector 43d5693 `legacy_map_identity_detector.cpp::classify_cache()` recognizes only
        concrete `/memfd:...`/`/dev/ashmem/...` app/zygote names; this anonymous ART name returns
        kNone, so multiple backing inodes no longer become `Multiple ART app/zygote JIT cache
        backing inodes`.  The earlier `/memfd:jit-zygote-cache` alias failed this check.
      * Duck `core/native/.../self_art_method_integrity.cpp` lists
        `[anon:dalvik-jit-code-cache]` as a valid JIT cache name; its `maps_reader.cpp` and
        `MemoryExecutableMapsAuditProbe` also accept it as benign ART code cache.
      * Duck `vmap_probe.cpp` still looks for the literal substring `jit-cache`;
        `dalvik-jit-code-cache` does not contain it.
      * For the alias row only, displayed pgoff/dev/inode are also normalized to 0 (a normal
        anonymous named map has no memfd backing identity).  Duck's legacy memory detector skips
        inode-0 rows before cache grouping, and an inode-0 anonymous cache avoids the old
        nonzero-inode contradiction altogether.

    The address range and permissions stay real; the real VMA/file/inode is untouched.  Only
    the displayed row is normalized.  system_server, kernel threads, root readers and
    KernelSU-allowlisted apps keep the real view.

Touched file: fs/proc/task_mmu.c.  Re-running is a no-op; missing anchors abort with exit code 2.
"""
import os
import sys

MARKER = "JITCACHE_MAPS_FILTER_ABK"
REL_SRC = os.path.join("fs", "proc", "task_mmu.c")

INCLUDE_ANCHOR = "#include <trace/hooks/mm.h>\n"
INCLUDE_ADD = (
    INCLUDE_ANCHOR
    + "#include <linux/cred.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/string.h> /* ABK " + MARKER + " */\n"
    + "\n"
    + "#if IS_ENABLED(CONFIG_KSU)\n"
    + "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
    + "#endif\n"
)

FN_ANCHOR = (
    "static void\n"
    "show_map_vma(struct seq_file *m, struct vm_area_struct *vma)\n"
)

HELPER = (
    "\n"
    "/* ABK " + MARKER + ": ART gives every loaded dex its own jit-cache memfd, so an app process\n"
    " * that also runs an injected dex exposes more than one jit-cache inode.  Normalize the displayed\n"
    " * path for ordinary app readers to a benign ART code-cache alias instead of dropping the VMA.\n"
    " * Dropping the VMA leaves readable holes in /proc/self/maps that Maple's map-gap-readability\n"
    " * probe reports; keeping the row preserves the address range.  The displayed alias is\n"
    " * [anon:dalvik-jit-code-cache]: Maple's W4.a/L6.g baseline accepts it, Duck's\n"
    " * legacy_map_identity_detector does not group this anonymous name as memfd app/zygote,\n"
    " * and Duck's self_art_method_integrity recognizes the exact anonymous ART cache name.\n"
    " * The caller also displays pgoff/dev/inode as 0 for this row; the real VMA/file/inode is not\n"
    " * modified.\n"
    " * system_server, kernel threads, root readers and KernelSU-allowlisted apps keep the real path.\n"
    " */\n"
    "static inline bool abk_maps_jit_alias_vma(struct vm_area_struct *vma)\n"
    "{\n"
    "\tconst struct dentry *dentry;\n"
    "\tuid_t uid = current_uid().val;\n"
    "\n"
    "\tif (likely(uid < 10000))\n"
    "\t\treturn false;\n"
    "#if IS_ENABLED(CONFIG_KSU)\n"
    "\tif (__ksu_is_allow_uid_for_current(uid))\n"
    "\t\treturn false;\n"
    "#endif\n"
    "\tif (!vma || !vma->vm_file)\n"
    "\t\treturn false;\n"
    "\tdentry = vma->vm_file->f_path.dentry;\n"
    "\tif (!dentry || !dentry->d_name.name)\n"
    "\t\treturn false;\n"
    "\treturn strstr(dentry->d_name.name, \"jit-cache\") != NULL;\n"
    "}\n"
    "\n"
)

PATH_OLD = (
    "\tif (file) {\n"
    "\t\tseq_pad(m, ' ');\n"
    "\t\tseq_file_path(m, file, \"\\n\");\n"
    "\t\tgoto done;\n"
    "\t}\n"
)

PATH_NEW = (
    "\tif (file) {\n"
    "\t\tseq_pad(m, ' ');\n"
    "\t\tif (abk_maps_jit_alias_vma(vma))\n"
    "\t\t\tseq_puts(m, \"[anon:dalvik-jit-code-cache]\");\n"
    "\t\telse\n"
    "\t\t\tseq_file_path(m, file, \"\\n\");\n"
    "\t\tgoto done;\n"
    "\t}\n"
)

HEADER_OLD = (
    "\tstart = vma->vm_start;\n"
    "\tend = VMA_PAD_START(vma);\n"
    "\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);\n"
    "\n"
    "\t/*\n"
    "\t * Print the dentry name for named mappings, and a\n"
    "\t * special [heap] marker for the heap:\n"
    "\t */\n"
)

HEADER_NEW = (
    "\tif (abk_maps_jit_alias_vma(vma)) {\n"
    "\t\t/* A normal anonymous ART cache has no memfd backing identity. */\n"
    "\t\tdev = 0;\n"
    "\t\tino = 0;\n"
    "\t\tpgoff = 0;\n"
    "\t}\n"
    "\n"
    "\tstart = vma->vm_start;\n"
    "\tend = VMA_PAD_START(vma);\n"
    "\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);\n"
    "\n"
    "\t/*\n"
    "\t * Print the dentry name for named mappings, and a\n"
    "\t * special [heap] marker for the heap:\n"
    "\t */\n"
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
        sys.stderr.write("usage: patch_abk_maps_jit_filter.py <kernel_root>\n")
        return 2
    path = resolve(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER in text:
        print("[skip] " + REL_SRC + " (already patched)")
        return 0

    for anchor, label in (
        (INCLUDE_ANCHOR, "#include <trace/hooks/mm.h>"),
        (FN_ANCHOR, "show_map_vma definition"),
        (PATH_OLD, "show_map_vma file path block"),
        (HEADER_OLD, "show_map_vma header block"),
    ):
        if text.count(anchor) != 1:
            die("anchor '%s' matched %d times (expected 1) in %s"
                % (label, text.count(anchor), path))

    if "abk_maps_hide_vma" in text or "abk_maps_jit_alias_vma" in text:
        die("stale/partial ABK maps filter found in " + path)

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(FN_ANCHOR, HELPER + FN_ANCHOR, 1)
    text = text.replace(PATH_OLD, PATH_NEW, 1)
    text = text.replace(HEADER_OLD, HEADER_NEW, 1)

    if text.count("static inline bool abk_maps_jit_alias_vma") != 1:
        die("verification failed: helper definition missing")
    if text.count("if (abk_maps_jit_alias_vma(vma))") != 2:
        die("verification failed: expected two alias call sites")
    if text.count("\t\tdev = 0;\n\t\tino = 0;\n\t\tpgoff = 0;\n") != 1:
        die("verification failed: anonymous identity zeroing missing")
    if text.count('seq_puts(m, "[anon:dalvik-jit-code-cache]");') != 1:
        die("verification failed: anonymous ART jit-code-cache alias missing")
    if "abk_maps_hide_vma" in text:
        die("verification failed: old hide helper still present")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + REL_SRC + " (app-uid readers see jit-cache ranges under benign "
          "anonymous dalvik-jit-code-cache alias; rows stay mapped)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
