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
    app-uid readers with a benign ART code-cache alias:

        /memfd:jit-zygote-cache (deleted)

    The address range, permissions, pgoff, dev and inode stay exactly as the real VMA.  For the
    avoiding-detection matching in DuckDetector:
      * its vmap probe looks for the literal substring "jit-cache"; "jit-zygote-cache" does not
        contain it, so multiple executable inodes no longer produce JIT cache drift;
      * its memory feature accepts "/memfd:jit-zygote-cache" as a benign ART code cache path.
    Maple's own ART baseline list (`W4.a`) and known-memfd list (`L6.g`) both include
    jit-zygote-cache as well, so it is not treated as an unknown executable memfd there either.
    Maple sees a mapped, readable range (no gap).  The real VMA, file and inode are untouched;
    only the displayed path is normalized.  system_server, kernel threads, root readers and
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
    " * jit-zygote-cache, which is in Maple's ART baseline list and is not the literal jit-cache\n"
    " * substring that Duck's vmap probe counts.  The real VMA/file/inode is not modified.\n"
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
    "\t\t\tseq_puts(m, \"/memfd:jit-zygote-cache (deleted)\");\n"
    "\t\telse\n"
    "\t\t\tseq_file_path(m, file, \"\\n\");\n"
    "\t\tgoto done;\n"
    "\t}\n"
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
    ):
        if text.count(anchor) != 1:
            die("anchor '%s' matched %d times (expected 1) in %s"
                % (label, text.count(anchor), path))

    if "abk_maps_hide_vma" in text or "abk_maps_jit_alias_vma" in text:
        die("stale/partial ABK maps filter found in " + path)

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(FN_ANCHOR, HELPER + FN_ANCHOR, 1)
    text = text.replace(PATH_OLD, PATH_NEW, 1)

    if text.count("static inline bool abk_maps_jit_alias_vma") != 1:
        die("verification failed: helper definition missing")
    if text.count("if (abk_maps_jit_alias_vma(vma))") != 1:
        die("verification failed: expected exactly one alias call site")
    if text.count("/memfd:jit-zygote-cache (deleted)") != 1:
        die("verification failed: benign jit-zygote-cache alias missing")
    if "abk_maps_hide_vma" in text:
        die("verification failed: old hide helper still present")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + REL_SRC + " (app-uid readers see jit-cache ranges under benign "
          "jit-zygote-cache alias; rows stay mapped)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
