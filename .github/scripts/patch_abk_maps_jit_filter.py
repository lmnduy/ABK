#!/usr/bin/env python3
"""ABK: hide ART jit-cache VMAs from app-uid readers of /proc/<pid>/maps and smaps.

Usage:
    patch_abk_maps_jit_filter.py <kernel_root>

Problem (2026-12-01):

    ART gives every loaded dex its own executable jit-cache memfd.  A process that only runs the
    APK has one; a process with an injected second dex (the Zygisk module's classes.dex, needed for
    the app-side ServiceManager.listServices filter) exposes two or three, and Duck Detector's
    vmap_probe reports "JIT cache drift" whenever the executable jit-cache mappings carry more than
    one distinct inode.

    The mapping itself is legitimate and must stay (it holds compiled code), so this filters only
    the listing: show_map()/show_smap() skip VMAs whose backing file is named jit-cache.  This
    applies to every ordinary app (uid >= 10000), not just to a detector: the same rows disappear
    for the whole app population.  system_server, kernel threads and root readers keep the real
    view, and nothing is unmapped or modified.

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
    "/* ABK " + MARKER + ": ART creates one executable jit-cache memfd per loaded dex, so an app\n"
    " * process that also runs an injected dex exposes more than one jit-cache inode and a detector\n"
    " * reads that as \"JIT cache drift\".  For every ordinary app (uid >= 10000), skip those VMAs\n"
    " * while listing: the mapping and its code stay untouched, only /proc/<pid>/maps and smaps omit\n"
    " * the line.  The filter is not detector-specific - it applies to the whole app population -\n"
    " * while system_server, kernel threads, root readers and KernelSU-allowlisted apps keep the\n"
    " * real view.\n"
    " */\n"
    "static inline bool abk_maps_hide_vma(struct vm_area_struct *vma)\n"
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

# Anchors use the signature plus the opening brace only: the body layout differs between kernel
# revisions (Android's pad-vma backport adds get_data_vma()/get_pad_vma(), the plain 6.1 layout
# passes the vma itself as the void* cursor), and a body anchor already broke one CI run.
SHOW_MAP_ANCHOR = "static int show_map(struct seq_file *m, void *v)\n{\n"
SHOW_MAP_ADD_TEMPLATE = (
    "\n"
    "\t/* ABK " + MARKER + " */\n"
    "\tif (abk_maps_hide_vma(@VMA@))\n"
    "\t\treturn 0;\n"
)

SHOW_SMAP_ANCHOR = "static int show_smap(struct seq_file *m, void *v)\n{\n"
SHOW_SMAP_ADD_TEMPLATE = (
    "\n"
    "\t/* ABK " + MARKER + " */\n"
    "\tif (abk_maps_hide_vma(@VMA@))\n"
    "\t\treturn 0;\n"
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
        (SHOW_MAP_ANCHOR, "show_map definition"),
        (SHOW_SMAP_ANCHOR, "show_smap definition"),
    ):
        if text.count(anchor) != 1:
            die("anchor '%s' matched %d times (expected 1) in %s"
                % (label, text.count(anchor), path))

    # The vma accessor differs between trees: Android's pad-vma backport exposes get_data_vma(),
    # while the plain 6.1 layout passes the vma itself as the void* iteration cursor.
    if "get_data_vma(" in text:
        vma_expr = "get_data_vma(v)"
    else:
        vma_expr = "(struct vm_area_struct *)v"

    map_add = SHOW_MAP_ADD_TEMPLATE.replace("@VMA@", vma_expr)
    smap_add = SHOW_SMAP_ADD_TEMPLATE.replace("@VMA@", vma_expr)

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(FN_ANCHOR, HELPER + FN_ANCHOR, 1)
    text = text.replace(SHOW_MAP_ANCHOR, SHOW_MAP_ANCHOR + map_add, 1)
    text = text.replace(SHOW_SMAP_ANCHOR, SHOW_SMAP_ANCHOR + smap_add, 1)

    if text.count("abk_maps_hide_vma(" + vma_expr + ")") != 2:
        die("verification failed: expected two call sites")
    if text.count("static inline bool abk_maps_hide_vma") != 1:
        die("verification failed: helper definition missing")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + REL_SRC + " (app-uid readers no longer see jit-cache VMAs; accessor "
          + vma_expr + ")")
    return 0


if __name__ == "__main__":
    sys.exit(main())
