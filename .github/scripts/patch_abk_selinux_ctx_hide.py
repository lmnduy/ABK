#!/usr/bin/env python3
"""ABK: reject root-framework SELinux contexts in app relabel requests.

Usage:
    patch_abk_selinux_ctx_hide.py <kernel_root>

Background (Duck Detector 2026.12.14, SELinux "Enforcing with audit rewrite"):

    KernelSU's selinux_hide hook on selinux_inode_setxattr() parses an app-supplied
    security.selinux value with security_context_to_sid_live(); contexts such as
    u:r:ksu:s0, u:object_r:ksu_file:s0, u:r:magisk:s0 and u:object_r:lsposed_file:s0
    still resolve there, so the request reaches the relabelfrom/relabelto AVC checks
    and fails with EACCES instead of EINVAL.  A probe that creates a NETLINK_SELINUX
    socket and calls setxattr("/proc/self/fd/N", "security.selinux", <context>)
    therefore learns which privileged types exist in the live policy; SUSFS AVC log
    spoofing then rewrites the ksu tsid to priv_app, which is visible in logcat as a
    fake tcontext.

    This patch makes the same hook answer -EINVAL (unknown context) for the known
    root-framework type prefixes when the caller is an app uid, before any AVC is
    evaluated.  Stock contexts are untouched, so the stock control keeps its EACCES
    result and the app-facing view is consistent with the selinuxfs context oracle.

Touched file: <ksu>/feature/selinux_hide/selinux_hide_auto.c (BakaSU/SukiSU layout).
Re-running is a no-op; missing anchors abort with exit code 2.
"""
import os
import sys

MARKER = "ABK_APP_SELINUX_CTX_HIDE"

HELPER_ANCHOR = "static int (*inode_doinit_with_dentry_fn)(struct inode *inode, struct dentry *dentry);\n"

HELPER = (
    "\n"
    "/* ABK " + MARKER + ": types that only a root framework installs.  An app relabel\n"
    " * request naming one of them is reported as an unknown context (EINVAL), like a\n"
    " * stock policy would for a type it does not have.\n"
    " */\n"
    "static const char *const abk_hidden_ctx_prefixes[] = {\n"
    "\t\"u:r:ksu:\",\n"
    "\t\"u:object_r:ksu_file:\",\n"
    "\t\"u:object_r:ksu_data_file:\",\n"
    "\t\"u:r:magisk:\",\n"
    "\t\"u:object_r:magisk_file:\",\n"
    "\t\"u:object_r:lsposed_file:\",\n"
    "\t\"u:r:droidspacesd:\",\n"
    "\t\"u:r:msd_app:\",\n"
    "\t\"u:r:msd_daemon:\",\n"
    "\t\"u:object_r:xposed_data:\",\n"
    "\t\"u:object_r:xposed_file:\",\n"
    "\t\"u:r:adbroot:\",\n"
    "\t\"u:object_r:zygisk_file:\",\n"
    "\t\"u:object_r:yukizygisk_file:\",\n"
    "\t\"u:r:kp:\",\n"
    "};\n"
    "\n"
    "static bool abk_is_hidden_app_selinux_ctx(const void *value, size_t size)\n"
    "{\n"
    "\tsize_t i;\n"
    "\n"
    "\tif (!value || !size)\n"
    "\t\treturn false;\n"
    "\tfor (i = 0; i < ARRAY_SIZE(abk_hidden_ctx_prefixes); i++) {\n"
    "\t\tsize_t len = strlen(abk_hidden_ctx_prefixes[i]);\n"
    "\n"
    "\t\tif (size >= len && !memcmp(value, abk_hidden_ctx_prefixes[i], len))\n"
    "\t\t\treturn true;\n"
    "\t}\n"
    "\treturn false;\n"
    "}\n"
)

CALL_ANCHOR = (
    "    if (likely(ksu_get_uid_t(current_uid()) < 10000) || strcmp(name, XATTR_NAME_SELINUX))\n"
    "        goto call_orig;\n"
)

CALL_ADD = (
    "\n"
    "    /* ABK " + MARKER + ": hide root-framework types from app relabels. */\n"
    "    if (abk_is_hidden_app_selinux_ctx(value, size))\n"
    "        return -EINVAL;\n"
)

INCLUDE_ANCHOR = "#include <linux/security.h>\n"
INCLUDE_ADD = (
    INCLUDE_ANCHOR
    + "#include <linux/kernel.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/string.h> /* ABK " + MARKER + " */\n"
)


def die(msg):
    sys.stderr.write("::error::" + msg + "\n")
    sys.exit(2)


def find_auto(root):
    candidates = [
        os.path.join(root, "common", "drivers", "kernelsu"),
        os.path.join(root, "drivers", "kernelsu"),
        os.path.join(root, "KernelSU", "kernel"),
        os.path.join(root, "kernel"),
        root,
    ]
    for base in candidates:
        for rel in ("feature/selinux_hide/selinux_hide_auto.c", "selinux_hide_auto.c"):
            path = os.path.join(base, rel)
            if os.path.isfile(path):
                return path
    die("selinux_hide_auto.c not found below " + root)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_selinux_ctx_hide.py <kernel_root>\n")
        return 2
    path = find_auto(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER in text:
        print("[skip] " + path + " (already patched)")
        return 0

    for anchor, label in (
        (HELPER_ANCHOR, "inode_doinit_with_dentry_fn declaration"),
        (CALL_ANCHOR, "uid/name gate in ksu_handle_selinux_inode_setxattr"),
    ):
        if text.count(anchor) != 1:
            die("anchor '%s' matched %d times (expected 1) in %s"
                % (label, text.count(anchor), path))

    if INCLUDE_ANCHOR not in text:
        die("missing '#include <linux/security.h>' in " + path)

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(HELPER_ANCHOR, HELPER_ANCHOR + HELPER, 1)
    text = text.replace(CALL_ANCHOR, CALL_ANCHOR + CALL_ADD, 1)

    if text.count("abk_is_hidden_app_selinux_ctx") != 2:
        die("verification failed: helper or call site missing")
    if text.count("return -EINVAL;") < 1:
        die("verification failed: rejection branch missing")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + path + " (root-framework SELinux contexts are EINVAL for app relabels)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
