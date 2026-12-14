#!/usr/bin/env python3
"""ABK: reject root-framework SELinux contexts in app relabel requests.

Usage:
    patch_abk_selinux_ctx_hide.py <kernel_root>

Background (Duck Detector 2026.12.14, SELinux "Enforcing with audit rewrite"):

    An app can create a NETLINK_SELINUX socket and call
    setxattr("/proc/self/fd/N", "security.selinux", <context>) to ask the kernel
    whether a context exists.  On a stock policy a context whose type is absent
    fails with EINVAL; a context that exists but cannot be relabeled fails with
    EACCES.  With a root framework installed, types such as u:r:ksu:s0,
    u:object_r:ksu_file:s0, u:r:magisk:s0 and u:object_r:lsposed_file:s0 exist in
    the live policy, so the probe sees EACCES and learns that the policy is not
    stock.  SUSFS AVC log spoofing then rewrites the ksu target SID to priv_app,
    which appears in logcat as a fake tcontext.

    This patch adds a check to selinux_inode_setxattr(): when an app uid
    (>= 10000) names one of the known root-framework type prefixes, the request
    fails with EINVAL before any relabelfrom/relabelto AVC is evaluated.  Stock
    contexts (for example u:r:app_zygote:s0) keep their stock EACCES result, so
    the app-facing view matches the selinuxfs context oracle and no denial with a
    spoofable ksu target SID is generated.  Callers with CAP_MAC_ADMIN keep the
    native force-parse path.

Touched file: security/selinux/hooks.c.  Re-running is a no-op; missing anchors
abort with exit code 2.
"""
import os
import sys

MARKER = "ABK_APP_SELINUX_CTX_HIDE"

HELPER_ANCHOR = "static int selinux_inode_setxattr(struct user_namespace *mnt_userns,\n"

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
    "#if IS_ENABLED(CONFIG_KSU)\n"
    "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
    "#endif\n"
    "\n"
    "static bool abk_is_hidden_app_selinux_ctx(uid_t uid, const void *value, size_t size)\n"
    "{\n"
    "\tsize_t i;\n"
    "\n"
    "\tif (uid < 10000 || !value || !size)\n"
    "\t\treturn false;\n"
    "#if IS_ENABLED(CONFIG_KSU)\n"
    "\tif (__ksu_is_allow_uid_for_current(uid))\n"
    "\t\treturn false;\n"
    "#endif\n"
    "\tfor (i = 0; i < ARRAY_SIZE(abk_hidden_ctx_prefixes); i++) {\n"
    "\t\tsize_t len = strlen(abk_hidden_ctx_prefixes[i]);\n"
    "\n"
    "\t\tif (size >= len && !memcmp(value, abk_hidden_ctx_prefixes[i], len))\n"
    "\t\t\treturn true;\n"
    "\t}\n"
    "\treturn false;\n"
    "}\n"
)

CALL_ANCHOR_6_1 = (
    "\tif (!inode_owner_or_capable(mnt_userns, inode))\n"
    "\t\treturn -EPERM;\n"
)
CALL_ANCHOR_LEGACY = (
    "\tif (!inode_owner_or_capable(inode))\n"
    "\t\treturn -EPERM;\n"
)
CALL_ADD = (
    "\n"
    "\t/* ABK " + MARKER + ": hide root-framework types from app relabels. */\n"
    "\tif (!has_cap_mac_admin(true) &&\n"
    "\t    abk_is_hidden_app_selinux_ctx(current_uid().val, value, size))\n"
    "\t\treturn -EINVAL;\n"
)

INCLUDE_ANCHOR = "#include <linux/string.h>\n"
INCLUDE_ADD = INCLUDE_ANCHOR + "#include <linux/cred.h> /* ABK " + MARKER + " */\n"


def die(msg):
    sys.stderr.write("::error::" + msg + "\n")
    sys.exit(2)


def locate(root):
    for base in (root, os.path.join(root, "common")):
        path = os.path.join(base, "security", "selinux", "hooks.c")
        if os.path.isfile(path):
            return path
    die("security/selinux/hooks.c not found below " + root)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_selinux_ctx_hide.py <kernel_root>\n")
        return 2
    path = locate(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER in text:
        print("[skip] " + path + " (already patched)")
        return 0

    call_anchor = CALL_ANCHOR_6_1 if text.count(CALL_ANCHOR_6_1) == 1 else CALL_ANCHOR_LEGACY
    if text.count(call_anchor) != 1:
        die("inode_owner_or_capable gate matched %d times (expected 1) in %s"
            % (text.count(call_anchor), path))
    if text.count(HELPER_ANCHOR) != 1:
        die("selinux_inode_setxattr definition matched %d times (expected 1) in %s"
            % (text.count(HELPER_ANCHOR), path))
    if text.count(INCLUDE_ANCHOR) != 1:
        die("'#include <linux/string.h>' matched %d times (expected 1) in %s"
            % (text.count(INCLUDE_ANCHOR), path))

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(HELPER_ANCHOR, HELPER + HELPER_ANCHOR, 1)
    text = text.replace(call_anchor, call_anchor + CALL_ADD, 1)

    if text.count("abk_is_hidden_app_selinux_ctx") != 2:
        die("verification failed: helper or call site missing")

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + path + " (root-framework SELinux contexts are EINVAL for app relabels)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
