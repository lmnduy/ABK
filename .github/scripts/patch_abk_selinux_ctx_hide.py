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

Touched files:
    security/selinux/hooks.c
        selinux_inode_setxattr(): app-facing EINVAL check (as above).
    KernelSU kernel/feature/selinux_hide/selinux_hide_auto.c (when present)
        ksu_handle_selinux_inode_setxattr(): allow KSU-allowlisted root apps
        through to call_orig so they keep the full native view.
    Re-running is a no-op; missing anchors abort with exit code 2.
"""
import os
import sys

MARKER = "ABK_APP_SELINUX_CTX_HIDE"
KSU_MARKER = "ABK_SELINUX_ALLOWLIST_EXEMPT"
KSU_HOOK_ANCHOR = (
    "    if (likely(ksu_get_uid_t(current_uid()) < 10000) || strcmp(name, XATTR_NAME_SELINUX))\n"
    "        goto call_orig;\n"
)
KSU_HOOK_ADD = (
    "    /* ABK " + KSU_MARKER + ": KSU-allowlisted root apps keep the native SELinux view. */\n"
    "    {\n"
    "        extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
    "        if (ksu_get_uid_t(current_uid()) >= 10000 &&\n"
    "            __ksu_is_allow_uid_for_current(ksu_get_uid_t(current_uid())))\n"
    "            goto call_orig;\n"
    "    }\n"
)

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


def patch_ksu_hook(root):
    """KSU's own inode_setxattr LSM hook must also exempt KSU-allowlisted apps."""
    candidates = []
    for base in (root, os.path.join(root, "common")):
        for dirpath, _dirnames, filenames in os.walk(base):
            if "selinux_hide_auto.c" in filenames:
                candidates.append(os.path.join(dirpath, "selinux_hide_auto.c"))
        if candidates:
            break
    if not candidates:
        print("[skip] no KernelSU selinux_hide_auto.c below " + root)
        return
    path = candidates[0]
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()
    if KSU_MARKER in text:
        print("[skip] " + path + " (allowlist exemption already present)")
        return
    if text.count(KSU_HOOK_ANCHOR) != 1:
        die("KSU inode_setxattr hook anchor matched %d times in %s"
            % (text.count(KSU_HOOK_ANCHOR), path))
    text = text.replace(KSU_HOOK_ANCHOR, KSU_HOOK_ADD + KSU_HOOK_ANCHOR, 1)
    if text.count(KSU_MARKER) != 1:
        die("verification failed: KSU allowlist exemption missing from " + path)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    print("[patch] " + path + " (KSU-allowlisted apps keep the native SELinux view)")


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_selinux_ctx_hide.py <kernel_root>\n")
        return 2
    path = locate(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER not in text:
        call_anchor = CALL_ANCHOR_6_1 if text.count(CALL_ANCHOR_6_1) >= 1 else CALL_ANCHOR_LEGACY
        n_calls = text.count(call_anchor)
        if n_calls < 1:
            die("inode_owner_or_capable gate matched 0 times in %s" % path)
        if text.count(HELPER_ANCHOR) < 1:
            die("selinux_inode_setxattr definition not found in %s" % path)
        if text.count(INCLUDE_ANCHOR) != 1:
            die("'#include <linux/string.h>' matched %d times (expected 1) in %s"
                % (text.count(INCLUDE_ANCHOR), path))

        text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
        # Insert the helper before the FIRST selinux_inode_setxattr definition; when
        # SUSFS 2.4.0+ is present the same signature also exists for its private copy.
        text = text.replace(HELPER_ANCHOR, HELPER + HELPER_ANCHOR, 1)
        text = text.replace(call_anchor, call_anchor + CALL_ADD)

        if text.count("abk_is_hidden_app_selinux_ctx") < 2:
            die("verification failed: helper or call site missing")

        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        print("[patch] " + path + " (root-framework SELinux contexts are EINVAL for app relabels: %d site(s))" % n_calls)
    else:
        print("[skip] " + path + " (already patched)")

    patch_ksu_hook(sys.argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
