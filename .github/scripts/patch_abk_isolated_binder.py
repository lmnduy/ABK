#!/usr/bin/env python3
"""ABK: keep the isolated-worker -> target-app call chain for system APIs.

Isolated/app-zygote workers have UID 90000-99999.  HMA's per-target
PackageManager/ActivityManager/Settings hooks live in system_server and are
keyed by the target app's normal UID, so a worker that queries a system API is
not seen as the app it belongs to.  This patch translates only the Binder
sender identity that system_server observes: sender_euid is the target app's
UID and sender_pid is the target app's main-process PID.  The worker's own
UID/GID/PID, /proc entries and SELinux domain are not changed, so
Process.isIsolated() and isolated-service binding keep working.

Scope:
  * the transaction must be delivered to system_server (uid 1000, comm
    "system_server");
  * the sender must be an isolated worker of an explicitly configured HMA
    target (mode-5 table), never a KSU-allowlisted/root app;
  * the ActivityManagerService Binder node is excluded: AMS attach/lifecycle
    calls need the real isolated pid/uid (mPidsSelfLocked + startUid/startSeq);
  * transactions to the app's own Binder services, keystore2 or any other
    process keep the worker's real uid/pid.

Usage:
    patch_abk_isolated_binder.py <kernel_root>
"""
import os
import sys

MARKER = "ABK_ISOLATED_BINDER"
SRC_REL = os.path.join("drivers", "android", "binder.c")

INCLUDE_ANCHOR = "#include <linux/sched/mm.h>\n"
INCLUDE_ADD = (
    INCLUDE_ANCHOR
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "#include <linux/susfs.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/uidgid.h> /* ABK " + MARKER + " */\n"
    + "#include <linux/pid.h> /* ABK " + MARKER + " */\n"
    + "#endif\n"
)

AMS_NODE_ANCHOR = '#include "binder_internal.h"\n'
AMS_NODE_HELPER = r'''/* ABK_AMS_NODE: ActivityManagerService must keep the real isolated uid/pid.
 * AMS attachApplicationLocked() takes pid/uid from Binder.getCallingPid/Uid(),
 * looks the process up in mPidsSelfLocked by pid, and verifies
 * ProcessRecord.getStartUid()/getStartSeq().  finishAttachApplication() repeats
 * those checks.  A mapped (target-app) identity makes AMS find the main app's
 * ProcessRecord with a different startSeq, so it kills the wrong process.
 *
 * The first attachApplication (26) or MIUI attachApplicationExt (371) from an
 * isolated process identifies the AMS Binder node; from then on that node's
 * sender identity is never translated.  Other system_server nodes (PackageManager,
 * SettingsProvider, Imm, Installer, Accessibility, ...) are still translated.
 * The lifecycle codes are also a fallback in case the node has not been marked
 * yet.  These numbers are Android 16 / this MIUI IActivityManager interface.
 */
#define ABK_AMS_NODE_SLOTS 8
#define ABK_AMS_CODE_ATTACH 26
#define ABK_AMS_CODE_FINISH_ATTACH 27
#define ABK_AMS_CODE_PUBLISH_SERVICE 41
#define ABK_AMS_CODE_STOP_SERVICE 51
#define ABK_AMS_CODE_SERVICE_DONE 63
#define ABK_AMS_CODE_CHECK_PERMISSION_DEVICE 263
#define ABK_AMS_CODE_ATTACH_EXT 371

struct abk_ams_node_mark {
	struct binder_node *node;
	int debug_id;
};
static struct abk_ams_node_mark abk_ams_nodes[ABK_AMS_NODE_SLOTS];
static DEFINE_SPINLOCK(abk_ams_nodes_lock);

static bool abk_ams_node_seen(void)
{
	unsigned long flags;
	bool seen = false;
	int i;

	spin_lock_irqsave(&abk_ams_nodes_lock, flags);
	for (i = 0; i < ABK_AMS_NODE_SLOTS; i++) {
		if (abk_ams_nodes[i].node) {
			seen = true;
			break;
		}
	}
	spin_unlock_irqrestore(&abk_ams_nodes_lock, flags);
	return seen;
}

static bool abk_is_ams_node(struct binder_node *node)
{
	unsigned long flags;
	bool found = false;
	int i;

	if (!node)
		return false;
	spin_lock_irqsave(&abk_ams_nodes_lock, flags);
	for (i = 0; i < ABK_AMS_NODE_SLOTS; i++) {
		if (abk_ams_nodes[i].node == node &&
		    abk_ams_nodes[i].debug_id == node->debug_id) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&abk_ams_nodes_lock, flags);
	return found;
}

static void abk_mark_ams_node(struct binder_node *node)
{
	unsigned long flags;
	int i;
	int free_slot = -1;

	if (!node)
		return;
	spin_lock_irqsave(&abk_ams_nodes_lock, flags);
	for (i = 0; i < ABK_AMS_NODE_SLOTS; i++) {
		if (abk_ams_nodes[i].node == node &&
		    abk_ams_nodes[i].debug_id == node->debug_id) {
			spin_unlock_irqrestore(&abk_ams_nodes_lock, flags);
			return;
		}
		if (free_slot < 0 && !abk_ams_nodes[i].node)
			free_slot = i;
	}
	if (free_slot < 0)
		free_slot = 0;
	abk_ams_nodes[free_slot].node = node;
	abk_ams_nodes[free_slot].debug_id = node->debug_id;
	spin_unlock_irqrestore(&abk_ams_nodes_lock, flags);
}
'''

SENDER_PID_OLD = (
    "\t\t\ttrd->sender_pid =\n"
    "\t\t\t\ttask_tgid_nr_ns(sender,\n"
    "\t\t\t\t\t\ttask_active_pid_ns(current));\n"
)
SENDER_PID_NEW = (
    SENDER_PID_OLD
    + "#ifdef CONFIG_KSU_SUSFS\n"
    + "\t\t\t{\n"
    + "\t\t\t\tuid_t abk_real = __kuid_val(task_uid(sender));\n"
    + "\t\t\t\tif (abk_real >= 90000 && abk_real <= 99999 &&\n"
    + "\t\t\t\t    proc->tsk &&\n"
    + "\t\t\t\t    __kuid_val(task_uid(proc->tsk)) == 1000 &&\n"
    + "\t\t\t\t    !strcmp(proc->tsk->group_leader->comm, \"system_server\")) {\n"
    + "\t\t\t\t\tuid_t abk_target = __kuid_val(t->sender_euid);\n"
    + "\t\t\t\t\tpid_t abk_target_pid = 0;\n"
    + "\t\t\t\t\tif (susfs_abk_isolated_binder_target_ok(abk_target))\n"
    + "\t\t\t\t\t\tabk_target_pid = susfs_abk_target_main_pid(abk_target);\n"
    + "\t\t\t\t\tif (abk_target_pid > 0)\n"
    + "\t\t\t\t\t\ttrd->sender_pid = abk_target_pid;\n"
    + "\t\t\t\t}\n"
    + "\t\t\t}\n"
    + "#endif\n"
)

SENDER_OLD = "\tt->sender_euid = task_euid(proc->tsk);\n"
SENDER_NEW = (
    "\t/* ABK " + MARKER + ": translate the isolated-worker -> target-app call\n"
    "\t * chain only for transactions that are being delivered to system_server.\n"
    "\t * The worker keeps its real uid/gid/pid and SELinux domain; this keeps\n"
    "\t * Process.isIsolated() and isolated-service binding intact.  The AMS\n"
    "\t * Binder node is identified by its attach codes and never translated:\n"
    "\t * AMS attach/lifecycle needs the real isolated pid/uid to find the right\n"
    "\t * ProcessRecord.  App-internal and keystore2 Binder calls stay real too.\n"
    "\t */\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t{\n"
    "\t\tuid_t abk_real = __kuid_val(task_uid(proc->tsk));\n"
    "\t\tuid_t abk_sender = task_euid(proc->tsk).val;\n"
    "\t\tif (abk_real >= 10000 && abk_real < 20000)\n"
    "\t\t\tsusfs_abk_note_target_main(abk_real, proc->pid);\n"
    "\t\tif (!reply && abk_real >= 90000 && abk_real <= 99999 &&\n"
    "\t\t    target_proc->tsk && target_node &&\n"
    "\t\t    __kuid_val(task_uid(target_proc->tsk)) == 1000 &&\n"
    "\t\t    !strcmp(target_proc->tsk->group_leader->comm, \"system_server\")) {\n"
    "\t\t\tu32 abk_code = tr->code;\n"
    "\t\t\tbool abk_ams_code = (abk_code == ABK_AMS_CODE_ATTACH ||\n"
    "\t\t\t\t\t     abk_code == ABK_AMS_CODE_FINISH_ATTACH ||\n"
    "\t\t\t\t\t     abk_code == ABK_AMS_CODE_PUBLISH_SERVICE ||\n"
    "\t\t\t\t\t     abk_code == ABK_AMS_CODE_STOP_SERVICE ||\n"
    "\t\t\t\t\t     abk_code == ABK_AMS_CODE_SERVICE_DONE ||\n"
    "\t\t\t\t\t     abk_code == ABK_AMS_CODE_CHECK_PERMISSION_DEVICE ||\n"
    "\t\t\t\t\t     abk_code == ABK_AMS_CODE_ATTACH_EXT);\n"
    "\t\t\t/* Identify the AMS Binder node on isolated attach.  MIUI's\n"
    "\t\t\t * attachApplicationExt (371) is re-marked after a system_server\n"
    "\t\t\t * restart; standard attachApplication (26) is only used while no\n"
    "\t\t\t * AMS node is known yet (26 is also IPackageManager.isUidPrivileged).\n"
    "\t\t\t */\n"
    "\t\t\tif (abk_code == ABK_AMS_CODE_ATTACH_EXT ||\n"
    "\t\t\t    (abk_code == ABK_AMS_CODE_ATTACH && !abk_ams_node_seen()))\n"
    "\t\t\t\tabk_mark_ams_node(target_node);\n"
    "\t\t\tif (abk_ams_code || abk_is_ams_node(target_node)) {\n"
    "\t\t\t\tt->sender_euid = task_euid(proc->tsk);\n"
    "\t\t\t} else {\n"
    "\t\t\t\tuid_t abk_target = susfs_abk_effective_caller_uid(abk_sender);\n"
    "\t\t\t\tif (abk_target != abk_sender &&\n"
    "\t\t\t\t    susfs_abk_isolated_binder_target_ok(abk_target) &&\n"
    "\t\t\t\t    susfs_abk_target_main_pid(abk_target) > 0)\n"
    "\t\t\t\t\tt->sender_euid = KUIDT_INIT(abk_target);\n"
    "\t\t\t\telse\n"
    "\t\t\t\t\tt->sender_euid = task_euid(proc->tsk);\n"
    "\t\t\t}\n"
    "\t\t} else {\n"
    "\t\t\tt->sender_euid = task_euid(proc->tsk);\n"
    "\t\t}\n"
    "\t}\n"
    "#else\n"
    "\tt->sender_euid = task_euid(proc->tsk);\n"
    "#endif\n"
)


def die(msg):
    sys.stderr.write("::error::" + msg + "\n")
    sys.exit(2)


def resolve(root):
    for base in (os.path.join(root, "common"), root):
        path = os.path.join(base, SRC_REL)
        if os.path.isfile(path):
            return path
    die("expected file not found: " + SRC_REL + " (looked in <root>/common and <root>)")


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: patch_abk_isolated_binder.py <kernel_root>\n")
        return 2

    path = resolve(sys.argv[1])
    with open(path, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()

    if MARKER in text:
        print("[skip] " + SRC_REL + " (already patched)")
        return 0

    if text.count(INCLUDE_ANCHOR) != 1:
        die("include anchor matched %d times (expected 1) in %s"
            % (text.count(INCLUDE_ANCHOR), path))
    if text.count(AMS_NODE_ANCHOR) != 1:
        die("binder_internal include anchor matched %d times (expected 1) in %s"
            % (text.count(AMS_NODE_ANCHOR), path))
    if text.count(SENDER_OLD) != 1:
        die("sender_euid assignment matched %d times (expected 1) in %s"
            % (text.count(SENDER_OLD), path))
    if text.count(SENDER_PID_OLD) != 1:
        die("sender_pid assignment matched %d times (expected 1) in %s"
            % (text.count(SENDER_PID_OLD), path))

    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(AMS_NODE_ANCHOR, AMS_NODE_ANCHOR + AMS_NODE_HELPER, 1)
    text = text.replace(SENDER_OLD, SENDER_NEW, 1)
    text = text.replace(SENDER_PID_OLD, SENDER_PID_NEW, 1)

    if text.count(MARKER) < 2:
        die("verification failed: marker missing in %s" % path)
    for token in (
        "susfs_abk_effective_caller_uid",
        "susfs_abk_note_target_main",
        "susfs_abk_target_main_pid",
        "susfs_abk_isolated_binder_target_ok",
        "system_server",
        "abk_ams_node_seen",
        "abk_is_ams_node",
        "abk_mark_ams_node",
        "ABK_AMS_CODE_ATTACH_EXT",
    ):
        if token not in text:
            die("verification failed: %s missing in %s" % (token, path))

    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)

    print("[patch] " + SRC_REL + " (isolated-worker Binder callers map to their "
          "target app only when the receiver is system_server; the AMS node and "
          "all other Binder targets keep the real identity)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
