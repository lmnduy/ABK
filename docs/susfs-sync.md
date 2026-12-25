# 同步上游 SUSFS 的操作手册

本文记录 **ABK 对上游 simonpunk/susfs4ksu 的依赖点**，每次同步上游之前/之后按这里的清单核对，可以少踩很多坑。

适用分支：`gki-android14-6.1`（BakaSU 6.1.138 构建）。

当前基线：**SUSFS v2.4.0（`fda3dab6d5a65fbd7e883760d49c311bdf8313d9`）+ BakaSU `963810b7a14406599ced98b8d64107921b01a951`**。

---

## 1. 怎么同步

1. 打开 `config/config`，确认 `custom=true`，把

   ```
   gki-android14-6.1=<新 commit>
   ```

   改成上游目标提交（旧的用 `#` 注释保留，方便回退）。
2. BakaSU 来源固定为官方 `Baka-SU/BakaSU`；KSU commit 钉在
   `.github/scripts/resolve-ksu-ref.sh` 的 `BAKASU_STABLE_REF` / `BAKASU_DEV_REF`。
   管理器 APK 从同一个官方 commit 的 `build-manager` 成功 run 下载（official 签名，
   内核 `EXPECTED_SIZE_BAKASU` / `EXPECTED_HASH_BAKASU` 只信任官方管理器）。
3. 触发 `.github/workflows/kernel-custom.yml`（`android14 / 6.1 / 138 / 2025-06 / BakaSU`）。
4. **按下面第 2 节的顺序**盯 CI 日志，任何一步报 `::error::` 就先修那一步，不要继续往下刷机。

> 上游 SUSFS 是「移动分支」（每次都取最新），所以本文的锚点会随上游漂移；
> 补丁脚本都写成「锚点不匹配就明确报错」，不会静默产出坏内核。

---

## 2. 同步后必须核对的补丁点（按 CI 执行顺序）

| # | CI 步骤 | 脚本 | 依赖上游的什么 | 失败时的典型报错 |
|---|---|---|---|---|
| 1 | 应用 ABK SUSFS 扩展补丁 | `patches/abk_susfs_v240.patch` | SUSFS v2.4.0 的 `fs/susfs.c`、`include/linux/susfs*.h`、`ksu_susfs/jni/*` | `Hunk #N FAILED` / 版本校验失败 |
| 2 | 为 BakaSU/SukiSU 注入 hide_from 派发 | `build.yml` 内嵌 Python | `supercall/dispatch.c` 的 `case CMD_SUSFS_ADD_SUS_PATH_LOOP:` | `dispatch anchor not found` |
| 3 | 隐藏 root 框架 SELinux 上下文 | `patch_abk_selinux_ctx_hide.py` | `hooks.c` 的 `selinux_inode_setxattr` / `susfs_selinux_inode_setxattr` 两处 `inode_owner_or_capable` 门；BakaSU `selinux_hide_auto.c` 的 `ksu_handle_selinux_inode_setxattr` | `anchor ... matched 0 times` |
| 4 | readdir/getdents 过滤 | `patch_susfs_readdir_filter.py` | `fs/readdir.c` 的 `ilookup` 块（5 个 actor）、`extern __attribute__((hot)) bool susfs_is_inode_sus_path`、`fs/susfs.c` 的 `susfs_is_uid_allowed_for_sus_path` 原型 | `expected at least 3 SUSFS ilookup blocks` / `anchor ... matched 0 times` |
| 5 | statfs/mountinfo 一致性 | `patch_susfs_statfs_consistency.py` | `fs/statfs.c` 的 SUSFS 包装 | `anchor ... matched 0 times` |
| 6 | mountinfo 重定向 app-uid 门控 | `patch_susfs_mount_app_uid.py` | `fs/namespace.c` 的 `CL_COPY_MNT_NS` 块（见 3.4）、`__lookup_mnt` 门控；`fs/proc/fd.c` | `anchor 'CL_COPY_MNT_NS block' matched 0 times` |
| 7 | mountinfo 视图一致性 | `patch_susfs_mount_view_consistency.py` | `fs/proc_namespace.c` 的 show 函数 | `anchor ... matched 0 times` |
| 8 | sus_map/open_redirect app-uid 门控 | `patch_susfs_sus_map_app_uid.py` | `include/linux/susfs_def.h` 的两个 `susfs_is_current_ksu_domain` 宏 | `anchor ... matched 0 times` |
| 9 | hidden-uid UID oracle | `patch_susfs_hidden_uid_oracle.py` | `kernel/sys.c` 的 getpriority/setpriority；`dispatch.c` 的 `CMD_SUSFS_ADD_SUS_PATH_HIDE_FROM` case | `anchor ... matched 0 times` |
| 10 | per-target hidden uid | `patch_susfs_hidden_uid_from.py` | `susfs.c` 的 `ABK_HIDDEN_UID_HLIST`；`kernel/sys.c` 的 `susfs_uid_is_hidden` 调用；`dispatch.c` | `anchor ... matched 0 times` |
| 11 | 隐藏 /dev debugfs 挂载 | `patch_hide_dev_debugfs.py` | `common/fs/proc_namespace.c` 的 `susfs_show_mountinfo/vfsmnt` | `expected file not found` / 锚点失败 |
| 12 | sus_path ENOENT 映射 | `patch_susfs_enoent_map.py` | `fs/susfs.c` 的 `susfs_is_inode_sus_path` 尾（`is_i_uid_not_allowed` 分支）、`fs/statfs.c`、`fs/namei.c` | `anchor 'susfs_is_inode_sus_path tail'` |
| 13 | BakaSU/SukiSU sus_type 注册 | `patch_susfs_bakasu_sus_types.py` | `sepolicy.c` 里没有 `susfs_add_sus_type` 时注入；新版 BakaSU 已内置则自动跳过 | 自动跳过 |
| 14 | sus_path uid 表忽略 ino 0 | `patch_susfs_ino_zero_guard.py` | `susfs_sus_path_uid_upsert` 的入参 guard | `anchor 'upsert guard (!inode \|\| uid < 0)' missing` |
| 15 | sus_path_loop per-uid 语义 | `patch_susfs_loop_mode.py` | `struct st_susfs_sus_path_list`、`susfs_add_sus_path_hide_from()` | `anchor ... matched 0 times` |
| 16 | 内核侧一次性加载策略文件 | `patch_susfs_policy_file.py` | `fs/susfs.c` 的 `susfs_run_sus_path_loop` / upsert | `anchor ... matched 0 times` |
| 17 | 挂载视角按 target uid 生效 | `patch_susfs_mount_per_uid.py` | `policy.tsv` 的 mode 4 行 | `anchor ... matched 0 times` |
| 18 | 让 per-uid 隐藏失败可见 | `patch_susfs_upsert_result.py` | `susfs_sus_path_uid_upsert` 返回值链路 | `anchor ... matched 0 times` |
| 19 | 应用侧可见性加固 | `patch_abk_app_vis.py` | `fs/susfs.c`、`fs/readdir.c` 的 `#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH` 注释、`extern __attribute__((hot))` 声明、`fs/namei.c` | `readdir ... anchor not found` / `namei ... anchor not found` |
| 20 | 未使用 cred 辅助函数 | `patch_susfs_unused_creds.py` | 上游有 `susfs_switch_to_ksu_domain()` / `susfs_restore_creds()` 但无 priority 配置时 | 编译报 `-Werror,-Wunused-function` |
| 21 | 规范化 jit-cache 映射路径/身份（含 map_files、numa_maps） | `patch_abk_maps_jit_filter.py` | `fs/proc/task_mmu.c`、`fs/proc/base.c` | `anchor ... matched 0 times` |

> 1 是**合并补丁**：它取代了旧的 `patches/60_add_per_uid_sus_path.patch`、
> `patch_susfs_hide_from_uid.py`、`patch_susfs_hidden_uid.py` 与
> `patch_susfs_app_uid_gate.py` 四步；per-target hidden uid 的 CLI/内核定义也在其中，
> 第 10 步仍会补齐 `kernel/sys.c` 与 BakaSU `dispatch.c`。

---

## 3. 上游改过、ABK 需要跟进的语义

### 3.1 SELinux 隐藏：注册表模型（a0ac906 起）与专用 setxattr 处理（2.4.0 起）

上游把 SUSFS 的 SELinux 隐藏从「简单 selinuxfs 包装」改成 **注册表模型**：

- `fs/susfs.c` 维护 `SUS_TYPE_HLIST`（要隐藏的 type）和 AVD spoof 表；
- `security/selinux/{selinuxfs,ss/services,status}.c` 查询这两张表；
- **往表里写数据的只有 KernelSU 侧**：`kernel/selinux/sepolicy.c` 的 `add_type()` /
  `add_rule_raw()` 里调用 `susfs_add_sus_type()` / `susfs_add_sus_avd_allowed_by_type()`。

新版 BakaSU（`516d3e87` 之后的同步，`963810b` 已包含）在 `sepolicy.c` 里**已经内置**这两处注册，
所以 `patch_susfs_bakasu_sus_types.py` 会自动跳过；不要再手动删掉它的自动跳过逻辑。

SUSFS v2.4.0 把 `selinux_inode_setxattr()` / `selinux_inode_post_setxattr()` 复制为
`susfs_selinux_inode_setxattr()` / `susfs_selinux_inode_post_setxattr()`，并通过
`handle_selinux_inode_setxattr()` 在 `uid >= 10000 && ksu_selinux_hide_running` 时分发。
BakaSU 同时新增了 `ksu_handle_selinux_inode_setxattr()` LSM hook（PR #3996）。

ABK 的 `patch_abk_selinux_ctx_hide.py` 因此改成：

- 在原始 `selinux_inode_setxattr()` **和** SUSFS 的 `susfs_selinux_inode_setxattr()` 里都加
  同样的 root-framework 类型前缀 EINVAL 检查（两处 `inode_owner_or_capable` 门后）；
- 在 BakaSU `selinux_hide_auto.c` 的 `ksu_handle_selinux_inode_setxattr()` 顶部加入
  KSU allowlist 豁免：`__ksu_is_allow_uid_for_current()` 为真的 root 应用直接走 `call_orig`
  （完整原生视图）；
- 该步骤**必须放在「应用 SUSFS 补丁」之后**，否则 `susfs_selinux_inode_setxattr()` 还没生成。

**同步上游后验证**：`ksu_susfs show version` 应为 `v2.4.0`；检测器不应再报
ksu/magisk/lsposed 上下文。

### 3.2 `sus_path_uid_filter`（上游 2.4.0 新特性）

上游新增命令 `CMD_SUSFS_SET_SUS_PATH_UID_FILTER = 0x55554`，把 sus_path 的可见性收窄到
一个**全局 uid 白名单**：列入名单的应用能看到所有 sus_path，其他 `uid >= 10000` 的进程看不到。
`fs/susfs.c` 的 `susfs_is_uid_allowed_for_sus_path(uid)` 查询该位图。

ABK 把它合进自己的 per-uid 判定（`susfs_is_inode_sus_path()`）：

1. `uid < 10000` → 不隐藏；
2. `susfs_is_current_ksu_domain()` → 不隐藏（旧 app-uid 门控语义，su/ksu 看真实视图）；
3. `susfs_is_uid_allowed_for_sus_path(uid)` → 不隐藏（上游白名单优先，对应“白名单里的应用可以都可见”）；
4. 命中 `AS_FLAGS_SUS_PATH_HIDE_FROM` 且 `susfs_sus_path_uid_is_denied()` → 隐藏（per-target）；
5. `AS_FLAGS_SUS_PATH` 且当前 uid 命中 `susfs_sus_path_uid_is_allowed()`（mode 0 visible uid）→ 不隐藏；
6. 路径所有者 ≠ 当前 uid → 隐藏；否则不隐藏。

**兼容性命令号**：为避免和上游新占用的 `0x55554` 冲突，ABK 自己的三个命令已改为：

```
CMD_SUSFS_ADD_SUS_PATH_HIDE_FROM 0x55557
CMD_SUSFS_ADD_HIDDEN_UID         0x55558
CMD_SUSFS_ADD_HIDDEN_UID_FROM    0x55559
```

`patches/abk_susfs_v240.patch` 同时改了内核头与 `ksu_susfs` CLI（`sus_path.c`）里的常量。
**改了命令号后，HMA-susfs 仓库里的 ksu_susfs 必须同步重建**，否则会出现：
`add_sus_path_hide_from` 在 CLI help 里存在，但实际发送旧编号，内核回
`[-] CMD: '0x55554', SUSFS operation not supported`，sync.sh 探测失败并跳过 per-target
（但脚本仍打印 `SUSFS_SYNC_OK`）。HMA-susfs 侧对应文件：
`patches/abk_susfs_v240.patch`（与 ABK 保持同一份）、`upstream/susfs.env`。

### 3.3 `sus_path_loop` 只有「可见 uid」一种语义（历史限制）

上游 `susfs_add_sus_path_loop()` 只存 `(path, uid)`，worker 固定做
`set_bit(AS_FLAGS_SUS_PATH)` + `upsert(uid, 0)`，**无法表达 per-target（mode 1）**。

ABK 用 `patch_susfs_loop_mode.py` 补上：

- `st_susfs_sus_path_list` 增加 `mode`（内核内部结构，不动用户态 ABI）；
- `add_sus_path_loop()` 记 `mode 0`；
- `susfs_add_sus_path_hide_from()` 成功后再把 `(path, uid, 1)` 入队（带去重）；
- worker 按 `cursor->mode` 分支，mode 1 打 `AS_FLAGS_SUS_PATH_HIDE_FROM` + `upsert(uid, 1)`。

**为什么必须这样**：sus_path 是 **inode 记账**，inode 被回收或 app 数据目录重建（卸载/重装/更新）后
`AS_FLAGS*` 就随 inode 消失，隐藏失效但配置还在；loop 是**路径记账**，每次 app 进程启动都会
重新解析并重打标记，ino 怎么变都跟得上。

**同步上游后验证**：

```sh
su -c 'dmesg | grep "loop queue" | tail -3'          # hide_from 是否入队（mode 1）
su -c 'dmesg | grep "re-flag AS_FLAGS_SUS_PATH" | tail -3'  # worker 是否重放
```

### 3.4 `priority_uid_filter` 的未使用函数

a0ac906 起 `fs/susfs.c` 在**任何 guard 之外**定义 `susfs_switch_to_ksu_domain()` /
`susfs_restore_creds()`，而唯一调用点在 `#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER` 里。
BakaSU 的 Kconfig 没有这个符号时，会出现 `-Werror,-Wunused-function` 编译失败。

`patch_susfs_unused_creds.py` 会把这两个函数包进同一个 guard；上游以后补了 guard 就自动 no-op。

### 3.5 `fs/namespace.c` 头部 hunk 打不上（6.1 LTS）

上游补丁的 hunk #1 假设 `fs/namespace.c` 存在 `#include <trace/hooks/blk.h>`，6.1.138 上没有，
`build.yml` 用 sed 兜底注入 `susfs_def.h` + `CL_COPY_MNT_NS`（**不带**上游那句
`/* used by copy_mnt_ns() */` 注释）。所以 `patch_susfs_mount_app_uid.py` 的锚点只匹配
`#define CL_COPY_MNT_NS BIT(25)` 这一行，两种结尾都兼容——改这个锚点前先看这里。

### 3.6 FUSE 的 `i_ino` 是 0，per-uid 表会退化成「通配符」（2026-11-03 教训）

**症状**：某个 app 本身正常、但读不到自己的 `/sdcard/Android/data/<pkg>`
（原神表现为「资源下载失败」）；`dmesg` 刷屏

```
susfs_is_inode_sus_path] hiding path with ino '0' from uid '10274'
```

**原因**：`/storage/emulated/0` 是 FUSE，子项在 readdir/lookup 时不会实例化 inode，
`inode->i_ino == 0`。而 per-uid 表是按 `(i_ino, s_dev, uid, mode)` 记账、查询只比
`(ino, dev)`，于是 `ino 0` 变成「所有 i_ino 为 0 的 FUSE inode」的通配条目——
**一个 app 只要同时是 target，就会把自己的 FUSE 路径一起隐藏掉**。

**修复**：`patch_susfs_ino_zero_guard.py` —— `ino == 0` 一律不写表、不查表。

**代价**：FUSE 路径无法再做 per-target 隐藏（没有稳定 inode 可记账）；
`/data/data` 这类真实文件系统不受影响。

**验证**：

```sh
dmesg | grep "uid entry set: ino '0'" | wc -l                        # 期望 0
dmesg | grep "from uid '<目标 app uid>'" | grep "ino '0'" | wc -l    # 期望 0
```

**教训（写新隐藏机制前必看）**：

- 任何「按 inode 记账」的机制，第一步都要判断 inode 是否可用：
  `!inode || inode->i_ino == 0` 在 FUSE / overlayfs / 未实例化的 dentry 上很常见；
- 记账键里出现「哨兵值」时，它就是通配符。0、-1、`DEFAULT_KSU_MNT_ID` 这类值要显式排除；
- 若需要隐藏 FUSE 路径，只能按「父目录 + 名字」或路径字符串做，不能按 inode。

---

### 3.7 重载「只增不删」：模板改小后旧条目残留到重启（2026-11-24 教训）

**现象**：在 HMA 里把几个应用加进白名单模板（隐藏集合变小）→ 同步 → 春秋报
`隐藏应用列表生效 (2)`；`policy.tsv` 完全正确（该 uid 45 条规则），`dmesg` 里
`hiding path` 计数为 0；**重启手机后自动恢复正常**。

**机制**：`susfs_load_policy_file()` 只做两件事——

```c
susfs_sus_path_uid_upsert(ino_target, uid, 1);   /* 只插入/更新 */
susfs_loop_queue_path(target, uid, 1);           /* 只追加 */
```

两张表都没有"移除"路径：

- `SUS_PATH_UID_HLIST`（(ino, dev, uid) → mode）按 upsert 语义只增不减；
- `LH_SUS_PATH_LOOP` 是去重追加的队列，且 `susfs_run_sus_path_loop()` 在**每次
  app 进程 spawn** 时会把队列条目重新置位 + 重新 upsert。

于是隐藏集合从 H1 缩小到 H2 时，H1 里被移出的行仍然留在两张表里，并在后续每次
app 启动时被 loop worker 重新强化：**PM 层已可见、磁盘层仍隐藏**，两层不再一致。
检测器（春秋）不需要 stat 被隐藏的目录就能判定"存在隐藏列表"。

**为什么 `hiding path` 日志是 0**：那句日志只在 `is_denied()` 命中的快路径打印；残留行
是由 loop worker 在进程启动阶段重新置位的，与被遮蔽目录的后续访问无关。

**当前处置（决定）**：保持"追加"模式，不引入整表重建。

- 模板修改是低频操作（本次是当天唯一一次），重启一次即可恢复，代价可接受；
- 整表重建需要「清空 → 重新解析 → 重新入队」的原子切换，涉及
  `SUS_PATH_UID_HLIST` 与 `LH_SUS_PATH_LOOP` 两把锁 + RCU grace，风险高于收益；
- 一旦重建途中解析失败，会把「原本还能用的隐藏」清成「什么都没有」。

**操作约定**：改完模板并同步后，如果检测器出现「隐藏应用列表生效」类词条，
**重启一次**再判定；重启后的状态才是磁盘层与 PM 层一致的状态。此约定已写入
`HMA-susfs/docs/SUSFS-SYNC.md`。

---

## 4. 同步上游的合并方法（2026-12-15 起）

从 v2.4.0 起，ABK 对 SUSFS **源码仓库**的定制收敛为一份补丁
`patches/abk_susfs_v240.patch`，不再逐个维护 `60_add_per_uid...` / hide_from /
hidden_uid / hidden_uid_from 的源码补丁脚本。生成方式：

1. 取旧基线（旧上游 commit）→ 应用当时的旧补丁链，得到 `ours`；
2. 取新上游 commit，得到 `theirs`；旧上游基线即 `base`；
3. 对受影响的 6 个文件做三方合并：`git merge-file ours base theirs`；
4. 合并冲突的处理原则：
   - 保留上游新特性（`sus_path_uid_filter`、selinux_hide 专用 handler 等）；
   - ABK 的 per-uid / hide_from / hidden_uid 结构继续保留；
   - `susfs_is_inode_sus_path()` 采用 3.2 的合并语义；
   - 命令号若与上游冲突，ABK 侧改用 `0x55557/58/59`；
   - `10_enable_susfs_for_ksu.patch` 直接用上游版本（BakaSU 走内置 SUSFS + 自己的 dispatch）；
5. 用 `git diff --no-index` 生成补丁；在干净的新上游源码上 `patch -p1 --dry-run` 验证；
6. 把同一份 `abk_susfs_v240.patch` 同步到 `HMA-susfs/patches/`，并重建 `ksu_susfs`
   （HMA 的 CLI 与内核必须使用同一组命令号）；
7. 按第 2 节依次核对内核侧脚本，必要时只修锚点/语义，不新增重复补丁。

> 旧脚本 `patches/60_add_per_uid_sus_path.patch`、`patch_susfs_hide_from_uid.py`、
> `patch_susfs_hidden_uid.py`、`patch_susfs_app_uid_gate.py` 不再被 `.github/workflows/build.yml`
> 调用，保留仅作回退/参考。

## 5. 排障速查

```sh
# 内核侧
su -c '/data/adb/hma_susfs/bin/ksu_susfs show version'
su -c '/data/adb/hma_susfs/bin/ksu_susfs show enabled_features'
su -c 'dmesg | grep -E "loop queue|re-flag|hiding name|sus_path uid entry|failed opening" | tail -20'

# 用户态同步
su -c 'sh /data/adb/hma_susfs/sync.sh; echo rc=$?'     # 期望 SUSFS_SYNC_OK / rc=0
```

常见现象对照：

| 现象 | 先看什么 |
|---|---|
| 某路径隐藏过一会又出现 | `re-flag` 是否有该路径；没有说明没入 loop（检查 sync 是否用了 loop 命令） |
| app 读不到自己的 `/sdcard/Android/data/<pkg>` | 3.6 的 ino 0 通配：`dmesg \| grep "ino '0'"` 是否有条目 |
| 重启后全部失效 | 模块是否装上；`sync.sh` 是否在开机执行 |
| 同步显示完成但 per-target 没生效 | `sync.sh` 是否打印 `does not support add_sus_path_hide_from (kernel too old?)`；`ksu_susfs` 二进制是否发送 `0x55557`（用 `add_sus_path_hide_from /data/local/tmp/.hma_hf_probe 0` 试探，`rc=0` 才对）；确认 HMA-susfs 的 ksu_susfs 已随 SUSFS 2.4.0 重建 |
| 检测器报 SELinux 上下文 | 3.1 的 sus_type 注册是否生效（BakaSU 已内置；确认 `ksu_susfs show version` 为 v2.4.0） |
| 编译失败 `unused function` | 3.4 的 guard 脚本 |
| 编译失败 `anchor ... matched 0 times` | 对应脚本的锚点随上游漂移，按报错信息里的文件名/锚点名修 |

---

## 6. 变更记录

- **2026-12-15**：SUSFS 同步到 **v2.4.0 (`fda3dab`)**，BakaSU 升级到官方 **`963810b`**。
  - 新增合并补丁 `patches/abk_susfs_v240.patch`（per-UID sus_path / hide_from / hidden_uid /
    hidden_uid_from 源码改动 + CLI 改动），取代旧的 4 步源码补丁脚本；
  - 采用上游 `sus_path_uid_filter`（`0x55554`）；ABK 自定义命令改号为 `0x55557/0x55558/0x55559`；
  - `susfs_is_inode_sus_path()` 合并后语义：`uid<10000`/ksu 域/上游白名单放行，per-target deny、
    visible-to-uid 与 owner 判定保留；
  - `patch_abk_selinux_ctx_hide.py` 改为同时补原始与 SUSFS 的 `*_inode_setxattr`，
    并在 BakaSU `ksu_handle_selinux_inode_setxattr()` 加入 KSU allowlist 豁免；步骤移到 SUSFS 补丁之后；
  - `patch_susfs_app_uid_gate.py` 的门控 helper 合入合并补丁，该步骤删除；
  - readdir / app-visibility / ENOENT 锚点适配 v2.4.0（`extern __attribute__((hot))`、
    `#endif // #ifdef...`、`susfs_get_data_path()` 移除）；
  - HMA-susfs 同步 v2.4.0 并重建 `ksu_susfs`（修正 CLI 内常量 0x55557/58/59）；
  - 构建：ABK run `49489733224`（KSU 963810b / SUSFS 2.4.0），HMA `ksu_susfs` run
    `49498086855`，HMA APK/模块 run `49498090276`；
  - 管理器恢复官方 `Baka-SU/BakaSU` 来源（official 签名，解决“非官方管理器”/root/按钮禁用）。
- **2026-11-24**：定位「重载只增不删」短板（改模板后旧隐藏条目残留到重启），
  决定沿用追加模式并在文档中约定「改模板后先重启再判定」。内核回退到 490614b。
- **2026-11-03**：修 FUSE `i_ino == 0` 导致的 per-uid 通配（原神读不到自己的
  `/sdcard/Android/data`）。新增 `patch_susfs_ino_zero_guard.py`，dev 提交 `3f26140`。
- **2026-11-02**：SUSFS 同步到 `a0ac906`；新增 sus_type 注册、loop per-uid 语义、cred guard；
  修正 mount app-uid gate 锚点。dev 提交：`c7933d2`、`99b4685`、`abc4d16`、`e039b2d`。
