# 应用侧可见性加固（内核）

实现：`.github/scripts/patch_abk_app_vis.py`（构建步骤「应用侧可见性加固 (ABK)」）。
所有规则只在调用者是 **普通 app uid** 时生效：`uid < 10000`（root、system、daemon）和
**KernelSU allowlist 里的应用**（`__ksu_is_allow_uid_for_current(uid)`，即 root 管理器里
已授权的应用，如 MT 管理器）看到的永远是完整视图；其余 `uid >= 10000` 的应用才被过滤。

## 1. 目录遮蔽：看得见，里面是空的

`/data/local/tmp`（可用启动参数 `abk_empty_dirs=/a,/b` 覆盖）对 app 表现为空目录：

| 操作 | app uid | root |
|---|---|---|
| `stat("/data/local/tmp")` | 成功 | 成功 |
| `readdir("/data/local/tmp")` | 空（且 DAC 本来就拒绝，见下） | 完整 |
| `stat("/data/local/tmp/<任意子项>")` | **ENOENT** | 成功 |

实现分两层：

1. **readdir**：`fs/readdir.c` 的 5 个 actor（filldir / filldir64 / fillonedir /
   compat_filldir / compat_fillonedir）入口处查 `(dir_ino, dir_dev)` 是否命中遮蔽表；
2. **lookup**：`fs/namei.c` 的 `link_path_walk()` 在**进入**被遮蔽目录时返回 `-ENOENT`，
   于是任何子项都不存在。

**为什么两层都要**：只做 readdir 没有实际效果——`/data/local/tmp` 是 `0771 root:shell`，
app 本来就被 DAC 拒绝列表；真正的泄漏是 `stat` 一个已知文件名（`ksud`、`temp_su` 之类），
这一层只有 namei 规则能挡住。

遮蔽表在**策略 supercall**（`/.abk-policy`）里初始化：`kern_path()` 不能在 readdir 钩子里做，
那里已经持有被列目录的 `i_rwsem`，再走一次路径解析可能死锁。

## 2. devpts 属主

`/dev/pts/N` 只对**拥有它的 uid** 可见；其他 app 看到的是 ENOENT。

设备语境：容器（droidspace 等）留下的 pty 属主是 root，Duck Detector 会报
`/dev/pts/0: Abnormal Permission Detected`；stock 设备上这些条目本来就不可读。

**例外：`/dev/pts/ptmx` 必须放行**。它是分配 pty 的多路复用器（字符设备 5:2），
stock 上属主就是 root；把它隐藏会导致应用无法创建 PTY：

```c
if (S_ISCHR(inode->i_mode) && inode->i_rdev == MKDEV(5, 2))
        return false;
```

## 3. `/dev` 下的外来挂载

对 app 的 mountinfo/vfsstat 隐藏同时满足以下三条的挂载：

1. 挂载点父目录的 dentry 名为 `dev`（即 `/dev/<x>`）；
2. 挂载点 inode 属主为 **root**；
3. 文件系统不在设备类白名单内：

```
devtmpfs devpts tmpfs mqueue binder binderfs cgroup cgroup2 selinuxfs
proc sysfs configfs bpf tracefs debugfs fuse fuseblk overlay
```

于是容器/root 守护进程挂进来的镜像（ext4/f2fs/erofs/iso9660…）从 app 视野消失，
而系统自身的 `/dev` 挂载一个不动。

设备验证（2026-11-17）：手工在 `/dev` 下 bind 三个挂载——`/data/local/tmp`（f2fs）、
`/data/adb`（f2fs）、`/system`（erofs）——app 视角全不可见，root 视角全可见；
其中挂载点属主是 `shell` 的那个按判据**不隐藏**，说明规则精确而不是粗暴屏蔽整个 `/dev`。

## 4. jit-cache 映射规范化（`patch_abk_maps_jit_filter.py`）

`/proc/<pid>/maps`、`smaps` 对普通 app uid **不再删除** ART 的 `jit-cache` VMA 行，而是保留
同一 VMA 的地址范围与权限，把显示路径改为 `[anon:dalvik-jit-code-cache]`，并把显示用
`pgoff`、`dev`、`inode` 同时置 0（正常匿名 named ART 映射没有 memfd backing identity）：

- 旧实现整行跳过 jit-cache VMA，会在 maps 中留下 64MB（r--s + r-xs）可读空洞；Maple 3.9 的
  `ace_map_gap_readability` 按 5MB 步长采样并直接读取空隙地址，会报“内存映射可见性异常”。
- `/memfd:jit-zygote-cache (deleted)`（run 144）能让 Maple 通过，但 Duck 43d5693 的
  `legacy_map_identity_detector.cpp::classify_cache()` 把它归为 `CacheGroup::kZygote`；
  注入 dex 后多个不同 inode 被报 High “Multiple ART zygote JIT cache backing inodes”。
  `/memfd:jit-cache` 则同样会被归为 `kApp` 并报多 inode。
- 最终用 Duck `classify_cache()` 不匹配的匿名 ART 名字 `[anon:dalvik-jit-code-cache]`：
  - Maple `W4.a` 含 `dalvik-jit-code-cache`；`W4.c()` 支持 `[anon:...]`，`L6.g()` 精确包含该
    别名，因此仍识别为 ART JIT baseline；
  - Duck `self_art_method_integrity.cpp` 的 JIT cache 合法名字表精确包含
    `[anon:dalvik-jit-code-cache]`；
  - Duck `maps_reader.cpp`、`MemoryExecutableMapsAuditProbe` 将其视作 benign ART code cache；
  - Duck `vmap_probe.cpp` 仍只统计字面量 `jit-cache`，该别名不含此子串。
- 地址范围与权限保留；真实 VMA、file、inode 均不修改；只影响 app-uid reader 的显示行。
- 同一 VMA 在 `/proc/<pid>/map_files/` 的条目对普通 app uid 隐藏：`readdir` 跳过；
  `proc_map_files_lookup` 返回 ENOENT；`map_files_get_link` 返回 ENOENT；dentry revalidate
  返回失效。因为正常匿名映射没有 `map_files` symlink，所以不会再通过该接口暴露真实
  jit-cache 路径或 inode。
- `/proc/<pid>/numa_maps` 对 alias VMA 省略 `file=` 路径（正常匿名映射也没有 file 路径）。
- 显示身份归零的锚点改为 main header 前 `}` + `start = vma->vm_start;`，**不再依赖
  `VMA_PAD_START` / `show_vma_header_prefix` 的签名**；`map_files` 四个入口和 `numa_maps`
  均已纳入 patch 的 anchor 唯一性验证。

门控：`uid < 10000` 和 **KSU allowlist 里的应用**保留真实 `jit-cache` 路径，其余 app uid
（含 isolated helper）使用 `[anon:dalvik-jit-code-cache]` 别名。

## 5. SELinux 上下文隐藏（`patch_abk_selinux_ctx_hide.py`）

`selinux_inode_setxattr()` 与 SUSFS v2.4.0 的 `susfs_selinux_inode_setxattr()` 对 app uid（≥ 10000）的
`security.selinux` 重打标签请求做前缀检查：

```
u:r:ksu:、u:object_r:ksu_file:、u:object_r:ksu_data_file:、
u:r:magisk:、u:object_r:magisk_file:、u:object_r:lsposed_file:、
u:r:droidspacesd:、u:r:msd_app:、u:r:msd_daemon:、
u:object_r:xposed_data:、u:object_r:xposed_file:、u:r:adbroot:、
u:object_r:zygisk_file:、u:object_r:yukizygisk_file:、u:r:kp:
```

命中直接返回 `-EINVAL`，且发生在 `relabelfrom`/`relabelto` AVC 之前。这样：

- app 用 `NETLINK_SELINUX` + `setxattr("/proc/self/fd/N", "security.selinux", …)` 探测时，
  root 框架类型表现为“类型不存在”（EINVAL），不再得到 EACCES；
- 不产生 tsid=ksu 的 AVC，SUSFS 的 AVC 日志改写没有可伪造的 `priv_app` tcontext；
- stock 上下文（如 `u:r:app_zygote:s0`）仍是 EACCES，与 selinuxfs 上下文 oracle 一致。

`CAP_MAC_ADMIN` 调用者保留原生强制解析路径；**KSU allowlist 里的应用**不受此检查影响
（`__ksu_is_allow_uid_for_current()`），root 应用/root 工具看到完整策略视图。
BakaSU 的 `ksu_handle_selinux_inode_setxattr()` LSM hook 也加了同一个 allowlist 豁免，
确保 allowlist 应用不会被内核自带的 selinux_hide 路径拦下。

## 6. ART 内存关键字过滤（`patch_abk_pipe_mem_hide.py`）

Duck Detector 等检测器的 LSPosed 内存探针使用 `PipeMemoryReader`：对目标地址执行
`write(pipe_fd, address, len)`，靠 pipe 的 `copy_from_user` 把自己进程的内存复制进管道，
再从管道 `read` 回来做关键字扫描和 `ClassLinker::class_loaders_` 统计。这样能避开
`/proc/self/mem` 的 page-fault 痕迹。

ABK 在 `fs/pipe.c` 中把两个 `copy_page_from_iter()` 调用替换为包装函数
`abk_pipe_copy_page_from_iter()`，**只改本次 pipe copy 的页面内容**，不改源内存、VMA 或映射：

- 门控与其他 ABK 可见性规则一致：`uid < 10000`、root、以及
  `__ksu_is_allow_uid_for_current(uid)` 为真的应用保留完整视图；只有未被 KSU allowlist
  授权的普通 app uid 进入过滤；
- 若源地址落在 backing file 为 `libart.so` / `libartd.so` 的**非可执行** VMA 中，且本次
  copy 长度不超过 `sizeof(unsigned long)`（8 字节），清零这次 copy。ART ClassLoader 的
  vtable 校验依赖这个 8 字节 rodata 指针读，读不到有效数据就无法枚举
  `ClassLinker::class_loaders_`。**不能把 libart 的所有读取都清零**：libart 的可执行文本
  被 Memory 卡片的 self-text/CRC 探测读取，ELF program header 是 56 字节读取；全部清零
  会导致 `Own executable text differs`、`System executable text unavailable`、
  `ELF .text CRC mismatch` 等 DANGER；
- **可执行映射不参与关键字窗口过滤**：Memory 卡片用 `PipeMemoryReader` 读取自身及
  libc/libart/linker 的可执行文本并与 backing ELF 比较；关键字窗口一旦清到这些映射，就会
  触发 `Own executable text differs`、`Continuous own executable text modified`、
  `maps + smaps: Anomaly` 和 `Loader visibility: Mismatch`；
- 其他**非可执行、非 libart** 用户态 pipe copy 按 **30 字节步进、45 字节窗口（30 字节本体 + 15 字节
  lookahead）** 扫描。每个关键词各自维护独立 u32 Shift-And state、独立 256 项字符 mask
  和精确的 `len[k]`；循环内每处理一个字节固定更新 6 个关键词状态（不做内容相关的提前
  退出）。命中时用该关键词自己的 `len[k]` 反推起点，不依赖“单 state + final 掩码 +
  按最长词反推”，不存在同末位关键词互相误判的问题。关键字族为 `lsposed`、`xposed`、
  `lspatch`、`lsplant`、`lsphooker`、`handlehooked`；其中 `handlehooked` 是 Duck 的
  `handlehookedmethod` 的 12 字节前缀，完整 token 一旦被该前缀命中就会被破坏，同时把
  最长匹配控制在 12 字节，保证 30+15 窗口足够；
- 每个窗口只处理起点落在窗口前 30 字节内的关键字。由于窗口步进 30 且保留 15 字节
  重叠，任意位置的关键字起点都会完整落在某个窗口的 45 字节范围内（起点在最后一个
  15 字节内时，会成为下一个窗口的前 15 字节），因此**每个窗口独立重置状态也不会
  漏掉跨窗口关键字**。`ABK_PIPE_SCAN_TAIL` 取 `SCAN_WINDOW - SCAN_STEP = 15`，而不是
  `KEYWORD_MAX - 1 = 11`，使窗口后 15 字节的起点由下一窗完整覆盖；
- 命中后只清零该窗口：从窗口起点清到 `max(窗口起点 + 30, 命中关键字结尾)`，最大不
  超过 45 字节（通常 30–41 字节），不会清整个扫描段；窗口后面的剩余 lookahead 字节
  继续留给下一轮，新读入的字节把它补满，形成下一轮 45 字节窗口。清零范围严格裁剪到
  `[本次 copy 起点, 本次 copy 终点)`，**不会越过本次 copy 清到前次已缓冲的数据**；
- 为处理“关键字起点在本次 copy 末尾、结尾在后续字节”的情况，对 `write(ITER_UBUF)`
  读取源地址末尾之后最多 15 字节（`SCAN_WINDOW - SCAN_STEP`）的只读 lookahead，用于
  补完关键字；这些 lookahead 字节不会被写回，也不会清到其他缓冲。上一轮的 15 字节
  lookahead 在下一轮继续使用，避免固定 50 字节清零块形成指纹；
- 这里仍保留内容匹配，而不是把普通应用的整块 ART 堆 pipe 写入全部清零：普通应用的
  Java `byte[]` 也可能通过 pipe 传输，整块清零会误伤正常 I/O。单遍窗口状态机避免逐
  关键字嵌套循环和内容相关的提前返回，减少时序侧信道暴露；清零窗口大小随命中位置
  变化（30–41 字节），不再是固定 50 字节。

限制：该 hook 只覆盖 `fs/pipe.c` 的 pipe write copy 路径。进程直接读自己的内存、
`/proc/pid/mem`、`process_vm_readv`、`vmsplice` 等其他路径不在本 hook 内；直接用户态
`memcpy` 本来也不经过内核，无法由内核拦截。当前 Duck 的 heap/ART 探针走的是 pipe 路径。
末尾 lookahead 只对连续的 `write` 用户缓冲区生效；`writev` 多段缓冲区之间的不连续拆分
关键字仍不保证跨段隐藏。

## 7. 属性区空洞过滤（`patch_abk_prop_area_filter.py`）

Duck 的 Custom ROM 探针通过 `pread64()` 读取 `/dev/__properties__/<context>` 的
bionic property area 布局，检查 `bytes_used` 范围内未被 trie/属性占用的空洞。
2026-12-21 实测 `u:object_r:system_prop:s0` 在 `@0x119d0+140` 有一个删除属性后留下的
空洞，触发 Custom ROM 的 `modificationScan` 1 个信号；System Properties 的原生
prop-area 检查也走同一条读取路径。

ABK 在 `fs/read_write.c::vfs_read()` 中，在 `rw_verify_area()` 之后、真实文件读取之前，
对满足条件的目标返回一个最小合法 property area：

- 调用者是未授权普通 app（`uid >= 10000` 且不在 KSU allowlist）；系统应用、root、
  KSU allowlist 应用仍读取真实文件；
- 目标文件：父目录名为 `__properties__`、文件名以 `u:` 开头的 context area 文件；
  `property_info`、`properties_serial` 保持真实；
- 返回合成 header（`bytes_used=112`、正确的 magic/version）+ 全零 data area
  （空 root trie + Android 11+ dirty backup），因此没有空洞、没有属性条目；
- `libc` 常规属性访问走 `mmap()`，不经过 `vfs_read()`，仍看到真实视图。

限制：只覆盖 `read`/`pread64`；直接 `mmap` property area 的检查不在此 hook 内。Duck 当前
Custom ROM/SystemProperties 的 layout 检查使用 `pread64`，因此会看到干净结果；普通属性 API
（`__system_property_get`、`Build`、reflection）不受影响。

## 8. isolated 调用链：只改 Binder→system_server 的 sender 身份

目标不是伪装 isolated worker 自身，而是让 HMA 的 system_server 侧 per-target hooks 对
isolated worker 生效：检测软件主进程与它的 isolated worker 调用系统 API 时看到同一套隐藏
结果，避免“自己 API 已隐藏 / 系统 API 放行”的时间差侧信道。

实现（`patch_abk_isolated_target.py` + `patch_abk_isolated_binder.py`）：

- mode-5 目标包→UID 表（HMA `targets.txt` 第一列）同时标记“已配置的 target UID”；
- 仅当一笔 Binder 事务的接收者是 `system_server`（uid 1000、comm `system_server`），
  发送者是 90000–99999 的 isolated worker，并且映射出的 target UID 在 mode-5 表中、
  且不是 KernelSU allowlist/root app（`__ksu_is_allow_uid_for_current()`）时，
  才把该事务的 `sender_euid` 改成 target UID、`sender_pid` 改成该 target 主进程 PID；
- **ActivityManagerService 的 Binder node 例外**：用第一次 isolated
  `attachApplication`（26）/ MIUI `attachApplicationExt`（371）识别并缓存该 node，
  之后发往该 node 的事务保持真实 isolated uid/pid——AMS 的
  `attachApplicationLocked`/`finishAttachApplication` 会用 `mPidsSelfLocked.get(pid)`
  并校验 `startUid`/`startSeq`，必须看到真实 isolated 身份；
- target PID 优先由普通 app 主进程（argv[0] 为包名、不含 `:`、且不是 `..._zygote`）发
  Binder 时记录，其他同 uid 进程作为兜底；使用时校验 task 仍存活且 uid 一致；不记录/不
  改写任何 `/proc` 字段；
- 发往 app 自己的 Binder 服务、keystore2 和其他任何进程的事务保持真实 uid/pid；
- isolated worker 自己的 `getuid/geteuid/getgid/...`、`getpid/gettid/getppid`、
  `/proc/self/status`、`/proc/<pid>/stat`、`/proc/<pid>/attr/current`、groups/caps/seccomp、
  `/proc` readdir、proc inode owner 一律不再伪装。

为什么不能伪装 worker 自身（2026-12-23 `23ec35c` 的回归）：

- Android 的 `Process.isIsolated()` 直接根据 `getuid()` 判断 90000–99999；把 worker
  的 getuid 改成 target UID 后，Duck Detector 的 `IsolatedHelperProbeService.onBind()`
  返回 null（其 fail-closed 门控为 `Process.isIsolated()`），isolated probe 无法绑定，
  表现为检测卡住/打不开；WeChat 内嵌 Chromium 的 `ChildProcessServiceWrapper` 同样
  依赖 `Process.isIsolated()`，支付扫码子进程受影响；Maple 的 isolatedProcessServices
  路径同理；
- 把 `gettid()` 映射成 target 主进程 PID 会让 isolated 进程内所有线程报告同一个 tid，
  破坏 ART/Bionic/Binder 的线程身份假设；
- 把 groups/caps/seccomp/SELinux context/`/proc` 的 PPID 等改成 target 主进程快照，
  会让 Duck 的 `LsposedZygoteGroupAudit`、TEE grant domain（服务端用
  `Process.myUid()` 回传 isolated uid）等自检失败；
- 全局映射 Binder sender（含 app 自己服务与 keystore2）会改 app 内部协议/TEE 的
  调用者身份；而且旧补丁没有对 KSU allowlist 的 root app 做门控。

当前设计保留“调用链”：system_server 中除 ActivityManagerService 外的 per-target HMA
hooks（PackageManager、SettingsProvider、Imm、Installer、Accessibility 等）看到 target
app UID/PID，系统 API 的隐藏结果与 worker 自己的 app-side SUSFS/HMA 视图一致；但 worker
仍是真正的 isolated 进程，`Process.isIsolated()`、`bindIsolatedService()`、keystore/TEE
身份与线程 ID 都是真实值。AMS 节点为了保证 isolated 进程 attach/lifecycle 正常，保持真实
isolated uid/pid。系统服务（uid < 10000）与 root/KSU allowlist app 的视图不参与映射，保持
原样。

设计边界：worker 自己的 `getuid()`/`Process.isIsolated()` 仍是 isolated UID，而
system_server 侧部分服务看到的 sender UID 是 target UID；两者不能同时伪装成 target，
因为 `Process.isIsolated()` 本身就读取 getuid。若检测器专门比较“自身 getuid”和“系统
服务侧 caller UID”，或检查 AMS 侧对 isolated worker 的隐藏结果，这仍是侧信道；正确的
后续方向是让 HMA 在用户态策略判定时把 isolated caller 解析为 owner app，而不是在内核
改 getuid/gettid。

## 内核参数

`CONFIG_USER_NS=y` + `CONFIG_NAMESPACES=y`：容器与部分 root 工具需要。
构建步骤「启用 CONFIG_USER_NS (ABK)」把它们写进真实 defconfig **和** `/proc/config.gz`
伪装用的 `stock_defconfig`——两者不一致本身就是检测信号。

## 测量方法学（踩过的坑）

- `su 10311 -c ...` **不降权**：KSU 的 su 忽略 uid 参数（`id -u` 仍为 0），
  不能用来模拟 app；
- **ksu 域进程**即使 uid 是 app uid，也会被 susfs 的域门控排除，看不到第 2、3 条规则的效果；
- 可用 `work/abkview.c`（NDK 编译，`setuid()` 后无任何 capability）测 DAC + uid 门控类规则；
- 第 2、3 条的最终判定必须靠**真 app 进程**（Duck Detector 等）。

## 设备实测记录

| 时间 | 内核 | 结果 |
|---|---|---|
| 2026-11-17 | `ab10005064` | `policy: applied 2146, deferred 245, failed 0`；`/data/local/tmp` 可 stat、子项 ENOENT；`/dev/pts/ptmx` 可 stat；droidspace 运行时 Duck 通过 |
| 2026-12-22 | `63fa80c` | 用户刷入最终 AK3 后确认 Duck Detector Memory DANGER 消失；Custom ROM 属性区空洞已清除；LSPosed 保持 coverage-reduced（ART ClassLoader count unavailable，无 warning），runtime heap 关键字已被窗口过滤 |

## 更新日志

### 2026-12-05 — root 应用保留完整视图（MT 终端 SIGSEGV 修复）

- **现象**：刷入带本加固的内核后，MT 管理器 2.26.12（以及旧版本）一开终端就
  `进程已结束 (signal 11)`；刷回原厂内核则正常。
- **根因**：MT 终端在 `libterm.so::createSubprocess` 里 fork 子进程后调用 `exit()`；
  fork 前 MT 主进程已加载 Adreno GLES，`exit()` 的 `__cxa_finalize` 在子进程里执行
  GL 驱动的析构函数 → SIGSEGV。触发条件是子进程在 exec 前走了错误分支，而 MT 已
  在 KernelSU allowlist 中（root 应用），本应拿到完整视图。
- **修复**：三条规则的门控从 `current_uid().val >= 10000` 改为统一的
  `abk_uid_full_view()`：`uid < 10000` 或 `__ksu_is_allow_uid_for_current(uid)`
  为真时返回完整视图，只有未被授权的普通 app uid 继续过滤。
- **范围**：只改判断条件；目录遮蔽、devpts 属主、`/dev` 外来挂载三套规则的行为
  对普通应用不变。
- **验证**：提交 `c0565d7`，构建 run `47369278781`（`BakaSU_kernel-android14-6.1-138`）；
  MT 管理器终端恢复正常，普通应用仍被过滤。

### 2026-12-14 — SELinux 上下文隐藏 + allowlist 豁免补全

- **现象**：Duck Detector `2026.12.14` 的 SELinux 卡片报
  `Enforcing with audit rewrite`：`NETLINK_SELINUX` 探测把 `u:r:ksu:s0`、
  `u:object_r:ksu_file:s0`、`u:r:magisk:s0`、`u:object_r:lsposed_file:s0`、
  `u:r:droidspacesd:s0` 判为“现存类型”，且 logcat 出现
  `tcontext=u:r:priv_app:s0:c512,c768`（SUSFS AVC 日志改写）。
- **根因**：`selinux_inode_setxattr()` 对 app 的 `security.selinux` 请求走到
  `security_context_to_sid()`，root 框架类型在 live policy 里能解析，于是返回 EACCES
  而不是 EINVAL；随后 `relabelto` 被拒产生 tsid=ksu 的 AVC，被 SUSFS 改写成 priv_app。
- **修复**：新增 `patch_abk_selinux_ctx_hide.py`，在 `selinux_inode_setxattr()` 里对 app uid
  的上述类型前缀直接返回 `-EINVAL`（在 relabelfrom/relabelto AVC 之前）；stock 上下文保持
  EACCES，`CAP_MAC_ADMIN` 与 KSU allowlist 应用保留原生路径。
- **补全**：`patch_abk_maps_jit_filter.py` 的 jit-cache 路径规范化也加入
  `__ksu_is_allow_uid_for_current()` 豁免，root 应用在 `/proc/<pid>/maps` 与 SELinux
  重打标签两条路径上都拿到完整视图。
- **验证**：提交 `f4399bf`（SELinux 修复，run `49221471492`）后 Duck 的 SELinux 卡片恢复正常；
  提交 `914ec86`（run `49227246800`）为 maps/SELinux 两处补上 allowlist 豁免，
  刷入后 Duck 复测无回归、MT 管理器终端正常，普通 app 的 maps 过滤与 SELinux 拒绝行为不变。

### 2026-12-15 — SUSFS v2.4.0 + BakaSU 963810b 大更新（隐藏业务不变）

- **升级**：SUSFS `v2.3.0 (a0ac906)` → `v2.4.0 (fda3dab)`；KSU `516d3e87` → 官方
  `Baka-SU/BakaSU 963810b7a14406599ced98b8d64107921b01a951`（`4.2.0-rc3-138-g963810b7`）。
  管理器改用官方仓库同 commit 构建的 official 签名 APK。
- **补丁整理**：之前分散的 `60_add_per_uid_sus_path.patch` + `patch_susfs_hide_from_uid.py`
  + `patch_susfs_hidden_uid.py` + `patch_susfs_app_uid_gate.py` 合并成一份
  `patches/abk_susfs_v240.patch`（三方合并旧 ABK 改动到 v2.4.0；包含 per-UID sus_path、
  per-target hide_from、global/per-target hidden uid、app-uid 门控 helper 与 CLI）。
- **采用新特性**：上游 `sus_path_uid_filter`（`0x55554`）作为全局“白名单可见所有 sus_path”
  开关并入 `susfs_is_inode_sus_path()`；ABK 自己的命令改号到
  `0x55557/0x55558/0x55559`，避免与上游冲突；BakaSU 已内置 `sus_type` 注册，旧注册步骤自动跳过。
- **SELinux**：`patch_abk_selinux_ctx_hide.py` 同时修改 `selinux_inode_setxattr()` 与 SUSFS
  v2.4.0 的 `susfs_selinux_inode_setxattr()`，并在 BakaSU
  `ksu_handle_selinux_inode_setxattr()` 加入 KSU allowlist 豁免；该步骤移到 SUSFS 补丁之后。
- **保留行为**：per-UID/per-target 隐藏、readdir/statfs/mountinfo 一致性、/dev debugfs 隐藏、
  ENOENT 映射、app 可见性加固、jit-cache 过滤、KSU allowlist 完整视图均保持不变；只适配了
  v2.4.0 的新锚点（`__attribute__((hot))`、`#endif` 注释、移除的 `susfs_get_data_path` 等）。
- **验证**：ABK 构建 run `49489733224` 成功（内核 `ab10019391`，SUSFS 2.4.0）；
  官方管理器 `BakaSU-Manager(35309)` 安装后“非官方管理器”提示消失、root 与 AK3 按钮恢复；
  HMA-susfs 同步到 v2.4.0 并重建 `ksu_susfs`（run `49498086855`）后，隐藏应用列表检测恢复通过。


### 2026-12-20 — root 管理器应用列表名称/图标异常：非内核问题（ABK 无改动）

- **现象**：BakaSU 管理器的“超级用户”列表仍能显示 root 授权项，但应用名称变成
  Application 类名、图标变成默认 Android 图标。
- **定位**：HMA 的 `scope` 中包含 root 管理器包名 `com.resukisu.resukisu`，且该目标
  配置为白名单模式、没有应用白名单模板。HMA 在 system_server 的
  `PmsHookTarget34` 包管理钩子会按 scope 过滤 root 管理器的 PackageManager 查询
  （运行时日志出现 `@shouldFilterApplication: query from com.resukisu.resukisu`），
  管理器加载 label/icon 失败后回退为类名/默认图标。
- **处理**：从 HMA scope 移除 root 管理器并重启；ABK 内核未修改。内核的
  `abk_uid_full_view()` / KSU allowlist 只影响文件系统路径可见性（sus_path、挂载表、
  `/proc` maps、SELinux），无法绕过 HMA 用户态 PackageManager hook。
- **记录**：HMA-susfs `CHANGELOG.md` 2026-12-20 与 `docs/TROUBLESHOOTING.md` 已记录
  同项及模块签名、system_server marker 等排障步骤。

### 2026-12-22 — Duck LSPosed/ART 内存证据与 Custom ROM 属性区空洞过滤

- **现象**：
  - Duck `2026.12.21 15:06`：LSPosed 卡片 `1 LSPosed residue signal(s)`，native trace 为
    `Above-baseline ART ClassLoader count`（19 > 16）；runtime heap 在
    `[anon:dalvik-main space]` 命中 `org.lsposed`、`lsposed`、`xposed` 等关键字
    （diagnostic-only，不抬 LSPosed verdict）；
  - Duck `2026.12.21 15:34`：Custom ROM warning，`u:object_r:system_prop:s0` 的
    bionic property area 有 1 个洞 `ranges @0x119d0+140`（`modificationScan` 1 signal）。
  - 首版过滤 `125362d` 刷入后，Duck `2026.12.22 01:43` 的 Memory 卡片变为 DANGER：
    `Own executable text differs`、`Continuous own executable text modified`、
    `ELF .text CRC` CRC mismatch、`System executable text unavailable (/libart)`、
    `maps + smaps: Anomaly`、`Loader visibility: Mismatch`。
- **根因**：
  - LSPosed 探针通过 `PipeMemoryReader` 的 pipe write→read（`copy_from_user`）读自身
    内存，绕过 `/proc/self/mem`；heap 探针按关键字扫描 ART heap，ART probe 需要
    libart.so rodata 中的 vtable 才能遍历 `ClassLinker::class_loaders_`；
  - Custom ROM 探针用 `pread64()` 解析 `/dev/__properties__/<context>`，删除属性留下的
    未占用 hole 会被判为 modification；`system_prop` 当前有一个这样的洞；
  - Memory 回归来自首版过滤范围过大：关键字窗口覆盖了**可执行映射**（Duck 自身 RX
    ELF 段中包含检测关键字，self-text/build-text 与其 backing ELF 比较后判为被修改），
    且 libart 的**所有** pipe copy 都被清零（56 字节 ELF program header 读被清掉导致无法
    识别可执行段，libart 可执行文本 CRC 也被清零）；maps+smaps 与 Loader visibility 又
    由这些 Own/Continuous text 发现派生。
- **实现**：
  - `patch_abk_pipe_mem_hide.py`（`fs/pipe.c`）：门控仍为 `uid < 10000`、root、
    `__ksu_is_allow_uid_for_current()` 完整视图，其余 app 过滤。libart 只有**非可执行**
    映射且本次 copy 不超过 `sizeof(unsigned long)`（8 字节）的 vtable 指针读取才清零；
    libart 可执行文本与 56 字节 program header 等大读取保持原样。**可执行映射完全不参与
    关键字窗口过滤**；其余非可执行、非 libart 的当前 copy 按 30 字节步进、45 字节窗口
    扫描。每个关键词独立 `u32 state[k]` + `mask[k][256]` + 精确 `len[k]`，每字节固定 6
    次状态更新，命中后长度准确无歧义；命中只清当前窗口（30 字节，必要时延长到关键字
    结尾，不超过 45 字节），严格裁剪到本次 copy，不碰前次缓冲；
    `ABK_PIPE_SCAN_TAIL = SCAN_WINDOW - SCAN_STEP = 15`，从源用户缓冲区读取只读前瞻以
    补完 copy 末尾关键字，失败则等待下一窗兜底；`iovec` 多段边界接受稀有漏检（H2）；
  - `patch_abk_prop_area_filter.py`（`fs/read_write.c`）：未授权 app 的
    `read/pread64` 读取 `/dev/__properties__/u:*` 时返回最小合法空 property area
    （`bytes_used=112`，无 hole/条目）；`property_info`、`properties_serial` 和 libc
    的 mmap 属性访问保持真实。
  - 两处都没有检测器包名门控，均为按 UID 的系统级分流。
- **构建**：分支 `feat/pipe-mem-hide`，最终提交 `63fa80c`；kernel-custom run
  `50862154262` 成功（BakaSU / android14 / 6.1.138 / 2025-06 / r11）。之前提交
  `125362d` / run `50854398837` 是触发 `2026.12.22 01:43` Memory 回归的版本。
  最终产物 `BakaSU_kernel-android14-6.1-138` 中的 AnyKernel3 包为
  `android14-6.1.138-2025-06-AnyKernel3.zip`。
- **验证**：首版 `125362d` 的 `2026.12.22 01:43` Memory 回归已由 `63fa80c` 修复；
  用户刷入最终 AK3（run `50862154262`）后确认 **Memory DANGER 消失，问题解决**。
  最终状态：`Own executable text` / `Continuous own executable text` 恢复匹配，libart
  ELF `.text` CRC 与可执行段识别恢复，maps+smaps 与 Loader visibility 回到之前的
  Observation/partial coverage；Custom ROM 的 property-area 空洞信号保持清除；LSPosed
  warning 消失，ART ClassLoader count 探针因 libart vtable 8 字节指针读被清零而保持
  unavailable/coverage-reduced，runtime heap 关键字被非可执行匿名映射窗口过滤。
  若要求 LSPosed 卡片显示完整 allClear，需要改检测器或实际 ART classloader 注册，内核
  不会伪造合法的 classloader count。

### 2026-12-24 — 修正 isolated 调用链：仅系统服务 Binder 映射，去掉 worker 自身身份伪装

- **现象**：`23ec35c`（`6792a78` 之后继续保留 Binder + /proc/UID 视图映射）上，
  Duck Detector / Maple 检测卡住或打不开，WeChat 打开支付扫一扫闪退；春秋仍 native
  SIGABRT。`63fa80c` 上同一批应用正常。
- **根因**：`patch_abk_isolated_view.py` 把 isolated worker 的 getuid/getgid/getpid/
  gettid/getppid、`/proc` status/stat/cmdline/attr、groups/caps/seccomp、readdir 和
  proc inode 属主全部伪装成 target 主进程；`patch_abk_isolated_binder.py` 又对**所有**
  Binder 目标改 sender_euid/sender_pid，且未对 KSU allowlist/root app 做门控。
  Android 依赖真实 isolated UID 的契约被破坏：
  - `Process.isIsolated()` 基于 getuid，失败后 Duck 的 isolated helper `onBind()`
    返回 null、WeChat Chromium `ChildProcessServiceWrapper` 走错分支、Maple 的
    isolatedProcessServices 失效；
  - 所有线程 gettid 都等于 target 主进程 PID，破坏 ART/Binder 线程身份；
  - groups/PPID/SELinux/caps 伪装使 LSPosed group audit、TEE grant domain
    （`Process.myUid()`）等自检失败；
  - 全局 Binder 映射改写了 app 内部与 keystore2 的调用者身份。
- **修复**：删除 `patch_abk_isolated_view.py` 及其构建步骤；重写 isolated Binder 映射：
  只在接收者为 system_server、发送者为 mode-5 表中的 target app 的 isolated worker、
  且 target 不是 KSU allowlist/root app 时，才改 sender_euid/sender_pid；worker 自身
  与其它 Binder 目标全部保持真实。系统服务/root app 视图不变。（2026-12-24 复测又发现
  ActivityManagerService 的 Binder node 必须保持真实 isolated 身份，见下文 “AMS Binder
  node 排除”。）
- **构建**：分支 `dev`，提交 `c81757c`，kernel-custom run `51509634767` 成功
  （BakaSU / android14 / 6.1.138 / 2025-06 / r11）；产物内核版本
  `6.1.138-android14-11-g5929004f86ffc-ab10027686-4k`，AK3 SHA-256
  `49a623d5a08801cb4bfccc05a04dfbf85b600a5fb04e348e675b9696e81ba9be`。
- **验证**：待用户刷入后复测 Duck/Maple/WeChat/春秋；重点确认 isolated helper 能绑定、
  微信支付扫一扫不闪退、春秋不再 SIGABRT，且 MT 等 root app 视图不变。

### 2026-12-24 复测 — Binder sender 映射与 AMS 生命周期（AMS Binder node 排除）

- 用户刷入 `ab10027686` 后 detection 仍失败；`patch_abk_isolated_view.py` 的
  getuid/gettid/proc 伪装确实已经移除，`Process.isIsolated()` 这一层正常。
- 新根因是 `patch_abk_isolated_binder.py` 对 **system_server** 的 sender 身份映射：
  - `attachApplicationLocked process:null startSeq:132 pid:15335 belongs to another
    existing app:com.chunqiunativecheck startSeq:131` — isolated worker 的
    `attachApplication` 被 AMS 当成主 app；
  - `Mismatched or missing ProcessRecord: ProcessRecord{...31368:com.eltavine.duckdetector/
    u0a310}. Pid: 31368. Uid: 10310` 后 `Sending signal. PID: 31368 SIG: 9` — AMS 的
    ProcessRecord 校验失败，SIGKILL 了 Duck 主进程；
  - Duck 的 isolated heap service 最终 `failed to complete startup` → ANR。
- 检查 AMS 字节码确认（`services_classes_dump.txt`）：
  - `ActivityManagerService.attachApplication` / `attachApplicationExt` 从
    `Binder.getCallingPid()` / `Binder.getCallingUid()` 取 pid/uid；
    `attachApplicationLocked` 用 `mPidsSelfLocked.get(pid)` 找 ProcessRecord，并校验
    `ProcessRecord.getStartUid() == uid`、`getStartSeq() == startSeq`；
    `finishAttachApplication` 也取 caller pid/uid 再做同样校验。
  - 因此 AMS 要的是**真实 isolated pid/uid/startSeq**；把 sender 改成 target app 后，AMS
    会找到主 app 的 ProcessRecord（startSeq 不同），于是报 Mismatched 并 kill 主 app。
- 修复方向（内核定向排除 AMS node，而不是全局回退）：
  - 用 isolated worker 的第一次 `attachApplication`（26）/ MIUI `attachApplicationExt`
    （371）识别 ActivityManagerService 的 Binder node；`abk_mark_ams_node()` 缓存
    `target_node` 指针 + debug_id，之后发往该 node 的 sender 身份一律保持真实；
    27/41/51/63/263 作为 node 尚未标记时的兜底跳过 code。
  - 其他 system_server node（PackageManager、SettingsProvider、Imm、Installer、
    Accessibility 等）继续映射，保持 HMA 的 per-target 系统 API 隐藏。
  - 代价：AMS 节点上的 HMA ActivityManager hooks 对 isolated worker 不再看到 target
    uid；以及 27/41/51/63 同时是部分 IPackageManager 方法的 code，这些特定 PM 方法
    在 isolated worker 上也不映射。若后续需要 AMS 侧也一致，再把 isolated→owner 解析
    做到 HMA 用户态 hooks。
  - 覆盖评估：HMA 的 per-target hooks 主要在 PM/ComputerEngine（package 节点）、
    ActivityStarter/ActivityTaskSupervisor（activity_task 节点）、
    InputMethodManagerService、AccessibilityManagerService、PackageInstallerService、
    SettingsProvider 等，不在 AMS node；BroadcastHook 虽然也 hook AMS，但用 broadcast
    record 的 `callerPackage` 判断，不依赖 Binder calling uid。因此本次缩窄的主要损失是
    isolated worker→AMS 的进程/服务管理 API 和上述 4 个重叠 PM 方法；主要包查询、活动
    解析/启动、设置、无障碍、输入法、安装器仍保持 target app 映射。
- 构建：分支 `dev`，提交 `05bb4a2`，并补充 system_server 重启后的 AMS node 重标记
  （提交 `076024c`）；kernel-custom run `51518774287` 成功
  （BakaSU / android14 / 6.1.138 / 2025-06 / r11）；产物内核版本
  `6.1.138-android14-11-g5929004f86ffc-ab10016662-4k`，AK3 SHA-256
  `8e27b9d8473ba068e0ffcbd5c0d0a4c0352347281450f3a807c59a73f97da408`。
  之前的 run `51518539238` 已取消。
- 证据文件：`work/chunqiu/newkernel_diagnosis.txt`。

### 2026-12-24 晚 — 内核映射保留，HMA 用户态补齐未覆盖部分

- 先刷入 AMS node 排除版 `ab10016662` 验证：
  - Duck Detector 扫描完成，0 危险 / 2 警告（ADB、1 个属性信号）/ 22 就绪，28 秒；
  - 春秋完成检查，异常项只有“USB 调试已开启”；
  - Maple 正常打开（弹出 3.8.0 更新提示）；
  - logcat 不再出现 `attachApplicationLocked`、`Mismatched or missing ProcessRecord`、
    `failed to complete startup`。微信当前缓冲无崩溃日志，支付扫一扫未人工验证。
- 结论：内核 Binder 映射（除 AMS node）有效，**保留该内核，不再为了这套逻辑重编内核**。
  HMA 用户态解析作为补充，只补齐内核没有映射的 HMA 部分：
  - AMS node 为生命周期保持真实 isolated uid/pid；如果 HMA 的 AMS 侧 hook 需要按 owner
    app 判定，由 HMA 自己解析；
  - 内核为保护 AMS 在 node 标记前跳过 27/41/51/63，这些 code 与 IPackageManager
    `resolveIntent` / `resolveContentProvider` / `deletePackageAsUser` /
    `addPersistentPreferredActivity` 重叠，因此这些特定 PM 调用此前也没有映射；
  - 其他内核不做映射的 Binder 调用（非 system_server 接收者、未来新增目标等）也由 HMA
    在自身 hook 内解析。
- HMA 新增 `IsolatedCallerResolver`：
  - 当前 Binder caller pid 的 `/proc/<pid>/status` Uid 匹配 isolated uid 时，直接读
    `/proc/<pid>/cmdline`（`pkg:service:...` 的包前缀）；
  - 不匹配时按 isolated uid 扫 `/proc`；仍不行则沿父进程链（app zygote / 主进程 /
    隔离 worker）解析 owner；
  - 只解析 `config.scope` 中的 HMA target；结果缓存 3 秒；支持多用户 isolated uid
    （`uid % 100000` 在 90000–99999）；
  - `ServiceUtils.getCallingApps`、`PmsHookTargetBase` 的 package hiding、uid
    permission、StrongBox 入口使用 resolved owner uid；AMS 生命周期仍为真实 isolated
    pid/uid/startSeq。
- 构建：HMA run `51527332231`（commit `8cfc833`）成功；产物
  `HMA-OSS-ZYGISK--8cfc833-release.zip`（SHA-256
  `fffccb15fdcdefc297f563f74d624024cb4336becd5cdbb0fc1f3defa26a5e57`）和
  `HMA-OSS--8cfc833-release.apk`（SHA-256
  `ad2f9c0fb6bb3e21762368af5b6e05df2aad0d2c453fc90d004ca9b9b17ecb0f`）。内核不重编；
  run `51527079133`（删 Binder 映射的实验）已取消，ABK 用 revert `a5c3d60` 恢复内核
  Binder 映射。
- 验证（2026-12-24 14:51）：HMA 模块 `-8cfc833` 已安装并加载。用 ioprobe 的
  isolatedProcess 服务（owner UID 10346，HMA target）调用
  `resolveContentProvider` / `resolveActivity`，日志出现
  `(HMA-IsolatedCaller) isolated uid 99005 -> owner uid 10346`，duck/tencent.mm 的
  resolve 结果均为 null；没有 `/proc` AVC denial。第一次不带这些调用的 isolated 运行
  没有 resolver 日志，说明它只在内核未映射的缺口触发。Duck 回归 0 危险 / 2 警告 /
  26 秒，无 attach/Mismatched 日志。
- 证据：`work/chunqiu/hma_mapping_diagnosis.txt`。

### 2026-12-24 下午 — /proc 进程与内核驱动可见性过滤

- 用户要求：除了包名 API / mount 映射，普通应用（含 isolated helper）的 `/proc` 也要按
  HMA 白名单模板过滤；系统原有和白名单能看到的保留，其余一律隐藏；系统软件（即使也在
  白名单里）必须保持完整视图，避免开机 / 系统组件异常；同时处理内核驱动 / 非 stock
  模块。
- 语义（已确认）：
  - 普通 app（含 W 应用自身、isolated helper）：可见 = 系统原有进程 + 全局白名单模板
    W（含 alwaysVisible）+ 自己；其余 app / root 驱动进程隐藏。
  - 完整视图：uid < 10000；系统 / preinstalled app（`FLAG_SYSTEM`、
    `FLAG_UPDATED_SYSTEM_APP`、system / product / vendor / odm / cust / apex 来源或
    `packagesShouldNotHide`）；root app 只按 root 管理器授权判定（本 BakaSU / KernelSU
    构建为 manager UID 或 `allow_su` allowlist 中的 UID，由内核
    `__ksu_is_allow_uid_for_current()` 检查）。**不在内核或 HMA 中写死 HMA、Scene、
    KSU 管理器等 root 工具包名列表**；未授权的 root 工具不获得完整视图。
  - root 驱动守护进程：uid < 10000 且可执行文件在 `/data`（或 comm 命中 root 关键字）
    一律隐藏；系统分区可执行文件和普通内核线程保留。
- 实现：
  - HMA manager `SusfsSyncer` 新增 `proc_visible.txt`：`<flags>\t<uid>\t<pkg>`，flags
    1=可见（W + alwaysVisible）、3=可见+完整（系统软件）；不再输出 flags 2，也不再使用
    `SUSFS_SENSITIVE_PACKAGES` 作为 proc 可见性来源。`ConfigManager` 新增
    `whitelistPackages`（全局 W）。
  - `device/susfs_sync.sh` 生成 kernel policy mode 6（`6|uid|flags`）时只接受 flags 1 / 3，
    忽略 legacy flags 2（这样即使旧版 manager 写出 root 工具 flags 2，也不会获得完整
    视图）；并枚举非 stock out-of-tree 模块，对普通 app UID（排除 flags 3 系统软件、
    `/data/adb/ksu/.allowlist` 中的 KSU 授权应用，以及通过 `ksud debug package` 动态
    解析的 KSU manager）用 mode 1 隐藏 `/sys/module/<name>`。
  - kernel `patch_abk_proc_visible.py` 在 `fs/susfs.c` 新增 UID 表和 mode 6 解析 / 提交；
    在 `proc_pid_readdir`、`proc_pid_lookup`、`proc_pid_permission` 接入过滤；用
    `/data` 的 s_dev 识别用户态 root daemon 的可执行文件。
  - `proc_pid_permission` 对不可见 task 在 `has_pid_permissions` 前直接返回 `-ENOENT`，
    不返回 `-EPERM` / `-EACCES`；`proc_pid_lookup` 同样返回 `-ENOENT`，`proc_pid_readdir`
    直接跳过。普通应用无法用错误码区分“不存在”与“被隐藏”。
  - `/proc/kallsyms`、`/proc/modules`、`/proc/devices`、`/proc/misc`、`/proc/config.gz`
    仍由既有 SELinux 对 app 拒绝；本次不改这些整文件权限。
  - 非 stock 模块判定：stock `.ko` 目录（vendor / vendor_dlkm / system / system_dlkm
    含 kernel-version 子目录与 flatten / product / odm / cust）+ 无 `(O)` 的 in-tree
    模块；其余 out-of-tree 加载模块按非 stock 处理。该规则会把 vendor_boot ramdisk
    中没有可见 `.ko` 的 out-of-tree stock 模块（本机 `bootinfo` / `debug_ext` /
    `swinfo`）也视为非 stock；系统软件视图不受影响。
  - HMA sync 开机后 120s 才加载 policy，与既有 SUSFS 路径同步一致；管理器中的
    “SUSFS 同步”会立即生成新表。
- 构建：ABK run `51538915776`（run 141，commit `4d63a95`）成功；产物内核版本
  `6.1.138-android14-11-g5929004f86ffc-ab10016290-4k`，AK3
  `work/chunqiu/abk_ak3_141/android14-6.1.138-2025-06-AnyKernel3.zip`（SHA-256
  `541344c435c43204e3a1fba32b982dfedee01e41c8e25c99e5a8ea9f2bd472f5`）。HMA run
  `51540278232`（run 115，commit `b1d73c4`）成功；run 116 因继续修正 root 工具硬编码
  而取消，最终 HMA run `51734845890`（run 117，commit `8b0cdb7`）成功，产物
  `HMA-OSS-ZYGISK--8b0cdb7-release.zip`（SHA-256
  `de3a9a39d271b88fb5786a01f4dbd21b5e7c07f72a4dcd8f83c1afad00812e6b`）和
  `HMA-OSS--8b0cdb7-release.apk`（SHA-256
  `f84ae8fef244e8ba5ea7180b8c0e422bfc5b7ade5f802202048f885786b8a5e9`）。此前 run 140
  因收窄 root comm 关键字（避免把 `android*` 等系统进程误判为 root）而取消并重编。
  设备当时离线，尚未做刷入后的运行时验证；用户选择自行刷入。
- 2026-12-25 修正（用户指出 root 工具完整视图不能写死）：HMA manager 不再用
  `SUSFS_SENSITIVE_PACKAGES` 生成 proc flags 2；sync 忽略 legacy flags 2 并动态解析
  KSU manager；该修正本身不需重编内核（后续 run 142 是为独立的 `pid_getattr` 修复）。
  新 HMA manager / module 必须配套安装才能让旧 manager 不再写入 root 工具 flags 2。
- run 142（commit `1795586`）成功；产物内核版本
  `6.1.138-android14-11-g5929004f86ffc-ab10007059-4k`，AK3
  `work/chunqiu/abk_ak3_142/android14-6.1.138-2025-06-AnyKernel3.zip`（SHA-256
  `cb991e398845c62ccb870540682be747f4dcd805a0893b834c833bd07386b1f2`）。包含
  `task->real_parent` 的 RCU 读取修补，以及下述 `pid_getattr` cached-dentry 修补。
- 未包含在 run 141 AK3 内的后续小修补：`abk_proc_task_visible` 读取
  `task->real_parent` 时全程放到 RCU read lock 内，避免退出/重挂父进程竞态；只影响
  isolated 目标的分支，run 142 已包含。

### 2026-12-25 现场诊断（run 141 + HMA 8b0cdb7）

- 设备实际状态：内核 `...ab10016290-4k`（run 141）、manager `-8b0cdb7`、module
  `-8b0cdb7`；`proc_visible.txt` 300 行 = flags 1 20 行 + flags 3 280 行，**无 flags 2**。
  HMA、Scene、KSU manager、Duck/Chunqiu/Maple 均不在 proc_visible.txt 中。
- KSU 授权实测（`su -G 3009 <uid> ls /proc`；root UID0 当时为 885 pids）：
  - HMA UID 10325（KSU allowlist）885 pids → 完整视图；
  - KSU manager UID 10343（manager UID）885–887 pids → 完整视图；
  - 系统软件示例 UID 10001（flags 3）885 pids → 完整视图；
  - W 应用微信 UID 10279 862 pids、普通应用 UID 10346 864 pids、isolated UID 99000
    862 pids → 过滤视图。
- ioprobe isolated helper：过滤前 `PROC_LIST tops=1107 pids=997`；串行重同步后
  `tops=965 pids=855`（复测 969/859），`PROC hiddenHits=[]`。
- 模块路径（run-as UID 10346，`runas_app` 域）：`/sys/module/bootinfo`、`debug_ext`、
  `swinfo` → HIDDEN；`/sys/module/scene_swappiness` → EXISTS。root 可看到全部；
  `.exempt_uids` 含 HMA/Scene/KSU manager/MT，`.filtered_uids` 含 Duck/ioprobe。
  `.ksu_packages` 含通过 `ksud debug package` 动态解析的 `com.resukisu.resukisu`。
- Duck Detector：27 秒，0 危险 / 2 警告 / 22 就绪；无 attach/Mismatched 回归。
- **发现并修复的漏洞**：run 141 中隐藏 PID 的目录 dentry 被缓存后，普通 UID 10346
  直接 `stat /proc/1606` 仍成功（`ls /proc` 与 `/proc/1606/status` 已隐藏）；原因
  `pid_getattr()` 只做原始 hidepid 检查，没有接入 ABK 可见性检查。提交 `1795586`
  将 `pid_getattr` 改为先取 task ref，再复用 `abk_proc_task_visible()`，隐藏时返回
  `-ENOENT`；ABK run 142 成功。
- **run 142 实测**（用户已刷入，uname `...ab10007059-4k`）：HMA/manager/module
  `-8b0cdb7`，过滤生效时 root 997 pids；HMA UID10325=997、KSU manager UID10343=997、
  系统软件 UID10001=997（完整）；微信 UID10279=976、普通 UID10346=980、isolated
  UID99000=974（过滤）。`su -G 3009 10346 stat /proc/1603`（zn-daemon）返回
  `No such file or directory`，同一调用者 `stat /proc/1` 成功；`stat /proc/1603/status`
  也为 `No such file or directory`。ioprobe isolated helper `tops=1087 pids=978`
  （root 1106/997），`PROC hiddenHits=[]`；run-as 模块路径测试仍 bootinfo/debug_ext/
  swinfo 隐藏、scene_swappiness 可见。诊断结束前再次串行同步：`kernel applied 3306
  policy entries`、`SUSFS_SYNC_OK`，policy 3306 行 / mode6 300 行；root 872 pids，
  HMA/KSU manager/系统软件 872，微信 849、普通 UID10346 851；隐藏 stat 仍 ENOENT。
- **同步并发**：初始 `policy.tsv` 为 4743 行 / unique 3294，mode6 600 行（300×2）；
  manager sync 与 boot sync 同时写 policy 文件导致重复，且当时 /proc 过滤尚未生效。
  在没有并发的情况下执行 `sh /data/adb/hma_susfs/sync.sh`：
  `kernel applied 3306 policy entries`、`SUSFS_SYNC_OK`；之后 policy 3306 行、mode6
  300 行，过滤生效。当前 sync 脚本仍无锁，后续同步应避免与开机 120s 同步并发
  （此项未改代码）。

### 2026-12-25 Maple `ace_map_gap_readability`

- Maple 3.9.0（versionCode 91）Game Detection 截图：全部 370 / 危险 1 / 可疑 0 / 完美 369；
  唯一危险为 “检测到内存映射可见性异常” (`ace_map_gap_readability`)。
- 截图证据地址：`0xab758000`、`0xabc58000`、`0xac158000`、`0xac658000`、`0xacb58000`，
  以 0x500000（5MB）为步长，全部位于 root 视图的
  `ab758000-ad758000 r--s /memfd:jit-cache` 区间内（其后
  `ad758000-af758000 r-xs /memfd:jit-cache` 同一 memfd）。
- **根因**：旧 `patch_abk_maps_jit_filter.py` 对 app-uid 整行跳过 jit-cache VMA，maps 中
  留下 64MB 可读空洞；Maple 在空隙按 5MB 采样并直接读取，报告 5 个地址。VMA 本身仍存在
  且可读，不是内存损坏。`run-as com.abk.ioprobe cat /proc/self/maps` 中 jit-cache 行数
  为 0，而 root 视图有 22 行，证实是显示层过滤造成的。
- **修复迭代**：
  - 初版别名 `jit-code-cache`（run 143，commit 2791aea，构建前取消）：Maple `W4.c()` 把
    `/memfd:...` 归一化为成员名后必须命中 `W4.a`，`jit-code-cache` 不是其基线名字。
  - commit `3cbcadf` / run 144：`show_map_vma()` 不再删除 VMA 行，仅把普通 app uid 的
    jit-cache 显示路径改为 `/memfd:jit-zygote-cache (deleted)`；地址、权限、pgoff、dev、
    inode 原样保留。用户刷入 run 144 后 **Maple 通过**；但 Duck
    `2026.12.25-43d5693` 报告仍报 High “Multiple ART zygote JIT cache backing inodes”。
  - 原因：Duck `legacy_map_identity_detector.cpp::classify_cache()` 把
    `/memfd:jit-zygote-cache` 归为 `CacheGroup::kZygote`，按 executable/writable/readonly
    统计 distinct inode；HMA 注入 dex 后同一组有多个 inode，于是 High。`/memfd:jit-cache`
    也会归为 `kApp` 并报多 inode。
  - **最终修复 commit `c3b2160` + `3c5a697` + `126fa24`**：改用匿名 ART 名字
    `[anon:dalvik-jit-code-cache]`，对 alias 行把显示的 `pgoff`、`dev`、`inode` 同时置 0
    （正常匿名 named ART 映射没有 memfd backing identity）；同时隐藏 app 视角的
    `map_files` 条目、在 `numa_maps` 省略其 `file=` 路径，并用不依赖
    `VMA_PAD_START`/`show_vma_header_prefix` 签名的 `}`+`start` 锚点完成归零。
    Duck `classify_cache()` 不认可这个匿名名字（返回 kNone），而且 inode=0 会在进入分组
    前被 legacy detector 跳过，因此不再产生多 inode 分组；
    同时 Maple `W4.c/L6.g` 认可 `dalvik-jit-code-cache`，Duck
    `self_art_method_integrity.cpp` 的合法 JIT cache 表也精确包含该匿名名，
    `maps_reader.cpp` / `MemoryExecutableMapsAuditProbe` 亦视作 benign ART code cache；
    `vmap_probe.cpp` 只统计字面量 `jit-cache`，该名字不含此子串。
  - root、uid<10000 与 KSU allowlist 应用仍保留真实 `jit-cache` 路径。
- ABK run 144（commit `3cbcadf`）成功：内核
  `...ab10019854-4k`；AK3
  `work/chunqiu/abk_ak3_144/android14-6.1.138-2025-06-AnyKernel3.zip`（SHA-256
  `c6089caf1a9fc83c2d99b8936bf106edb7f34496f98aac793954a4f17dc72f2c`）。用户已刷入；
  Maple 通过，Duck 多 inode 回归见上。
- run 145（commit `c3b2160`，仅 anon 名称）在加入 inode/dev/pgoff 归零前取消；
  run 146（commit `3c5a697`，仅归零）在加入 map_files/numa 覆盖前取消；
  **ABK run 147（commit `126fa24`）成功并被用户刷入，用户确认问题解决**：内核
  `6.1.138-android14-11-g5929004f86ffc-ab10005279-4k`；AK3
  `work/chunqiu/abk_ak3_147/android14-6.1.138-2025-06-AnyKernel3.zip`（SHA-256
  `e12b2930b8ec0914abbbc1f7fd74f87022214a00cd62039300f3564168298efe`）。
  - Maple：`ace_map_gap_readability` 通过。
  - Duck：`Multiple ART ... JIT cache backing inodes` 不再出现。
  - 普通 app 视角：maps/smaps 的 alias 行 `inode/dev/pgoff` 均为 0；`map_files` 无
    jit-cache 条目；`numa_maps` 无 jit-cache file 路径。
- **状态：2026-12-25 收工。** run 147 是本次最终内核（AK3 见上）。HMA manager/module
  仍为 `-8b0cdb7`（run 117），无需再改。已知非阻断项：HMA sync 脚本无并发锁，避免在
  开机 120 秒同步期间同时手动同步；本次已验证状态为串行同步后的正常状态。