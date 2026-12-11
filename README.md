<p align="center">
  <img src="icon.png" width="120" alt="MioKPM">
</p>

<h1 align="center">MioKPM</h1>

<p align="center">
  <b>Android 内核级目录防护 KPM 模块</b><br>
  基于 <a href="https://github.com/bmax121/KernelPatch">KernelPatch</a> · 按目录拦截写入、删除、改名与新建
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v2.02-2f6feb?style=flat-square" alt="version">
  <img src="https://img.shields.io/badge/license-GPL--3.0-3fb950?style=flat-square" alt="license">
  <img src="https://img.shields.io/badge/arch-arm64-8957e5?style=flat-square" alt="arch">
  <img src="https://img.shields.io/badge/kernel-5.x%20%2F%206.x-1f6feb?style=flat-square" alt="kernel">
  <img src="https://img.shields.io/badge/type-KPM-f0883e?style=flat-square" alt="type">
</p>

---

> **警告**
> 本模块运行在内核态，通过 hook 系统调用实现。使用不当可能导致死机、kernel panic 或系统异常。请在理解原理的前提下使用。

## 目录

- [工作原理](#工作原理)
- [功能](#功能)
- [控制协议](#控制协议)
- [仓库结构](#仓库结构)
- [编译](#编译)
- [使用](#使用)
- [常见问题](#常见问题)
- [安全说明](#安全说明)
- [兼容性](#兼容性)
- [鸣谢](#鸣谢)
- [许可](#许可)

## 工作原理

MioKPM 不依赖 SELinux 或文件权限，而是在系统调用入口处插入判断。所有会改动文件的 syscall 在被执行之前先取出路径，与规则表比对，命中则跳过原函数并返回 `-1`。

```
用户态 open("/data/xxx/a") → __arm64_sys_openat → openat_cb
                                                      │
                                          路径归一化 + 前缀匹配
                                                      │
                                        命中 → skip_origin = 1, ret = -1
                                        未命中 → 放行原函数
```

之所以挂在 `__arm64_sys_*` 符号本身上而不是替换 `sys_call_table` 槽位，是因为部分路径（例如 toybox 的 `touch`）会绕过表项直接调用内核内部函数，替换槽位拦不住。

## 功能

### 目录防护

开启后，指定目录及其所有子目录下的写操作会被拒绝：

| 操作 | 拦截点 |
| :--- | :--- |
| 写打开 / 新建 | `openat` · `openat2` · `creat` |
| 删除文件 | `unlinkat`（不带 `AT_REMOVEDIR`） |
| 删除目录 | `unlinkat`（带 `AT_REMOVEDIR`）· `rmdir` |
| 新建目录 | `mkdirat` |
| 重命名 | `renameat2`（新旧路径均判定） |

只读打开一律放行。操作类型可按位独立开关，默认全开：

| 位 | 值 | 含义 |
| :--- | :--- | :--- |
| `MIO_MASK_WRITE` | `0x01` | 写入 / 新建 |
| `MIO_MASK_DEL` | `0x02` | 删除文件 |
| `MIO_MASK_RMDIR` | `0x04` | 删除目录 |
| `MIO_MASK_REN` | `0x08` | 重命名 |
| `MIO_MASK_MKDIR` | `0x10` | 新建目录 |

添加规则时先做归一化（折叠重复 `/`、去除末尾 `/`），并经过一张内建的危险路径表：`/system`、`/data/data`、`/proc` 等整棵子树直接拒绝；`/data`、`/sdcard` 等只拒绝其本身，子目录可正常添加。

### 模块目录防护

独立于上述操作掩码，单独一组判断。开启期间：

- 涉及 `/data/adb/` 的 syscall 全部拦截：`unlinkat`、`rmdir`、`mkdirat`、`renameat2`、`utimensat`、`creat` 与写打开
- 删除或修改 `/data/adb` 下的文件会被拒绝，同时记录第一个触发的进程名，供上层轮询获取

`utimensat` 也在拦截范围内，因为 `touch` 对已存在文件执行的是修改时间戳，不拦的话 mtime 仍可被改写。

### 防卸载与进程保护

| 目标 | 行为 |
| :--- | :--- |
| `delete_module` | 仅在 `VU:` 之后的 10 秒窗口内放行 |
| `find_module` | 开启期间返回空 |
| `init_module` / `finit_module` / `load_module` | 开启期间一律返回 `-EPERM` |
| `kill` / `tgkill` | 仅针对 pid 1 或 -1，且信号必须为 `9` / `15` / `19` |

防护开启后存在 **5 秒排水期**，这段时间内不拦截，留给上层进程完成自身操作。

### 安全降级

`__get_task_comm`、`copy_from_user` 等符号在个别内核上不存在，此时 `g_narrow = 1`，状态查询会额外返回 `D`，表示当前处于降级模式。

## 控制协议

所有命令格式为 `密码:命令`，密码定义在 `mio_common.h` 的 `MIO_PASS`。唯一例外是 `B:`（开机自启，不需要密码）。

| 命令 | 作用 |
| :--- | :--- |
| *(空)* | 返回 `on` / `off` |
| `VT:` | 开启主防护 |
| `VD:` | 关闭主防护 |
| `VU:` | 获取 10 秒卸载窗口 |
| `S` | 状态，返回 `开关,拦截数[,D]` |
| `V:Q` | 查询版本 |
| `F:Q` | 仅列出挂载失败或未找到的 hook |
| `M:1` / `M:0` / `M:Q` | 模块目录防护 开启 / 关闭 / 查询 |
| `A:Q` / `A:R` | 读取 / 清除模块目录告警 |
| `E:Q` / `E:A` / `E:O` / `E:S:xx` | 掩码 查询 / 全开 / 全关 / 指定 |
| `D:1` / `D:0` | 目录防护总开关 |
| `D:A:/path` | 添加一条规则 |
| `D:D:/path` | 删除一条规则 |
| `D:L` | 列出全部规则 |
| `D:Q` | 查询，首行 `开关,条数`，其后为路径 |
| `D:B:` | 批量下发，以 `0x1f` 分隔，整体覆盖 |
| `D:C` | 清空规则 |
| `R:Q` / `R:C` / `R:S:n` | 拦截记录 导出 / 清空 / 调整容量 |
| `W:A:comm:exe:uid` | 添加动态白名单（`-` 表示该项不限） |
| `W:D:comm` / `W:Q` / `W:C` | 删除 / 查询 / 清空动态白名单 |
| `B:规则串` | 开机自启，同时开启模块目录防护 |

卸载前必须先发送 `VU:`，并在 10 秒内完成 `delete_module`，否则 `exit_fn` 会调用 `bd_panic`。这是有意设计，不是缺陷。

## 仓库结构

| 文件 | 内容 |
| :--- | :--- |
| `MioKPM.c` | 模块入口，`init_fn` / `ctl_fn` / `exit_fn`，控制协议解析 |
| `mio_hooks.c` | 全部 hook 的实现与注册 |
| `mio_storage.c` | 规则表、危险路径表、批量哈希匹配 |
| `mio_core.c` | 内存、日志、动态白名单、内核堆分配 |
| `mio_common.h` | 公共声明与常量 |
| `build.sh` | 编译脚本 |

## 编译

需要 clang（NDK 或 Termux 均可）以及 KernelPatch 仓库的 SDK 头文件，`linux/` 子模块需初始化。

```sh
git clone https://github.com/bmax121/KernelPatch.git
cd KernelPatch && git submodule update --init --recursive
```

```sh
cd path/to/MioKPM
KP=/path/to/KernelPatch/kernel ./build.sh
```

等价的手动命令：

```sh
KP=/path/to/KernelPatch/kernel

CFLAGS="-nostdinc -fno-pic -fno-PIC -fno-pie -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions"

INC="-I. -I$KP -I$KP/include -I$KP/patch/include \
     -I$KP/linux/include -I$KP/linux/arch/arm64/include \
     -I$KP/linux/tools/arch/arm64/include"

for f in MioKPM mio_core mio_hooks mio_storage; do
    clang --target=aarch64-linux-gnu $CFLAGS $INC -O2 -c -o $f.o $f.c || exit 1
done

clang --target=aarch64-linux-gnu -nostdlib -r -o MioKPM.kpm \
      MioKPM.o mio_core.o mio_hooks.o mio_storage.o
```

产物 `MioKPM.kpm` 即模块，`file` 检查结果应为 `ELF relocatable, 64-bit LSB arm64`。

## 使用

1. 在 KernelPatch WebUI 中选择 `MioKPM.kpm` 加载，或使用 `kpatch` 命令
2. 加载后防护处于关闭状态，需发送 `VT:` 才会生效
3. 日志输出至 dmesg，前缀为 `[bd]`

```sh
dmesg | grep '\[bd\]'
```

## 常见问题

**加载返回 255**
通常是 `kp_malloc` 一类 KernelPatch 私有接口的问题。本模块已绕开该接口改用 `__kmalloc_noprof`，若仍返回 255，请先确认 KP 版本与内核是否匹配。

**部分 hook 挂载失败但防护不生效**
发送 `F:Q` 查看名单。`blkdev-get` 在部分内核上失败属于正常现象，不影响目录防护。

**关闭防护前无法刷机 / 写分区**
先发送 `VD:`。

**状态返回值末尾带 `D`**
处于降级模式，设备缺少身份锚点符号。

**卸载时直接 panic**
未发送 `VU:`。

## 安全说明

本模块本身具备内核后门性质：它 hook 了 `openat`、`unlinkat`、`renameat2`、`delete_module`、`kill` 等调用，并且密码硬编码在源码中。

密码位于 `mio_common.h` 的 `MIO_PASS`，**编译前请务必修改**，否则任何持有源码的人都能解除防护。`W:A:` 动态白名单与 `B:` 自启命令使用同一套密码。

## 兼容性

| 项目 | 说明 |
| :--- | :--- |
| 架构 | arm64 Android |
| 内核 | 5.x / 6.x |
| 框架 | KernelPatch 及其衍生实现（含 KPatch-Next） |

使用 KPatch-Next 时注意与自带 KP 的 root 方案（如 APatch）冲突，两者不可同时安装。

## 鸣谢

- [KernelPatch](https://github.com/bmax121/KernelPatch) — bmax121，内核补丁与 hook 框架
- [KPatch-Next](https://github.com/KernelSU-Next/KPatch-Next) — KPM 支持
- [LANZHOUKPM](https://github.com/LANZHOU-1/LANZHOUKPM) — Lanzhou（蓝昼），本模块的代码结构与控制协议设计参考自该项目，感谢原作者开源

## 许可

本项目以 **GPL-3.0** 发布，完整条款见 [LICENSE](LICENSE)。

引用自 LANZHOUKPM 的部分遵循其原有 GPL-3.0 许可。

---

<p align="center">
  <sub>Mio · v2.02</sub>
</p>
