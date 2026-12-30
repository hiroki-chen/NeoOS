# 环境配置

在准备开发之前，我们需要将你的系统环境设置好，并安装必要的软件包。在此，请**确保**你使用的操作系统是 Linux 系，一般而言下面的发行版都是可以的。

* Ubuntu (20.04, 22.04, etc.) 我们不太推荐使用 18.04，因为可能存在软件包版本过老的问题。
* Debian
* Kali （可以完美兼容 Ubuntu 的所有指令）

如果你在使用 Windows 或者 macOS，请使用虚拟机（VMware、VirtualBox）。

## APFS 和虚拟化

在 Ubuntu 上安装 `apfsprogs`，或运行下文的 `cargo x setup`。格式化工具通常叫 `mkapfs`，有些发行版还提供 `mkfs.apfs` 别名。用 `command -v mkapfs` 检查路径。

Linux 默认用 `mkapfs` 创建空卷，把启动文件打包为 ustar 归档放在 APFS 容器之后。首次原生 checkpoint 提交前，NeoOS 启动时先导入归档，再回放日志。提交后直接从 APFS 卷加载文件，只回放该次提交之后的日志。这个模式不需要在宿主机挂载 APFS。若要将启动文件直接写入卷，需要先配置可写 APFS 驱动，再执行 `NEOOS_APFS_MOUNT=1 cargo x image`。

Linux 默认用 KVM 启动 4 个虚拟 CPU。没有 KVM 时可加 `--tcg` 使用单核软件模拟。可在虚拟机中用 `nproc`、`nproc --all` 和 `cat /sys/devices/system/cpu/online` 查看 CPU 数和编号。

## 安装 Rust 工具链

在你的终端执行如下命令：

```shell
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

跟着提示安装就好。该命令会默认将 Rust 安装在 `$HOME/.cargo/` 下面。安装完之后，建议你将环境变量设置好，不然可能会出现 `cargo` 找不到的问题。设置环境变量如下：

```shell
echo "source $HOME/.cargo/env" >> ~/.bashrc
source ~/.bashrc
```

如果你使用的终端是 zsh、fish 等其他终端，请把上面的输出路径改成 `~/.zshrc` 等。

## 配置镜像源

由于一些原因，`crates.io` 需要通过 GitHub 来访问，但是我们经常会遇到超时的情况。这个时候请编辑（如果不存在创建一个） `~/.cargo/config`，加入中科大的镜像即可。

```toml
[source.crates-io]
registry = "https://github.com/rust-lang/crates.io-index"
replace-with = 'ustc'

[source.ustc]
registry = "git://mirrors.ustc.edu.cn/crates.io-index"
```

## 安装 nightly Rust

因为我们需要用到一些不稳定的特性，而我们默认安装的 Rust 工具链是 stable channel 的，所以我们需要安装 nightly 版本。这很简单，在你正确安装了 Rust 之后，执行如下命令。

```shell
# 在仓库根目录执行，rustup 根据 rust-toolchain.toml 安装工具链及组件
rustc --version
```

引导程序使用 `x86_64-unknown-uefi`，内核和 Rust 示例使用 Rust 自带的 `x86_64-unknown-none` 目标。调试版内核符号在 `target/x86_64-unknown-none/debug/kernel`。

如果以前运行过旧版 x.py，请用 `rustup show active-toolchain` 检查当前目录。如果该目录仍然覆盖了仓库指定的版本，可在仓库根目录执行 `rustup override unset`。

## 安装必备的软件包

在仓库根目录运行 `xtask`。简写为 `cargo x`。第一条命令只检查依赖，第二条预览安装命令，第三条实际安装。

```sh
cargo xtask setup --check
cargo x setup --dry-run
cargo x setup
```

Ubuntu 上使用 apt 安装系统包。也可以执行 `cargo x setup --fs sfs`，安装用于制作 SFS 镜像的工具。

## 构建和运行 NeoOS

```sh
cargo kcheck
cargo kbuild
cargo krun --release
```

`cargo kbuild` 对应 `cargo xtask build`，会在 `test/esp/efi/boot` 生成 `bootx64.efi`、`kernel.img` 和 `boot.cfg`。示例默认下载静态 BusyBox，如果已有 x86_64 静态版本，可以在运行前设置 `BUSYBOX` 环境变量。

`cargo krun` 和 `cargo kdebug` 每次都会编译内核，默认复用 `test/disk.img`。只有找不到镜像时才会新建。加上 `--reuse-disk` 后，如果找不到镜像就会报错。使用 SFS 时可以指定 `--fs sfs --disk sfs.img`，与 APFS 分开保存。

首次启动时，控制台会要求设置并确认 root 密码。看到 `NeoOS login:` 后，输入 `root` 和刚才的密码。已有密码的磁盘沿用原有账户。输入密码时终端不会回显。退出最外层 shell 会回到登录界面。

如果希望日常用普通用户登录，在虚拟机的 root shell 中运行 `passwd neo`。需要允许 `neo` 执行任意 root 命令时，再运行 `addgroup neo sudo`。输入 `exit` 退出后用 `neo` 登录。`sudo` 验证当前用户的密码，`su root` 验证 root 密码。

**`cargo x image` 会替换目标镜像，清掉其中的修改。** 需要新版示例程序时，可以用 `cargo krun --release --disk samples-v2.img` 新建另一块磁盘。以后使用同一个工作目录和镜像名就能继续上次的工作。备份前请先退出 QEMU，再复制整个 QCOW2 文件。`disk.img.backup` 只包含初始内容。

默认 APFS 镜像在末尾预留 1 GiB 存放重做日志。旧版 Linux xtask 镜像如果带有 `NEOTAR01` 启动归档且归档后恰好预留 1 GiB，也能直接复用。升级前建议在 QEMU 停止后备份当前 `disk.img`，首次原生提交后旧内核无法回放新版日志。

在虚拟机里执行 `echo hello > /note` 和 `sync`，退出后用原命令再次启动，运行 `cat /note` 就能验证。每条修改先写入日志并刷盘。有待提交的修改时，`sync`、`fsync` 和 `fdatasync` 会尝试写入原生 APFS checkpoint。日志达到 75% 后，下一次修改也会触发尝试。内核写完新一代文件和元数据，刷盘并发布新的容器超级块，再次刷盘后才复用旧日志空间。宿主机上的 APFS 工具可以看到最近一次原生提交。回收日志不会缩小 QCOW2 文件。

目前原生写入支持 Linux xtask 默认的 400 MiB、4 KiB 块的单卷 `mkapfs` 布局。两块区域交替保存整卷，每代约 159 MiB，包含元数据，稀疏文件按完整大小计算。已删除的文件仍被打开时，关闭后再次执行 `sync` 即可尝试回收。卷布局不兼容、文件名大小写折叠冲突或容量超限时，系统保留日志，写满会返回 `ENOSPC`。普通 APFS 镜像若没有预留区，修改仅保留在内存中。可在工作目录的 `kernel.log` 中查找 `NeoOS journal replayed` 和 `APFS checkpoint`。

用 `free -h` 查看物理页分配器管理的内存。总量扣除了固件和引导保留区，可用量按空闲页计算。当前没有交换区和可回收缓存。用 `df -h /` 查看根卷，`df -a` 还会列出虚拟文件系统。APFS 的可用量扣除了另一代 checkpoint 所需空间，因此总量减去已用量会大于可用量。文件数据包含待提交的修改，元数据暂按最近一次提交计算。`df -i` 按每个可用块一个 inode 估算剩余数量。

Linux 默认使用 KVM 和 QEMU 用户态网络。普通用户可以运行以下命令，复用已经生成的镜像。

```sh
cargo krun --release --reuse-disk
cargo krun --release --reuse-disk --tcg
cargo krun --release --reuse-disk --forward 18080:8080
```

第三条命令把宿主机的 `127.0.0.1:18080` 转发到虚拟机的 `192.168.179.233:8080`。如果需要使用预先配置并授权的 `tap0`，显式加 `--tap`。完全关闭网络用 `--no-net`。调试时用 `cargo kdebug --reuse-disk`，根据终端提示连接 GDB。

终端通过 COM1 交互，内核日志写入工作目录的 `kernel.log`，QEMU 设备诊断写入 `qemu.log`。未配置 TPM 时，OVMF 在引导程序运行之前可能会探测 `0xFED40000` 附近的地址。QEMU 启动错误仍会在终端显示。在宿主机运行 `tail -f test/kernel.log` 可以跟踪日志。在虚拟机里用 `stty size` 查看行列数。Ctrl+A/E 跳到行首或行尾，Ctrl+U 清行，Ctrl+W 删词，Ctrl+L 清屏。Ctrl+C 中断前台任务，Ctrl+Z 暂停，`jobs`、`bg`、`fg` 管理任务，空行按 Ctrl+D 发送 EOF。

使用 `cargo xtask --help` 查看所有任务。退出 QEMU 时先按 **Ctrl+]**，松开后按 **x**。切换到 QEMU 监视器用 Ctrl+] 再按 c。
