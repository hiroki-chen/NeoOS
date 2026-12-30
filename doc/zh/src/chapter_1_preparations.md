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

默认 APFS 镜像在末尾预留 1 GiB 存放重做日志。旧版 Linux xtask 镜像如果带有 `NEOTAR01` 启动归档且归档后恰好预留 1 GiB，也能直接复用。升级前建议在 QEMU 停止后备份当前 `disk.img`，旧版双区布局会在下一次成功提交原生检查点时自动迁移。旧内核无法继续写入新布局的检查点。

在虚拟机里执行 `echo hello > /note` 和 `sync`，退出后用原命令再次启动，运行 `cat /note` 就能验证。普通写入和元数据修改合并到同一日志批次。按扇区补齐后达到 1 MiB 时，内核下发整批正文，等 DMA 完成后就能释放内存副本。此时当前挂载可以读回数据，重启后只能看到已发布的日志。多个批次可以共用一次提交。内核约每 250 毫秒尝试刷盘，文件系统忙时会重试。关闭文件后仍可能有尚未落盘的数据，突然断电会丢失未提交的修改。需要立即持久化时使用 `fsync`、`fdatasync`、`O_SYNC` 或 `O_DSYNC`。内核先刷盘整批记录，再写入并刷盘带校验和的日志头。

普通写入在加锁前按页复制用户数据，并计算完整扇区的 IEEE CRC-32。支持 PCLMULQDQ 的 CPU 在完成 SSE 初始化后启用加速，每次最多处理一页。标量回退路径可复用页内相邻相同扇区的计算结果。分配日志位置后再合并记录头、尾部和填充的校验结果。重放时仍按原格式校验整条记录。

驱动把记录头、正文和补零直接拼入 AHCI 的 DMA 缓冲区。如果控制器和磁盘都支持至少两个 NCQ 槽，且有两块 DMA 缓冲区，驱动会将至少 128 KiB 的传输分配给两个槽。每个槽有自己的命令表和缓冲区。两个槽的 PxCI 和 PxSACT 位全部清除且无错误后，才能复用缓冲区或刷盘。小请求沿用 DMA EXT。构建时设置 `NEOOS_AHCI_NCQ=0` 可强制使用单命令路径。启动日志中的 `NCQ depth` 显示实际启用的队列深度。

需要统计日志写入时，在原有构建或启动命令前加 `NEOOS_APFS_IO_STATS=1`，使用独立测试镜像和 info 日志级别。每轮计时结束后在虚拟机执行 `sync`，输出最近最多 128 条样本。出现 `APFS_IO_LOST` 时应缩短采样间隔。运行 `python3 tools/apfs/io_stats.py test/kernel.log` 可查看每次发布的批次数、写入记录数、CRC 耗时、两道屏障延迟以及 AHCI 状态轮询次数的 P50 和 P95。附加 `--csv` 可导出明细。批次数和写入进程数可能不同。正式测量墙钟耗时时关闭这个选项。

读取文件只在访问时间早于修改时间或距上次访问已满 24 小时时更新内存里的访问时间。通过 `touch` 或解压程序显式设置的时间会写入日志。新内核可以读取旧版记录，旧内核可能无法回放含访问时间的记录。

有待提交的修改时，`sync` 和正常关机会尝试写入原生 APFS checkpoint。日志达到 75% 后，下一次修改也会触发尝试。内核复用未修改的数据块，为有变化的部分分配新块。新数据和重建的元数据刷盘后，内核发布新的容器超级块，再次刷盘后才复用旧日志空间。旧检查点引用的块要到下一次分配时才能回收。宿主机上的 APFS 工具可以看到最近一次原生提交。回收日志不会缩小 QCOW2 文件。

原生写入支持布局兼容的 Linux `mkapfs` 单卷容器，块大小为 4 KiB，容量从 400 MiB 到 20 GiB。两块各含 7015 个块的区域交替保存元数据。文件共用同一个数据区，默认 400 MiB 容器约有 318 MiB 可存放文件，20 GiB 容器约有 19.92 GiB。启动归档和 1 GiB 日志另占盘上空间。单独扩大 QCOW2 文件会改变内核查找日志的位置，容器容量仍保持原值。稀疏文件按完整大小计算。已删除的文件仍被打开时，关闭后再次执行 `sync` 即可尝试回收。卷布局不兼容、文件名大小写折叠冲突或容量超限时，系统保留日志，写满会返回 `ENOSPC`。普通 APFS 镜像若没有预留区，修改仅保留在内存中。可在工作目录的 `kernel.log` 中查找 `NeoOS journal replayed` 和 `APFS checkpoint`。

用 `free -h` 查看物理页分配器管理的内存。总量扣除了固件和引导保留区，可用量按空闲页计算。当前没有交换区和可回收缓存。用 `df -h /` 查看根卷，`df -a` 还会列出虚拟文件系统。APFS 的可用量扣除了检查点环、元数据区和内部空间池。提交时还需为改写的数据保留写时复制所需的空闲块。文件数据包含待提交的修改，元数据暂按最近一次提交计算。`df -i` 按每个可用块一个 inode 估算剩余数量。

Linux 默认使用 KVM 和 QEMU 用户态网络。普通用户可以运行以下命令，复用已经生成的镜像。

```sh
cargo krun --release --reuse-disk
cargo krun --release --reuse-disk --tcg
cargo krun --release --reuse-disk --forward 18080:8080
```

第三条命令把宿主机的 `127.0.0.1:18080` 转发到虚拟机的 `192.168.179.233:8080`。如果需要使用预先配置并授权的 `tap0`，显式加 `--tap`。完全关闭网络用 `--no-net`。调试时用 `cargo kdebug --reuse-disk`，根据终端提示连接 GDB。

终端通过 COM1 交互，内核日志写入工作目录的 `kernel.log`，QEMU 设备诊断写入 `qemu.log`。未配置 TPM 时，OVMF 在引导程序运行之前可能会探测 `0xFED40000` 附近的地址。QEMU 启动错误仍会在终端显示。在宿主机运行 `tail -f test/kernel.log` 可以跟踪日志。在虚拟机里用 `stty size` 查看行列数。Ctrl+A/E 跳到行首或行尾，Ctrl+U 清行，Ctrl+W 删词，Ctrl+L 清屏。Ctrl+C 中断前台任务，Ctrl+Z 暂停，`jobs`、`bg`、`fg` 管理任务，空行按 Ctrl+D 发送 EOF。

使用 `cargo xtask --help` 查看所有任务。退出 QEMU 时先按 **Ctrl+]**，松开后按 **x**。切换到 QEMU 监视器用 Ctrl+] 再按 c。
