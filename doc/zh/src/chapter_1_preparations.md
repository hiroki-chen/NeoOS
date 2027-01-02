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

Ubuntu 上使用 apt 安装系统包。也可以执行 `cargo x setup --fs sfs`，安装系统依赖。制作 SFS 镜像的工具在仓库的 `tools/mksfs` 目录中。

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

每次运行 `sudo` 最多可以输入三次密码。验证成功后，同一用户在当前终端内五分钟免密，期间执行命令不会延长有效期。`sudo -k` 可立即清除记录，`sudo -n whoami` 可检查能否免密执行。重新登录或另开 SSH 终端需要重新验证。

`sudo npkg update` 刷新全机共享的 Alpine 索引。`npkg index` 显示本地索引和包数量，普通用户可以运行 `npkg search sqlite`、`npkg deps sqlite` 和 `npkg check sqlite`。安装、卸载和升级分别使用 `sudo npkg install sqlite`、`sudo npkg remove sqlite` 和 `sudo npkg upgrade`。安装后可以直接运行 `sqlite3`。

从 npkg 0.2.3 起，安装开发包会自动把头文件和库链接到 `/usr/include` 和 `/usr/lib`，也会同步到已有的、由 root 管理的 GCC 9.5 sysroot。运行 `sudo npkg install sqlite-dev` 后，就可以用 `gcc main.c -lsqlite3 -o main` 编译使用 SQLite 的程序。升级 npkg 或后装 GCC 后，执行一次 `sudo npkg link` 即可为已安装的包补齐链接。该命令可离线使用，已有的同名文件会保留。

从 npkg 0.3.0 起，`sudo npkg --offline link --verbose` 按已安装软件包的文件清单补齐命令、模块和共享数据的软链接，并列出跳过的路径及原因。这样，使用绝对路径的脚本也能找到解释器，Node.js 能从 `/usr/share/icu` 读取 ICU 数据。安装、升级、卸载软件包时会自动刷新链接。已有的系统文件优先，卸载只清理 npkg 记录且目标未变的链接。

普通用户用 npm 全局安装命令时，如果向 `/usr/local/lib/node_modules` 写入时报 `EACCES`，可给单次安装加上 `--prefix "$HOME/.local"`，也可执行以下命令设置当前用户的默认安装目录。把第二行加入 `~/.zshrc` 后，新开的 Zsh 也能找到这些命令。

```sh
npm config set prefix "$HOME/.local" --location=user
export PATH="$HOME/.local/bin:$PATH"
```

**`cargo x image` 会替换目标镜像，清掉其中的修改。** 需要新版示例程序时，可以用 `cargo krun --release --disk samples-v2.img` 新建另一块磁盘。以后使用同一个工作目录和镜像名就能继续上次的工作。备份前请先退出 QEMU，再复制整个 QCOW2 文件。`disk.img.backup` 只包含初始内容。

默认 APFS 镜像在末尾预留 1 GiB 存放重做日志。旧版 Linux xtask 镜像如果带有 `NEOTAR01` 启动归档且归档后恰好预留 1 GiB，也能直接复用。升级前建议在 QEMU 停止后备份当前 `disk.img`，旧版双区布局会在下一次成功提交原生检查点时自动迁移。旧内核无法回放分段日志或写入新布局的检查点，升级后请避免降级。

在虚拟机里执行 `echo hello > /note` 和 `sync`，退出后用原命令再次启动，运行 `cat /note` 就能验证。每个卷最多缓存 8 MiB 的脏页，每页 4 KiB。写入时先预留日志空间，回写时再分配日志位置。重复修改同一页会合并，连续数据可以合并成最多 1 MiB 的记录。截断文件会释放被丢弃的脏页。删除最后一个文件名时，尚未回写的数据会取消预留，已打开的文件描述符仍能访问数据。临时文件若在回写前删除，日志只需记录元数据。缓存满时，内核会先腾出下一次写入所需的空间。原生 APFS 数据块到构建检查点时才分配。

文件回写和元数据修改合并到同一日志批次。按扇区补齐后达到 1 MiB 时，内核下发整批正文，等 DMA 完成后就能释放内存副本。此时当前挂载可以读回数据，重启后只能看到已发布的日志。多个批次可以共用一次提交。内核约每 250 毫秒尝试刷盘，文件系统忙时会重试。关闭文件后仍可能有尚未落盘的数据，突然断电会丢失未提交的修改。需要立即持久化时使用 `fsync`、`fdatasync`、`O_SYNC` 或 `O_DSYNC`。内核先刷盘整批记录，再写入并刷盘带校验和的日志头。

普通写入在加锁前复制用户数据，回写时对合并后的数据计算完整扇区的 IEEE CRC-32。支持 PCLMULQDQ 的 CPU 在完成 SSE 初始化后启用加速，每次最多处理一页。标量回退路径可复用页内相邻相同扇区的计算结果。分配日志位置后再合并记录头、尾部和填充的校验结果。重放时仍按原格式校验整条记录。

驱动把记录头、正文和补零直接拼入 AHCI 的 DMA 缓冲区。如果控制器和磁盘都支持至少两个 NCQ 槽，且有两块 DMA 缓冲区，驱动会将至少 128 KiB 的传输分配给两个槽。每个槽有自己的命令表和缓冲区。两个槽的 PxCI 和 PxSACT 位全部清除且无错误后，才能复用缓冲区或刷盘。小请求沿用 DMA EXT。构建时设置 `NEOOS_AHCI_NCQ=0` 可强制使用单命令路径。启动日志中的 `NCQ depth` 显示实际启用的队列深度。

需要统计日志写入时，在原有构建或启动命令前加 `NEOOS_APFS_IO_STATS=1`，使用独立测试镜像和 info 日志级别。每轮计时结束后在虚拟机执行 `sync`，输出最近最多 128 条样本。出现 `APFS_IO_LOST` 时应缩短采样间隔。运行 `python3 tools/apfs/io_stats.py test/kernel.log` 可查看每次发布的批次数、写入记录数、CRC 耗时、两道屏障延迟以及 AHCI 状态轮询次数的 P50 和 P95。附加 `--csv` 可导出明细。批次数和写入进程数可能不同。正式测量墙钟耗时时关闭这个选项。

读取文件只在访问时间早于修改时间或距上次访问已满 24 小时时更新内存里的访问时间。通过 `touch` 或解压程序显式设置的时间会写入日志。新内核可以读取旧版记录，旧内核可能无法回放含访问时间的记录。

有待提交的修改时，`sync` 和正常关机会尝试写入原生 APFS checkpoint。日志积累到 128 MiB、最早的待提交修改已满 5 秒，或有修改且已连续 1 秒没有写入时，内核会排队执行后台检查点。日志占用达到可用容量的 50% 时，新任务优先调度。达到 85% 或剩余不足 8 MiB 时，写入者可能等待回收。内核复用未修改的数据块和 B-tree 节点，构建期间允许并发写入。新数据和元数据刷盘后，内核发布容器超级块，再次刷盘后回收本次已提交的日志，保留并发写入产生的记录。旧检查点引用的块要到下一次分配时才能回收。宿主机上的 APFS 工具可以看到最近一次原生提交。回收日志不会缩小 QCOW2 文件。

挂载后第一次提交会完整扫描目录。后续小批量更新时，内核用反向索引查找发生变化的 inode 和它们的全部文件名，缩短暂停写入的时间。每个持久化文件名在索引中多占一份内存。恢复写入后，后台任务仍需遍历上一代目录树和物理区间引用树的记录，但可以直接借用旧记录的内容。

原生写入支持布局兼容的 Linux `mkapfs` 单卷容器，块大小为 4 KiB，容量从 400 MiB 到 100 GiB。小型元数据树共用两个各含 7015 个块的预留区，较大的树可在数据区分散分配节点。文件共用同一个数据区，默认 400 MiB 容器约有 318 MiB 可存放文件，100 GiB 容器约有 99.91 GiB。启动归档和 1 GiB 日志另占盘上空间。单独扩大 QCOW2 文件会改变内核查找日志的位置，容器容量仍保持原值。稀疏文件按完整大小计算。挂载后的首次提交会校验分配位图和区块信息，后续提交可以复用未变化的位图及区块信息块。删除仍在使用的文件后，已打开的描述符继续占用所需的数据块。回收日志前，内核只将仍在使用的日志片段复制到临时块。关闭最后一个描述符后会释放这些预留空间，临时空间不足时检查点可能推迟。卷布局不兼容、文件名大小写折叠冲突或容量超限时，系统保留日志，写满会返回 `ENOSPC`。普通 APFS 镜像若没有预留区，修改仅保留在内存中。可在工作目录的 `kernel.log` 中查找 `NeoOS journal replayed` 和 `APFS checkpoint`。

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
