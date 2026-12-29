# 关于NeoOS的一个README
NeoOS是一个主要使用rust进行编写的操作系统，主要用于改写为操作系统实验。现在将对本系统进行一些简要的介绍。
## 快速构建

安装 Rustup 和 NASM 后，在仓库根目录执行以下命令。Rustup 会读取 `rust-toolchain.toml`。

```sh
cargo xtask --help
cargo kcheck
cargo kbuild
```

`cargo kbuild` 会把 UEFI 引导程序、内核和 `boot.cfg` 放入 `test/esp/efi/boot`。
`cargo x` 是 `cargo xtask` 的简写。安装依赖、制作镜像和调试的详细说明见[构建流程](#building-and-running)。
## 一些文档
### 参赛文档
[NeoOS-设计说明文档](NeoOS-初赛文档.pdf)
### NeoOS的文档
关于实验内容，我们准备了一些文档用于说明和参考。

执行以下命令
```shell
mdbook serve zh
```
之后浏览器打开输出的地址进行查看。

当然，在本仓库之中，我们已经提供了原始的md文件：

[中文实验辅助文档](https://gitlab.eduxiji.net/202310055111481/project1466467-176483/-/tree/main/doc/zh)

[英文实验辅助文档](https://gitlab.eduxiji.net/202310055111481/project1466467-176483/-/tree/main/doc/en)

可以分别进入对应的文件夹，然后使用 `mdbook` 进行实验文档查看。

## 仓库布局
![fig](picture/catalogue.png)

仓库中有如图所示的9个文件夹，较为关键的是boot、boot_header、kernel这三个文件夹。下面分别进行介绍。
### boot
![fig](picture/boot.png)

在boot文件夹中共有四个文件。其主要功能是通过UEFI启动内核，同时有一些UEFI启动器，并进行以下操作：
* 从磁盘读取内核镜像
* 读取物理内存信息，并构建页帧分配器
* 构建初步的页表
* 对内核各个section、内核栈、BIOS等物理地址进行映射
### boot header
![fig](picture/boot_header.png)

在boot header中有两个文件，主要定义了bootloader探测到的一些配置信息，之后将这些信息传递给内核。
![fig](picture/boot_header_source.png)

### kernel
kernel可以说是NeoOS的核心，下面对整个kernel进行简要分析。
#### 内核启动全流程
![fig](picture/kernel_start.png)

内核启动的大致流程
![fig](picture/kernel_mod.png)

以上代码定义于kernel/src/arch/x86_64/boot/mod.rs，其中的每一步都以函数调用的形式完成。下面进行关键步骤的分析。

* 堆初始化 init_heap()
![fig](picture/init_heap.png)   
 
该段代码定义于kernel/src/memory.rs。通过指定了一块bss区域作为初始堆的起始地址，该区域通过ld脚本实现，该脚本制定了bss所在的虚拟地址。由于在bootloader阶段已经把bss区域映射到了虚拟地址，所以可以进行直接访问。
* 物理内存初始化 init_mm()
![fig](picture/init_mm.png)

该段代码定义于kernel/src/arch_x86_64/mm/paging.rs。将bootloader读取到的物理内存信息进行存储，之后将这些信息传递给物理页帧分配器用于给之后的内存分配做准备。
* 终端初始化 init_interrupt_all()
![fig](picture/init_interrupt_all.png)

该段代码定义于kernel/src/arch_x86_64/intrrupt/mod.rs。<br>
1)disable_and_store：暂时关闭中断。<br>
2)init_gdt：初始化全局描述符表。<br>
3)init_idt：初始化中断向量表。<br>
4)init_syscall：初始化syscall相关寄存器用以快速syscall。<br>
5)restore：启动中断。<br>
6)中断涉及权限切换，需要用汇编手动实现，相关代码在同目录下的.S中。
* CPU初始化 init_cpu()
![fig](picture/init_cpu.png)

该段代码定义于kernel/src/arch_x86_64/cpu.rs。<br>
1)init_apic：启动Advanced Programmable Interrupt Handler 用于初始化各个核心的中断处理器。APIC的具体功能和实现请查询wiki<br>
2)enable_float_processing_unit：启动浮点单元，启动后可以计算浮点数。
* PCI总线初始化 init_pci()
![fig](picture/pci_init.png)

该段代码定义于kernel/src/drivers/pci_bus.rs。PCI总线上链接了网卡、SATA设备，主要功能是探测总线上的设备，之后初始化这些设备并分配MMIO、DMA等用于访问它们的内存区域。其中的init_device用于初始化，其中定义了硬盘和网卡初始化的相关函数。
* ACPI初始化 init_acpi()
![fig](picture/init_acpi.png)

该段代码定义于kernel/src/arch/x86_64/acpi.rs。ACPI是硬件启动后生成的一些硬件描述信息，与APIC应作区分。应当禁用其中包含的PIC信息（也就是APIC的前身），记录其中包含的IRQ的掩码。同时在此函数中初始化高精度时钟HEPT（qemu不支持），并初始化其他CPU核心。
* CPU其他核心启动
![fig](picture/CPU_start.png)

NeoOS是一个有多核心CPU操作系统。在多核心CPU模型下，默认启动的核心为Bootstrap Processor（BSP），其他核心为Application Processor（AP）。AP的启动时通过Inter-Processor Interrupt（ IPI）。具体实现步骤如下：<br>
1)发送一次INIT IPI，告知对应核心应当被唤醒<br>
2)发送一次STARTUP INIT，并等待执行，通过IPI给出的跳转指令进行跳转。其相关代码定义于kernel/src/arch/x86_64/boot/ap_trampoline.S<br>
3)其他核心进入初始化并启动成功<br>
![fig](picture/proc_CPU.png)

实模式->平坦模式->保护模式->设置64位GDT->进入kernel_start

## NeoOS内核组件说明
### 虚拟内存管理
![fig](picture/virtual.png)

* x86_64架构下的页表相关代码定义于
kernel/src/x86_64/mm/paging.rs
* 内核管理用户虚拟内存定义于kernel/memory.rs和kernel/src/mm/mod.rs,callback.rs
### APIC
![fig](picture/APIC.png)

相关代码定义于kernel/src/arch/x86_64/apic。其中，IOAPIC负责将IRQ和中断分发给对应核心；LAPIC是每个CPU核心所对应的APIC，Intel目前所采用的是x2APIC架构，在此之前则采用xAPIC架构。
### 同步原语
相关代码定义于kernel/src/sync。相关代码实现了如下机制：
* 基于自旋的互斥锁（mutex.rs），支持屏蔽中断和允许中断。
* 快速用户空间的互斥锁(futex.rs)。
* Raw Mutex。暂时未在NeoOS中使用，可用来实现类似条件变量的机制，之后将进制挂起到parking lot。
* Rust中实现同步以及所有权限的一些问题<br>
1)全局变量<br>
![fig](picture/global.png)

![fig](picture/global_right.png)

2)全局变量多线程共享所有权问题<br>
Rust Compiler不知何时应当drop，也无法保证安全<br>
解决方案：使用引用计数器并加上原子操作。通常使用arc+锁进行操作(arc也就是atomic reference couting)。<br>
也会使用lazy_static的方式初始化，以此可以减少rodata和bss段的大小.
### signal
相关代码定义于kernel/src/signal/mod.rs，用于实现和unix一样的信号处理机制。
### 进程/线程
相关代码定义于kernel/src/process。<br>
进程和线程大体上很相近，区别有：<br>
* 线程共享内存，但具有单独的寄存器
* 线程共享文件对象
* 线程有单独的信号处理机制
* 进程统一管理虚拟内存<br>
在该目录下，mod.rs是进程代码，thread.rs是线程代码，scheduler.rs实现了简单的先进先出的线程调度器。<br>
进程和线程的虚拟内存段的分配单位是arena，每段内存会有一个callback来辅助实现内存页的映射、换进换出、缺页中断处理等等。ELF文件映射通过kernel/src/elf.rs实现。
![fig](picture/process.png)

### 文件系统和虚拟文件系统
相关代码定义于kernel/src/fs。实现了以下功能：
* Apple Filesystem（只读，内存写）
* rCore Simple Filesystem（支持读写）
* /dev 设备虚拟文件系统（fs/devfs）
* /proc 进程相关文件系统，可用于获取内存映射等进程对应的元数据（fs/proc）<br>
文件对象为fs/file.rs，与unix一样做了抽象。文件系统的filesystem和Inode的抽象层使用trait设计。
![fig](picture/system_file.png)

### 网络栈
相关代码定义于kernel/src/net。实现了以下功能：
* TCP sochet
* UDP socket
* Raw socket<br>
网络的socket使用trait实现，底层实现采用了smoltcp第三方库，文档为：
```sh
https://docs.rs/smoltcp/latest/
smoltcp
```
![fig](picture/net.png)

硬件层自rcore的crate修改而来，代买实现位于：kernel/src/drivers/
isomorphic_drivers/net/ethernet/intel/e1000.rs
## 其他
### Rust自带文档
执行以下命令
```shell
cargo doc --no-deps --target-dir-doc
```
生成到doc文件夹，之后可以在浏览器打开Index.html进行查看。
### 有帮助的网站
![fig](picture/helpful_web.png)

一些常见问题可以进入此网站进行查询。
## 本项目同步开源地址
项目同时开源在[本项目的支持者的github](https://github.com/hiroki-chen/NeoOS)
## 一些项目运行截图
![fig](./screenshots/preview.png)
![fig](picture/mycshot1.png)
![fig](picture/mycshot2.png)
# A Simple Operating System Kernel for Educational Purposes

## Screenshots

![fig](./screenshots/preview.png)

Run `rustc --version` from the repository root. Rustup installs the nightly compiler and components pinned in `rust-toolchain.toml`. The loader uses `x86_64-unknown-uefi`. The kernel and Rust sample use the built-in `x86_64-unknown-none` target with precompiled `core` and `alloc`. Run `rustup override unset` in this directory if a previous setup script pinned an older compiler here. The host-side `xtask` package has its own workspace so setup and help can run before Cargo fetches kernel dependencies.

## Building and running

Run these commands from the repository root. Rustup and NASM are enough to build the loader and kernel on a host with a working native compiler and linker.

```sh
cargo xtask --help
cargo x setup --check      # report missing host tools without installing them
cargo x setup --dry-run    # preview apt/Homebrew and cargo install commands
cargo x setup              # install missing tools for the selected filesystem
cargo kcheck               # cargo xtask check
cargo kbuild               # cargo xtask build
cargo x samples            # C and Rust examples plus BusyBox
cargo krun --release       # create test/disk.img on first boot, reuse it thereafter
```

* `cargo kbuild --release` stages optimized binaries. Set `--work-dir PATH` to change the output directory from `test`.
* Use `BUSYBOX=/path/to/static-x86_64-busybox cargo x samples` for offline builds. Otherwise the first build downloads BusyBox from busybox.net. Set `MUSL_CC` or `MUSL_LIBC` for a custom Linux musl installation.
* `cargo krun` and `cargo kdebug` rebuild the kernel and reuse the QCOW2 disk in the work directory. Both create a disk if it is missing. Use `--reuse-disk` to fail if the disk is missing. `cargo x clean` retains disk images.
* **`cargo x image` replaces the selected disk and its guest changes.** To try new samples while keeping your current disk, boot with a new name such as `cargo krun --release --disk samples-v2.img`. Use the same name on subsequent boots. For SFS, use a separate disk such as `--fs sfs --disk sfs.img`.
* On Linux, install `apfsprogs` for `mkapfs` or `mkfs.apfs`. The default image stores a ustar boot archive after the empty APFS container. NeoOS imports it until the first successful native checkpoint. Set `NEOOS_APFS_MOUNT=1` to use a writable host APFS driver and `sudo mount` to populate the base volume. `disk.img.backup` contains only the initial raw image. Back up the QCOW2 file with QEMU stopped to preserve changes.
* Linux uses KVM with four virtual CPUs and QEMU user networking by default. Use `--tcg` for single-CPU software emulation, `--tap` for a preconfigured `tap0`, or `--no-net` to disable networking. With `--forward 18080:8080`, localhost port 18080 reaches guest TCP port 8080. See [TCP tests](doc/zh/tcp-review.md). Set `UEFI` to override the firmware. Add `--dry-run` to preview commands.
* The old `make kernel`, `make run`, `make sample_program`, `make hard_disk` and `python3 x.py` commands delegate to xtask. Existing `WORK_DIR`, `FILE_SYSTEM`, `DISK`, `DEBUG`, `MONITOR`, `BACKTRACE` and `OS_LOG_LEVEL` settings still apply.
* Run `cargo test --manifest-path xtask/Cargo.toml` to test the host tool itself.

## Build Rust Documentations

You can get the documentation via

```shell
cargo doc --target-dir=doc --no-deps
```

which outputs the doc to `./doc/doc` where you can check the documentation by the crate name. For example, you want to check `kernel`'s doc, you may open `./doc/doc/kernel/index.html`.

## UEFI and Bootloader

This kernel can boot itself by the UEFI provided by the `uefi-rs` crate. The UEFI support allows us to conveniently use some basic OS-like tools to do some pre-boot preparations. For example, we can use the simple filesystem to load the kernel image from the disk into the main memory. Also, note that the page table mapping in the UEFI environment is *identical*; that is, the physical address is its virtual address. The NeoOS kernel will remap its component and build a new page table for itself. Then it maps the old virtual address into the kernel range.

Eventually, the kernel flushes the `CR3` register by writing the new page table into it and then performs a jump into the kernel entry `_start` defined in `kernel/src/lib.rs`. The metadata (e.g., ACPI table, memory maps) will be stored in a bootheader and then passed to the kernel.

## Memory Management

Similar to Linux kernel, the NeoOS kernel uses the bit allocator (a.k.a., the buddy system allocator) to manage the kernel-level memory allocation, too. However, the heap allocator (beneath the buddy system allocator) is implemented by an external crate and is enabled as global allocator in `kernel/src/lib.rs` by `#[global_allocator]` configuration. The initial heap is a static mutable array (for the ease of use), so it is `unsafe`.

## Memory and filesystem counters

Use `free -h` to inspect memory managed by the physical frame allocator.
The total excludes firmware and boot reservations. `MemAvailable` counts
immediately free frames. Swap and reclaimable cache are currently zero.

Use `df -h /` for the root volume and `df -a` to include virtual filesystems.
On a default APFS image, available space is limited by the size of one
checkpoint region. The space reserved for the next copy explains the gap
between total, used and available. Pending writes count toward used space.
Metadata sizes reflect the latest checkpoint. APFS has no fixed inode table,
so `df -i` estimates remaining inodes at one per available block.

## Logging and Panic

QEMU uses COM1 for the interactive console and COM2 for kernel messages and
panic traces. Run `tail -f test/kernel.log` on the host, adapting the path
for `--work-dir`. On Unix, xtask also sends terminal size changes to the
guest. Run `stty size` in the guest to check the dimensions.

QEMU records device diagnostics in `qemu.log` in the same directory. OVMF
may probe the TPM at `0xFED40000` before the bootloader starts, even when
no TPM is configured. QEMU startup errors still go to the terminal.

Use Home, End, Delete or Ctrl+A/E to edit commands in ash. Ctrl+U clears
the line, Ctrl+W removes a word and Ctrl+L redraws the screen. Ctrl+C
interrupts the foreground job. Ctrl+Z suspends it. Use `jobs`, `bg` and
`fg` to manage suspended jobs. Ctrl+D on an empty line sends EOF.
Press **Ctrl+] then x** to exit QEMU or **Ctrl+] then c** for its monitor.

## Debugging with GDB

To start QEMU paused with a GDB server on the loopback interface, run

```sh
cargo kdebug --reuse-disk --log-level debug
```

In a second terminal, connect GDB to QEMU and load the kernel symbols.

```sh
gdb target/x86_64-unknown-none/debug/kernel -ex 'target remote :1234'
```

## Some TODOs

* ~~Implement keyboard drivers. (QEMU --> serial --> ? some sort of tty)~~
* Add support for graphic cards.
* Fix multi-core scheduling:
  * Strange page fault address (e.g., 0x0, 0x8).
  * No thread running.
  * Memory corrupted (e.g., B-Tree panics when visiting nodes). Perhaps due to lock problems.
* Implement more device drivers.
* Reduce memory consumption.
* Refactor the user-space thread management (perhaps using bumpalo-like memory management); the current implementation is mimicked after rCore's implementation.
* Fix memory permission check for syscalls.
* Fix segfault for dylib loading.

## Advanced Programmable Interrupt Controller (APIC)

Intel introduced APIC after Pentium P54C CPU to enable more advanced and customable interrupt configurations. APIC consists of two major components: IOAPIC that **dispatches** interrupts, and LAPIC (Local APIC) for each core to handle the interrupt. After the target CPU finishes processing, it sends EOI to the ISR.

The IOAPIC register can be accessed by the physical address 0xffc00000, and one can verify the default address via the ACPI table obtained by the bootloader. You may need to map the address to a virtual address first.

LAPIC, in fact, handles all interrupts including the interrupt issues by the current core, that from IOAPIC, and IPI (Inter-Processor Interrupt) from other LAPICs.

## Apple Filesystem Support for Linux

NeoOS reads APFS volumes with 4096-byte blocks. The default `apfs_write`
feature uses a 1 GiB redo log after the Linux xtask boot archive. It accepts
the current `NEOLOG01` label and older `NEOTAR01` images with a ustar
archive followed by exactly 1 GiB of space. Plain volumes without a
reservation keep changes in memory and report unsupported sync after edits.

NeoOS flushes each record before publishing a checksummed log header.
On the default Linux image, `sync`, `fsync` and `fdatasync` also commit a
native APFS checkpoint when there are pending changes. At 75% log usage
the next mutation attempts a checkpoint automatically. NeoOS writes a
complete copy of the files and trees to a separate region, flushes it,
publishes the new container superblock in the checkpoint ring, then
flushes it before reusing log space. The layout follows the
[Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf).
On restart, NeoOS loads the latest valid checkpoint and replays only
records for that transaction. Native APFS tools see the last checkpoint.
Log reuse does not shrink the QCOW2 file.

Native commits currently support the default 400 MiB Linux `mkapfs`
single-volume layout, starting from an empty volume or a previous NeoOS
checkpoint. The two alternating regions each hold about 159 MiB including
metadata. Sparse files count at full size. Oversized trees, unsupported
layouts and incompatible filename folding keep their changes in the log.
An unlinked file held open defers reclamation until a subsequent sync after
close. A full log returns `ENOSPC`. Check `kernel.log` for replay, commit
and deferral messages. Back up the stopped VM's QCOW2 disk before upgrading.
Older kernels cannot replay the new log format after a native commit.

Try `echo saved > /note` and `sync` in the guest, then exit QEMU and repeat
the same `cargo krun` command. Run `cat /note` to verify the saved data.

To mount APFS read-only, disable the default features and select
`multiprocessor,sfs,mount_apfs,raw_socket` along with the platform features.
Run the APFS data and B-tree tests on the host from the repository root.

```sh
cargo test --manifest-path tools/Cargo.toml -p apfs-tests
```

To include mount, replay and checkpoint fault tests on Linux, create a disposable raw
image with `mkapfs` from `apfsprogs`. The tests open the image read-only.

```sh
export NEOOS_APFS_IMAGE="$(mktemp)"
truncate -s 128M "$NEOOS_APFS_IMAGE"
mkapfs -L untitled "$NEOOS_APFS_IMAGE"
cargo test --manifest-path tools/Cargo.toml -p apfs-tests -- --include-ignored
cargo test --manifest-path tools/Cargo.toml -p apfs-tests --no-default-features -- --include-ignored
apfsck "$NEOOS_APFS_IMAGE"
```

## Running NeoOS on macOS

Install Rustup and Homebrew before running `cargo xtask setup`. It installs NASM,
QEMU and the musl cross compiler. Use `cargo krun` to build the image with
`hdiutil` and launch the emulator. Apple Silicon support is untested.
