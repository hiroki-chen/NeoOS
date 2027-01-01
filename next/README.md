# NeXT · NeoOS 的 Rust 内核扩展

`neoos-next` 是一个无外部依赖的 `no_std` 库。x86-64 内核可在运行时加载单独构建的 `.next` 文件。内核只需预先包含加载器，以后增加驱动时无需重新链接内核。

**只加载你信任的代码。** 扩展和内核拥有相同的权限。格式校验无法保证代码安全。v1 没有签名验证、沙箱或热卸载功能。扩展一旦启动成功，会保留至关机，更新已加载的同名驱动需要重启。建议先在一次性虚拟机中测试。

## 构建和验收

从 NeoOS 仓库根目录运行，使用仓库的 Rust 工具链、GNU Make 和 `llvm-tools-preview` 提供的 `rust-objcopy`。

```sh
make -C next
make -C next check
```

第一条命令将 `nextctl`、`echo.next` 和 `boot_time.next` 写到 `next/build/`。第二条命令执行 Rust 单元测试，构建 Release 内核到 `next/build/esp/efi/boot/`，再启动临时虚拟机。测试会检查加载权限、错误回滚、设备名冲突、分段读取和跨进程读写。日志在 `next/build/ktest-{console,kernel}.log`。

在 Linux 宿主机上，测试需要 `test/busybox`、`mkapfs`、QEMU 和 KVM。直接在 NeoOS 内开发时，测试使用已有的 [ktest 中继](../tools/ktest.py) 和来宾的 `/busybox`。测试使用独立的临时磁盘，保留日常启动用的 `test/esp`。

## 在 NeoOS 中加载

先启动包含 NeXT 的内核，确认存在 `/proc/next`。在来宾内构建，或将构建产物复制进来。在文件所在目录执行以下命令。

```sh
sudo ./nextctl load boot_time.next
sudo ./nextctl load echo.next
./nextctl list
sudo cat /dev/next_echo
echo 'hello NeoOS' | sudo tee /dev/next_echo
sudo cat /dev/next_echo
```

第一次读取会看到 `Hello from Rust NeXT!`，第二次会看到 `hello NeoOS`。示例设备保存最后一次写入的数据，最多 512 字节。每次打开都有独立的读偏移量。`nextctl list` 读取 `/proc/next`，每行依次给出名称、类型、ABI 版本和文件字节数。只初始化的 `boot_time` 会记录加载时刻，不创建设备节点。

## 编写独立的 Rust 驱动

新建一个 Cargo 二进制项目，例如 `cargo new --bin clockdev`。在其 `Cargo.toml` 的依赖表中加入 SDK，路径指向本机的 NeoOS 仓库。

```toml
[dependencies]
neoos-next = { path = "/home/neo/NeoOS/next" }
```

把下面的代码保存为 `src/main.rs`。这个只读设备每次读取时采样单调时钟，返回小端序的纳秒值。可用 `sudo od -An -tu8 /dev/clockdev` 读取。

```rust
#![no_std]
#![no_main]

use neoos_next::{character_device, CharDevice, Extension, Host, Result};

struct Clock(Host);

impl Extension for Clock {
    fn start(host: Host) -> Result<Self> {
        Ok(Self(host))
    }
}

impl CharDevice for Clock {
    fn read(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        let bytes = self.0.monotonic_ns().to_le_bytes();
        let data = bytes.get(offset as usize..).unwrap_or_default();
        let n = data.len().min(dst.len());
        dst[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
}

character_device!("clockdev", Clock);
```

在独立项目根目录执行，按需调整 SDK 路径。`BIN` 对应 Cargo 二进制目标名。

```sh
SDK=/home/neo/NeoOS/next
make -C "$SDK" driver MANIFEST="$PWD/Cargo.toml" BIN=clockdev
```

结果是 `$SDK/build/clockdev.next`。构建规则使用 `x86_64-unknown-none`、位置无关代码和 [next.ld](next.ld)。交给内核加载的是 `.next` 文件。中间 ELF 仅供构建时使用。

## 接口与生命周期

- [`Extension::start`](src/lib.rs) 接收 `Host`，返回一个实现了 `Send + 'static` 的状态对象。初始化失败时返回 `Err(Error::Invalid)` 等错误，内核回收映射并保留设备名供后续使用。扩展自行产生的外部副作用需要自己清理。
- 只需要初始化时，用 [`extension!("name", Type)`](examples/boot_time.rs)。要发布字符设备，再实现 `CharDevice` 并使用 [`character_device!("name", Type)`](examples/echo.rs)。两种宏都生成元数据、入口、ABI 转换和 panic 处理器。每个文件只能有一个声明。
- 读写回调同步执行。同一扩展的调用串行化，传入 `&mut self`、偏移量和内核缓冲区。返回实际处理的字节数，读取返回零表示 EOF。未实现的读写操作默认返回 `Error::Unsupported`。回调不能阻塞、重入或 panic。panic 会触发 CPU 异常，可能导致系统崩溃。
- v1 支持初始化和同步字符设备。当前 `Host` 仅提供 `monotonic_ns()`。总线枚举、硬件中断、DMA、异步等待和块设备接口尚未开放。

## v1 限制

| 项目 | 约束 |
| --- | --- |
| 加载 | 初始用户命名空间的有效 `CAP_SYS_MODULE`，`finit_module(fd, "", 0)` |
| 设备 | 每个驱动一个 `/dev/<name>`，root 所有，权限 `0600` |
| 名称 | 1 到 31 个 ASCII 字符，首字符为字母或数字，其余可额外使用 `_`、`-`、`.` |
| 容量 | 最多 32 个扩展，每个文件最多 64 KiB |
| 状态 | 最多 4096 字节，对齐不超过 8 字节，不能使用可写全局变量或 TLS |
| I/O | 每次回调最多 4096 字节，可以短读写 |

[共享 ABI](src/abi.rs) 使用 64 字节小端文件头和版本化的 `repr(C)` 请求。内核和扩展之间不传递 Rust trait 对象。加载器只接受目标位于映像内部且无需外部符号的 `R_X86_64_RELATIVE` 重定位。内核先在私有副本中应用重定位，再将代码与只读数据映射到仅限内核访问的可执行页。可变状态单独分配。
