# NeoOS TCP 卡死排查与回归测试

原始走查基于 `e88bc7a`。同一个“卡死”现象可以来自几条独立路径。下面列出当前修复和相应的检查方法。

| 原有问题 | 修改和验证 |
| --- | --- |
| [互斥锁](../../kernel/src/sync/mutex.rs)在比较交换失败后仍允许进入临界区，[恢复中断](../../kernel/src/arch/x86_64/interrupt/mod.rs)时无条件启用中断 | 只有成功获取锁才能构造 guard。解锁后按原来的标志恢复中断。宿主测试覆盖四个线程争用和两层嵌套关中断。 |
| [FIFO 调度器](../../kernel/src/process/scheduler.rs)重复加锁，三种状态判断都为真 | 在同一把队列锁内查找并移除可运行任务。轮询过程中收到的唤醒会保留。回归测试中一个任务自唤醒一次后睡眠，共轮询两次，另一个任务完成八轮等待。 |
| 进程派生和退出时重复加锁 | [fork](../../kernel/src/process/thread.rs)一次读取所需线程状态。[退出与等待](../../kernel/src/syscall/process.rs)避免同时按相反顺序锁父子进程。用 BusyBox 运行子命令检查能否返回 shell。 |
| [E1000](../../kernel/src/drivers/isomorphic_drivers/net/ethernet/intel/e1000.rs)合并连续帧，遇到全零数据时不推进队列 | 每次返回一帧。按硬件布局读取完成、帧尾和错误状态，回收空帧、错误帧和过长帧。测试覆盖两个连续帧、环回绕、跨描述符丢弃和发送队列满。 |
| [TCP](../../kernel/src/net/tcp.rs)持有套接字集合锁时再次轮询驱动，握手队首阻塞，关闭监听端口会 panic | 在调度循环中驱动网络，接收中断只确认设备状态。监听时预先建立 1 到 64 个槽，扫描全部槽并补充已关闭或已取出的槽。返回真实对端端口。重复描述符共享连接，最后一个引用释放时清理监听和端口。 |
| `connect`、`accept` 和读写忙等 | [系统调用](../../kernel/src/syscall/net.rs)等待前释放进程和网络锁。支持非阻塞、收发超时、零长度读取、半关闭及 EOF。主动握手默认最多等 30 秒，可通过 `SO_SNDTIMEO` 缩短。未配置接收超时的阻塞读取和接受连接可一直睡眠。 |
| [pollfd](../../kernel/src/sys/mod.rs)长度和事件匹配错误，忽略超时 | 按 x86-64 的 8 字节布局处理，按就绪描述符计数。负 fd 忽略，无效 fd 报 `POLLNVAL`。检查立即返回、有限等待和普通水平触发的 `epoll_wait`。 |
| 多核启动不稳定，KVM 上超时过快 | [引导器](../../boot/src/page_table.rs)为实模式启动代码保留低地址内存。各核在复制启动参数后再确认就绪。修正 [PIT 校准](../../kernel/src/arch/x86_64/pit.rs)，只用启动核累计时间。接入 `nanosleep`（0x23）和 `clock_nanosleep`。 |

## 在宿主机运行

在仓库根目录执行。测试引用内核实现，模拟中断标志和网卡 DMA 页，并使用 smoltcp 的内存回环设备建立两条连接。第一条连接关闭后，第二条应仍可接受、传输数据和接收 EOF。

```sh
cargo test --manifest-path tools/Cargo.toml -p net-tests
cargo test --manifest-path xtask/Cargo.toml
```

## 在 Linux 上用 QEMU 验证

已有包含最新测试的镜像时运行下面的命令。若需制作新镜像，可用 `--disk tcp-v2.img` 指定一个尚未使用的名字，并去掉 `--reuse-disk`。没有 KVM 时加 `--tcg`。

```sh
cargo krun --release --reuse-disk --forward 18080:8080
```

在 NeoOS 的 `/ #` 提示符下执行以下两行。测试使用 Linux 的用户态网络，假设 `192.168.179.250` 没有对端。

```sh
/busybox sleep 1
/bin/tcp
```

等串口显示 `TCP listening on 8080`，在 30 秒内从另一个宿主机终端发送四个字节。

```sh
printf ping | nc -w 3 127.0.0.1 18080
```

宿主机收到 `pong`，虚拟机显示 `TCP test PASSED` 并返回 shell。用 `Ctrl+]` 再按 `x` 退出。端口仅在宿主机回环地址上开放。可用 `--tap` 选择已有的 `tap0`，与 `--forward` 互斥。

本次验证覆盖 QEMU 模拟的 E1000e、单核和双核 TCG、四核 KVM。未覆盖物理网卡、长时间压力负载或完整的 Linux 边沿触发语义。定时等待以约 10 毫秒的调度时钟为粒度。
