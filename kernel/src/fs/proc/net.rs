//! Network counters in /sys/class/net, backed by the same drivers as /proc/net/dev.
use super::{current, Arc, Content, Entry, Ordering, ProcInode, INODE_COUNT, PROC_FS};
use crate::drivers::network::NetworkDriver;
use alloc::{format, string::String};
use spin::Once;

static INTERFACES: Once<Arc<ProcInode>> = Once::new();

// Lookup and readdir can already hold the caller's process lock. Use the
// procfs identity updated on unshare instead of acquiring that lock again.
pub(super) fn isolated() -> bool {
    let Ok(thread) = current() else { return true };
    let entries = PROC_FS.mount_point.children.read();
    entries
        .values()
        .find_map(|entry| {
            let Entry::Node(node) = entry else {
                return None;
            };
            let task = node
                .as_any_ref()
                .downcast_ref::<ProcInode>()?
                .task
                .as_ref()?;
            task.is_self(&thread.parent).then(|| task.private_network())
        })
        .unwrap_or(true)
}

// Called after open has dropped the process lock. In particular, a private
// loopback has its own link state and counters, even though its name is "lo".
fn value(name: &str, field: &str) -> String {
    let Ok(thread) = current() else {
        return String::new();
    };
    let ns = thread.parent.lock().creds.net_ns.clone();
    let Some(dev) = ns.devices().into_iter().find(|d| d.name() == name) else {
        return String::new();
    };
    if field == "operstate" {
        return if dev.link_up() { "up\n" } else { "down\n" }.into();
    }
    let s = dev.statistics();
    let n = match field {
        "rx_bytes" => s.rx_bytes,
        "rx_packets" => s.rx_packets,
        "rx_errors" => s.rx_errors,
        "rx_dropped" => s.rx_dropped,
        "tx_bytes" => s.tx_bytes,
        "tx_packets" => s.tx_packets,
        "tx_dropped" => s.tx_dropped,
        _ => return String::new(),
    };
    format!("{n}\n")
}

pub(super) fn populate(root: &Arc<ProcInode>) {
    let class = root.child("class", None);
    let net = ProcInode::with_id(
        Some(&class),
        Content::NetDevices,
        INODE_COUNT.fetch_add(1, Ordering::Relaxed),
        None,
    );
    INTERFACES.call_once(|| net.clone());
    for dev in crate::drivers::NETWORK_DRIVERS.read().iter() {
        add(&net, &**dev);
    }
    class
        .children
        .write()
        .insert("net".into(), Entry::Node(net));
}

/// Show an interface that did not exist at boot.
#[cfg(feature = "apple")]
pub(crate) fn add_interface(dev: &dyn NetworkDriver) {
    // Without the directory, populate() will find the interface.
    if let Some(net) = INTERFACES.get() {
        add(net, dev);
    }
}

fn add(net: &Arc<ProcInode>, dev: &dyn NetworkDriver) {
    let interface = net.child(dev.name(), None);
    interface.child("mtu", Some(format!("{}\n", dev.mtu())));
    let name = String::from(dev.name());
    interface.generated_file("operstate", move || value(&name, "operstate"));
    let stats = interface.child("statistics", None);
    for field in [
        "rx_bytes",
        "rx_packets",
        "rx_errors",
        "rx_dropped",
        "tx_bytes",
        "tx_packets",
        "tx_dropped",
    ] {
        let name = String::from(dev.name());
        stats.generated_file(field, move || value(&name, field));
    }
}
