use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, Ipv4Address,
};

/// smoltcp 0.9 rate-limits discovery across the whole interface for one
/// second. On QEMU user networking a cold DNS lookup would therefore block
/// discovery of the gateway immediately afterwards (and vice versa).
/// Reuse a broadcast request *after* transmission to query the other peer.
/// Both MAC addresses are learned from actual replies by smoltcp.
pub(crate) fn companion_request<'a>(
    sent: &'a mut [u8],
    gateway: Ipv4Address,
    resolver: Option<&str>,
) -> Option<&'a [u8]> {
    let resolver = resolver.filter(|s| !s.is_empty())?;
    let mut frame = EthernetFrame::new_checked(&mut *sent).ok()?;
    if frame.ethertype() != EthernetProtocol::Arp || !frame.dst_addr().is_broadcast() {
        return None;
    }
    let mut arp = ArpPacket::new_checked(frame.payload_mut()).ok()?;
    let ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        target_protocol_addr: target,
        ..
    } = ArpRepr::parse(&arp).ok()?
    else {
        return None;
    };
    let dns = resolver.parse::<Ipv4Address>().ok()?;
    let other = if target == dns {
        gateway
    } else if target == gateway {
        dns
    } else {
        return None;
    };
    if other == target || !other.is_unicast() {
        return None;
    }
    arp.set_target_protocol_addr(other.as_bytes());
    Some(sent)
}
