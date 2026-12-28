#![expect(clippy::cast_possible_truncation)]
use bytes::BytesMut;
use std::{
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub const PACKET_CAPACITY: usize = 2048;
pub const UDP_TX_SLOTS: usize = 1024;
pub const TUN_TX_SLOTS: usize = 512;
pub const TUN_MTU: u16 = 1500;
const PACKET_POOL_RETAINED_MAX: usize = 1536;

pub const fn packet_pool_size() -> usize {
    UDP_TX_SLOTS + TUN_TX_SLOTS
}

pub struct PacketPool {
    free: Vec<BytesMut>,
    allocated: usize,
    capacity: usize,
    retained_limit: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PacketPoolSnapshot {
    pub capacity: usize,
    pub allocated: usize,
    pub retained: usize,
}

impl PacketPool {
    pub fn new(buffers: usize) -> Self {
        let capacity = buffers.max(1);
        let retained_limit = capacity.min(PACKET_POOL_RETAINED_MAX);
        Self {
            free: Vec::with_capacity(retained_limit),
            allocated: 0,
            capacity,
            retained_limit,
        }
    }

    pub fn try_acquire(&mut self) -> Option<PacketBuf> {
        let storage = if let Some(storage) = self.free.pop() {
            storage
        } else {
            if self.allocated >= self.capacity {
                return None;
            }
            self.allocated += 1;
            BytesMut::zeroed(PACKET_CAPACITY)
        };
        Some(PacketBuf { storage, len: 0 })
    }

    pub const fn snapshot(&self) -> PacketPoolSnapshot {
        PacketPoolSnapshot {
            capacity: self.capacity,
            allocated: self.allocated,
            retained: self.free.len(),
        }
    }

    pub fn recycle(&mut self, mut packet: PacketBuf) {
        let storage = mem::take(&mut packet.storage);
        if storage.len() != PACKET_CAPACITY {
            self.allocated = self.allocated.saturating_sub(1);
            return;
        }
        if self.free.len() < self.retained_limit {
            self.free.push(storage);
        } else {
            self.allocated = self.allocated.saturating_sub(1);
        }
    }
}

pub struct PacketBuf {
    storage: BytesMut,
    len: usize,
}

impl PacketBuf {
    pub const fn len(&self) -> usize {
        self.len
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.storage[..self.len]
    }

    pub fn storage_mut(&mut self) -> &mut [u8] {
        &mut self.storage[..]
    }

    pub const fn set_len(&mut self, len: usize) -> bool {
        if len > PACKET_CAPACITY {
            return false;
        }
        self.len = len;
        true
    }

    pub fn copy_from(&mut self, data: &[u8]) -> bool {
        if data.len() > PACKET_CAPACITY {
            return false;
        }
        self.storage[..data.len()].copy_from_slice(data);
        self.len = data.len();
        true
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.storage.as_mut_ptr()
    }
}

pub struct PacketBuffer {
    bytes: [u8; PACKET_CAPACITY],
    len: usize,
}

impl PacketBuffer {
    pub const fn new() -> Self {
        Self {
            bytes: [0; PACKET_CAPACITY],
            len: 0,
        }
    }

    #[expect(clippy::unused_self)]
    pub const fn capacity(&self) -> usize {
        PACKET_CAPACITY
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }

    pub const fn set_len(&mut self, len: usize) -> bool {
        if len > PACKET_CAPACITY {
            return false;
        }
        self.len = len;
        true
    }

    pub fn copy_from(&mut self, data: &[u8]) -> bool {
        if data.len() > PACKET_CAPACITY {
            return false;
        }
        self.bytes[..data.len()].copy_from_slice(data);
        self.len = data.len();
        true
    }

    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr()
    }
}

impl Default for PacketBuffer {
    fn default() -> Self {
        Self::new()
    }
}

pub const fn extract_dst_ipv4(packet: &[u8]) -> Option<[u8; 4]> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl {
        return None;
    }
    Some([packet[16], packet[17], packet[18], packet[19]])
}

pub const TUN_SUBNET_V6_PREFIX: [u8; 15] =
    [0xfd, 0x66, 0x00, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn extract_dst_ipv6_slot(packet: &[u8]) -> Option<usize> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let dst = &packet[24..40];
    if dst[..15] == TUN_SUBNET_V6_PREFIX {
        Some(dst[15] as usize)
    } else {
        None
    }
}

pub fn socket_addr_to_storage(
    address: SocketAddr,
    storage: &mut libc::sockaddr_storage,
) -> libc::socklen_t {
    unsafe {
        std::ptr::write_bytes(
            std::ptr::from_mut::<libc::sockaddr_storage>(storage).cast::<u8>(),
            0,
            size_of::<libc::sockaddr_storage>(),
        );
    }
    match address {
        SocketAddr::V4(address) => {
            let raw =
                std::ptr::from_mut::<libc::sockaddr_storage>(storage).cast::<libc::sockaddr_in>();
            unsafe {
                (*raw).sin_family = libc::AF_INET as libc::sa_family_t;
                (*raw).sin_port = address.port().to_be();
                (*raw).sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                };
            }
            size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(address) => {
            let raw =
                std::ptr::from_mut::<libc::sockaddr_storage>(storage).cast::<libc::sockaddr_in6>();
            unsafe {
                (*raw).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*raw).sin6_port = address.port().to_be();
                (*raw).sin6_flowinfo = address.flowinfo();
                (*raw).sin6_addr = libc::in6_addr {
                    s6_addr: address.ip().octets(),
                };
                (*raw).sin6_scope_id = address.scope_id();
            }
            size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

pub fn storage_to_socket_addr(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET if len as usize >= size_of::<libc::sockaddr_in>() => {
            let raw = unsafe {
                &*std::ptr::from_ref::<libc::sockaddr_storage>(storage).cast::<libc::sockaddr_in>()
            };
            let ip = Ipv4Addr::from(raw.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(raw.sin_port)))
        }
        libc::AF_INET6 if len as usize >= size_of::<libc::sockaddr_in6>() => {
            let raw = unsafe {
                &*std::ptr::from_ref::<libc::sockaddr_storage>(storage).cast::<libc::sockaddr_in6>()
            };
            let ip = Ipv6Addr::from(raw.sin6_addr.s6_addr);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                u16::from_be(raw.sin6_port),
                raw.sin6_flowinfo,
                raw.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_mtu_is_the_shared_safe_default() {
        assert_eq!(TUN_MTU, 1500);
        assert!(PACKET_CAPACITY >= TUN_MTU as usize);
    }

    #[test]
    fn packet_pool_is_bounded_and_recovers_buffers() {
        let mut pool = PacketPool::new(2);
        let first = pool.try_acquire().expect("first packet");
        let second = pool.try_acquire().expect("second packet");
        assert!(pool.try_acquire().is_none());
        assert_eq!(pool.snapshot().allocated, 2);
        pool.recycle(first);
        pool.recycle(second);
        let snapshot = pool.snapshot();
        assert_eq!(snapshot.capacity, 2);
        assert_eq!(snapshot.allocated, 2);
        assert_eq!(snapshot.retained, 2);
    }

    #[test]
    fn packet_pool_discards_excess_idle_storage() {
        let capacity = PACKET_POOL_RETAINED_MAX + 8;
        let mut pool = PacketPool::new(capacity);
        let packets = (0..capacity)
            .map(|_| pool.try_acquire().expect("packet pool capacity"))
            .collect::<Vec<_>>();
        for packet in packets {
            pool.recycle(packet);
        }
        let snapshot = pool.snapshot();
        assert_eq!(snapshot.retained, PACKET_POOL_RETAINED_MAX);
        assert_eq!(snapshot.allocated, PACKET_POOL_RETAINED_MAX);
    }

    #[test]
    fn ipv6_dst_slot_extraction() {
        let mut pkt = [0u8; 40];
        pkt[0] = 0x60;
        pkt[24..39].copy_from_slice(&TUN_SUBNET_V6_PREFIX);
        pkt[39] = 42;
        assert_eq!(extract_dst_ipv6_slot(&pkt), Some(42));

        pkt[39] = 2;
        assert_eq!(extract_dst_ipv6_slot(&pkt), Some(2));

        pkt[24] = 0xfe;
        assert_eq!(extract_dst_ipv6_slot(&pkt), None);

        pkt[0] = 0x45;
        assert_eq!(extract_dst_ipv6_slot(&pkt), None);
    }
}
