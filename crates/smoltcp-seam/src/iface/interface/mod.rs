// Heads up! Before working on this file you should read the parts
// of RFC 1122 that discuss Ethernet, ARP and IP for any IPv4 work
// and RFCs 8200 and 4861 for any IPv6 and NDISC work.

#[cfg(test)]
mod tests;

#[cfg(feature = "medium-ethernet")]
mod ethernet;
#[cfg(feature = "medium-ieee802154")]
mod ieee802154;

#[cfg(feature = "proto-ipv4")]
mod ipv4;
#[cfg(feature = "proto-ipv6")]
mod ipv6;
#[cfg(feature = "proto-sixlowpan")]
mod sixlowpan;

#[cfg(feature = "multicast")]
pub(crate) mod multicast;
#[cfg(feature = "socket-tcp")]
mod tcp;
#[cfg(any(feature = "socket-udp", feature = "socket-dns"))]
mod udp;

use super::packet::*;

use core::result::Result;
use heapless::Vec;

#[cfg(feature = "_proto-fragmentation")]
use super::fragmentation::FragKey;
#[cfg(feature = "_proto-fragmentation")]
use super::fragmentation::PacketAssemblerSet;
use super::fragmentation::{Fragmenter, FragmentsBuffer};

#[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
use super::neighbor::{Answer as NeighborAnswer, Cache as NeighborCache};
use super::socket_set::SocketSet;
use crate::config::IFACE_MAX_ADDR_COUNT;
#[cfg(feature = "proto-ipv6-slaac")]
use crate::config::IFACE_MAX_PREFIX_COUNT;
#[cfg(feature = "proto-sixlowpan")]
use crate::config::IFACE_MAX_SIXLOWPAN_ADDRESS_CONTEXT_COUNT;
use crate::iface::Routes;
#[cfg(feature = "proto-ipv6-slaac")]
use crate::iface::Slaac;
use crate::phy::PacketMeta;
use crate::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use crate::rand::Rand;
use crate::socket::*;
use crate::time::{Duration, Instant};

use crate::wire::*;

macro_rules! check {
    ($e:expr) => {
        match $e {
            Ok(x) => x,
            Err(_) => {
                // concat!/stringify! doesn't work with defmt macros
                #[cfg(not(feature = "defmt"))]
                net_trace!(concat!("iface: malformed ", stringify!($e)));
                #[cfg(feature = "defmt")]
                net_trace!("iface: malformed");
                return Default::default();
            }
        }
    };
}
use check;

/// Result returned by [`Interface::poll`].
///
/// This contains information on whether socket states might have changed.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PollResult {
    /// Socket state is guaranteed to not have changed.
    None,
    /// You should check the state of sockets again for received data or completion of operations.
    SocketStateChanged,
}

/// Result returned by [`Interface::poll_ingress_single`].
///
/// This contains information on whether a packet was processed or not,
/// and whether it might've affected socket states.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PollIngressSingleResult {
    /// No packet was processed. You don't need to call [`Interface::poll_ingress_single`]
    /// again, until more packets arrive.
    ///
    /// Socket state is guaranteed to not have changed.
    None,
    /// A packet was processed.
    ///
    /// There may be more packets in the device's RX queue, so you should call [`Interface::poll_ingress_single`] again.
    ///
    /// Socket state is guaranteed to not have changed.
    PacketProcessed,
    /// A packet was processed, which might have caused socket state to change.
    ///
    /// There may be more packets in the device's RX queue, so you should call [`Interface::poll_ingress_single`] again.
    ///
    /// You should check the state of sockets again for received data or completion of operations.
    SocketStateChanged,
}

const ACTIVE_SLOT_CACHE_CAP: usize = 16;

#[derive(Copy, Clone, PartialEq, Eq)]
struct EgressPassResult {
    poll_result: PollResult,
    exhausted: bool,
    active_count: usize,
    active_slots: [usize; ACTIVE_SLOT_CACHE_CAP],
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum SocketDispatchOutcome {
    None,
    Emitted,
    Exhausted,
    NeighborMissing,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum SingleBurstOutcome {
    Drained,
    Exhausted,
    Continue,
}

/// A  network interface.
///
/// The network interface logically owns a number of other data structures; to avoid
/// a dependency on heap allocation, it instead owns a `BorrowMut<[T]>`, which can be
/// a `&mut [T]`, or `Vec<T>` if a heap is available.
pub struct Interface {
    pub(crate) inner: InterfaceInner,
    fragments: FragmentsBuffer,
    fragmenter: Fragmenter,
    egress_rr_cursor: usize,
    #[cfg(test)]
    egress_pass_count: usize,
}

/// The device independent part of an Ethernet network interface.
///
/// Separating the device from the data required for processing and dispatching makes
/// it possible to borrow them independently. For example, the tx and rx tokens borrow
/// the `device` mutably until they're used, which makes it impossible to call other
/// methods on the `Interface` in this time (since its `device` field is borrowed
/// exclusively). However, it is still possible to call methods on its `inner` field.
pub struct InterfaceInner {
    caps: DeviceCapabilities,
    now: Instant,
    rand: Rand,

    #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
    neighbor_cache: NeighborCache,
    hardware_addr: HardwareAddress,
    #[cfg(feature = "medium-ieee802154")]
    sequence_no: u8,
    #[cfg(feature = "medium-ieee802154")]
    pan_id: Option<Ieee802154Pan>,
    #[cfg(feature = "proto-ipv4-fragmentation")]
    ipv4_id: u16,
    #[cfg(feature = "proto-sixlowpan")]
    sixlowpan_address_context:
        Vec<SixlowpanAddressContext, IFACE_MAX_SIXLOWPAN_ADDRESS_CONTEXT_COUNT>,
    #[cfg(feature = "proto-sixlowpan-fragmentation")]
    tag: u16,
    ip_addrs: Vec<IpCidr, IFACE_MAX_ADDR_COUNT>,
    any_ip: bool,
    #[cfg(feature = "proto-ipv6-slaac")]
    slaac_enabled: bool,
    #[cfg(feature = "proto-ipv6-slaac")]
    slaac: Slaac,
    #[cfg(feature = "proto-ipv6-slaac")]
    slaac_updated: Instant,
    routes: Routes,
    #[cfg(feature = "multicast")]
    multicast: multicast::State,
}

/// Configuration structure used for creating a network interface.
#[non_exhaustive]
pub struct Config {
    /// Random seed.
    ///
    /// It is strongly recommended that the random seed is different on each boot,
    /// to avoid problems with TCP port/sequence collisions.
    ///
    /// The seed doesn't have to be cryptographically secure.
    pub random_seed: u64,

    /// Set the Hardware address the interface will use.
    ///
    /// # Panics
    /// Creating the interface panics if the address is not unicast.
    pub hardware_addr: HardwareAddress,

    /// Set the IEEE802.15.4 PAN ID the interface will use.
    ///
    /// **NOTE**: we use the same PAN ID for destination and source.
    #[cfg(feature = "medium-ieee802154")]
    pub pan_id: Option<Ieee802154Pan>,

    /// Enable stateless address autoconfiguration on the interface.
    #[cfg(feature = "proto-ipv6")]
    pub slaac: bool,
}

impl Config {
    pub fn new(hardware_addr: HardwareAddress) -> Self {
        Config {
            random_seed: 0,
            hardware_addr,
            #[cfg(feature = "medium-ieee802154")]
            pan_id: None,
            #[cfg(feature = "proto-ipv6")]
            slaac: false,
        }
    }
}

impl Interface {
    /// Create a network interface using the previously provided configuration.
    ///
    /// # Panics
    /// This function panics if the [`Config::hardware_address`] does not match
    /// the medium of the device.
    pub fn new(config: Config, device: &mut (impl Device + ?Sized), now: Instant) -> Self {
        let caps = device.capabilities();
        assert_eq!(
            config.hardware_addr.medium(),
            caps.medium,
            "The hardware address does not match the medium of the interface."
        );

        let mut rand = Rand::new(config.random_seed);

        #[cfg(feature = "medium-ieee802154")]
        let mut sequence_no;
        #[cfg(feature = "medium-ieee802154")]
        loop {
            sequence_no = (rand.rand_u32() & 0xff) as u8;
            if sequence_no != 0 {
                break;
            }
        }

        #[cfg(feature = "proto-sixlowpan")]
        let mut tag;

        #[cfg(feature = "proto-sixlowpan")]
        loop {
            tag = rand.rand_u16();
            if tag != 0 {
                break;
            }
        }

        #[cfg(feature = "proto-ipv4")]
        let mut ipv4_id;

        #[cfg(feature = "proto-ipv4")]
        loop {
            ipv4_id = rand.rand_u16();
            if ipv4_id != 0 {
                break;
            }
        }

        Interface {
            fragments: FragmentsBuffer {
                #[cfg(feature = "proto-sixlowpan")]
                decompress_buf: [0u8; sixlowpan::MAX_DECOMPRESSED_LEN],

                #[cfg(feature = "_proto-fragmentation")]
                assembler: PacketAssemblerSet::new(),
                #[cfg(feature = "_proto-fragmentation")]
                reassembly_timeout: Duration::from_secs(60),
            },
            fragmenter: Fragmenter::new(),
            egress_rr_cursor: 0,
            #[cfg(test)]
            egress_pass_count: 0,
            inner: InterfaceInner {
                now,
                caps,
                hardware_addr: config.hardware_addr,
                ip_addrs: Vec::new(),
                any_ip: false,
                routes: Routes::new(),
                #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
                neighbor_cache: NeighborCache::new(),
                #[cfg(feature = "multicast")]
                multicast: multicast::State::new(),
                #[cfg(feature = "medium-ieee802154")]
                sequence_no,
                #[cfg(feature = "medium-ieee802154")]
                pan_id: config.pan_id,
                #[cfg(feature = "proto-sixlowpan-fragmentation")]
                tag,
                #[cfg(feature = "proto-ipv4-fragmentation")]
                ipv4_id,
                #[cfg(feature = "proto-sixlowpan")]
                sixlowpan_address_context: Vec::new(),
                #[cfg(feature = "proto-ipv6-slaac")]
                slaac_enabled: config.slaac,
                #[cfg(feature = "proto-ipv6-slaac")]
                slaac: Slaac::new(),
                #[cfg(feature = "proto-ipv6-slaac")]
                slaac_updated: Instant::from_millis(0),
                rand,
            },
        }
    }

    /// Get the socket context.
    ///
    /// The context is needed for some socket methods.
    pub fn context(&mut self) -> &mut InterfaceInner {
        &mut self.inner
    }

    /// Get the HardwareAddress address of the interface.
    ///
    /// # Panics
    /// This function panics if the medium is not Ethernet or Ieee802154.
    #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
    pub fn hardware_addr(&self) -> HardwareAddress {
        #[cfg(all(feature = "medium-ethernet", not(feature = "medium-ieee802154")))]
        assert!(self.inner.caps.medium == Medium::Ethernet);
        #[cfg(all(feature = "medium-ieee802154", not(feature = "medium-ethernet")))]
        assert!(self.inner.caps.medium == Medium::Ieee802154);

        #[cfg(all(feature = "medium-ieee802154", feature = "medium-ethernet"))]
        assert!(
            self.inner.caps.medium == Medium::Ethernet
                || self.inner.caps.medium == Medium::Ieee802154
        );

        self.inner.hardware_addr
    }

    /// Set the HardwareAddress address of the interface.
    ///
    /// # Panics
    /// This function panics if the address is not unicast, and if the medium is not Ethernet or
    /// Ieee802154.
    #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
    pub fn set_hardware_addr(&mut self, addr: HardwareAddress) {
        #[cfg(all(feature = "medium-ethernet", not(feature = "medium-ieee802154")))]
        assert!(self.inner.caps.medium == Medium::Ethernet);
        #[cfg(all(feature = "medium-ieee802154", not(feature = "medium-ethernet")))]
        assert!(self.inner.caps.medium == Medium::Ieee802154);

        #[cfg(all(feature = "medium-ieee802154", feature = "medium-ethernet"))]
        assert!(
            self.inner.caps.medium == Medium::Ethernet
                || self.inner.caps.medium == Medium::Ieee802154
        );

        InterfaceInner::check_hardware_addr(&addr);
        self.inner.hardware_addr = addr;
    }

    /// Get the IP addresses of the interface.
    pub fn ip_addrs(&self) -> &[IpCidr] {
        self.inner.ip_addrs.as_ref()
    }

    /// Get the first IPv4 address if present.
    #[cfg(feature = "proto-ipv4")]
    pub fn ipv4_addr(&self) -> Option<Ipv4Address> {
        self.inner.ipv4_addr()
    }

    /// Get the first IPv6 address if present.
    #[cfg(feature = "proto-ipv6")]
    pub fn ipv6_addr(&self) -> Option<Ipv6Address> {
        self.inner.ipv6_addr()
    }

    /// Get an address from the interface that could be used as source address.
    /// For IPv4, this function tries to find a registered IPv4 address in the same
    /// subnet as the destination, falling back to the first IPv4 address if none is
    /// found. For IPv6, the selection is based on RFC6724.
    pub fn get_source_address(&self, dst_addr: &IpAddress) -> Option<IpAddress> {
        self.inner.get_source_address(dst_addr)
    }

    /// Get an IPv4 source address based on a destination address. This function tries
    /// to find the first IPv4 address from the interface that is in the same subnet as
    /// the destination address. If no such address is found, the first IPv4 address
    /// from the interface is returned.
    #[cfg(feature = "proto-ipv4")]
    pub fn get_source_address_ipv4(&self, dst_addr: &Ipv4Address) -> Option<Ipv4Address> {
        self.inner.get_source_address_ipv4(dst_addr)
    }

    /// Get an address from the interface that could be used as source address. The selection is
    /// based on RFC6724.
    #[cfg(feature = "proto-ipv6")]
    pub fn get_source_address_ipv6(&self, dst_addr: &Ipv6Address) -> Ipv6Address {
        self.inner.get_source_address_ipv6(dst_addr)
    }

    /// Update the IP addresses of the interface.
    ///
    /// # Panics
    /// This function panics if any of the addresses are not unicast.
    pub fn update_ip_addrs<F: FnOnce(&mut Vec<IpCidr, IFACE_MAX_ADDR_COUNT>)>(&mut self, f: F) {
        f(&mut self.inner.ip_addrs);
        InterfaceInner::flush_neighbor_cache(&mut self.inner);
        InterfaceInner::check_ip_addrs(&self.inner.ip_addrs);

        #[cfg(all(
            feature = "proto-ipv6",
            feature = "multicast",
            feature = "medium-ethernet"
        ))]
        if self.inner.caps.medium == Medium::Ethernet {
            self.update_solicited_node_groups();
        }
    }

    /// Check whether the interface has the given IP address assigned.
    pub fn has_ip_addr<T: Into<IpAddress>>(&self, addr: T) -> bool {
        self.inner.has_ip_addr(addr)
    }

    pub fn routes(&self) -> &Routes {
        &self.inner.routes
    }

    pub fn routes_mut(&mut self) -> &mut Routes {
        &mut self.inner.routes
    }

    /// Enable or disable the AnyIP capability.
    ///
    /// AnyIP allowins packets to be received
    /// locally on IP addresses other than the interface's configured [ip_addrs].
    /// When AnyIP is enabled and a route prefix in [`routes`](Self::routes) specifies one of
    /// the interface's [`ip_addrs`](Self::ip_addrs) as its gateway, the interface will accept
    /// packets addressed to that prefix.
    pub fn set_any_ip(&mut self, any_ip: bool) {
        self.inner.any_ip = any_ip;
    }

    /// Get whether AnyIP is enabled.
    ///
    /// See [`set_any_ip`](Self::set_any_ip) for details on AnyIP
    pub fn any_ip(&self) -> bool {
        self.inner.any_ip
    }

    /// Get the packet reassembly timeout.
    #[cfg(feature = "_proto-fragmentation")]
    pub fn reassembly_timeout(&self) -> Duration {
        self.fragments.reassembly_timeout
    }

    /// Set the packet reassembly timeout.
    #[cfg(feature = "_proto-fragmentation")]
    pub fn set_reassembly_timeout(&mut self, timeout: Duration) {
        if timeout > Duration::from_secs(60) {
            net_debug!(
                "RFC 4944 specifies that the reassembly timeout MUST be set to a maximum of 60 seconds"
            );
        }
        self.fragments.reassembly_timeout = timeout;
    }

    /// Transmit packets queued in the sockets, and receive packets queued
    /// in the device.
    ///
    /// This function returns a value indicating whether the state of any socket
    /// might have changed.
    ///
    /// ## DoS warning
    ///
    /// This function processes all packets in the device's queue. This can
    /// be an unbounded amount of work if packets arrive faster than they're
    /// processed.
    ///
    /// If this is a concern for your application (i.e. your environment doesn't
    /// have preemptive scheduling, or `poll()` is called from a main loop where
    /// other important things are processed), you may use the lower-level methods
    /// [`poll_egress()`](Self::poll_egress), [`poll_maintenance()`](Self::poll_maintenance)
    /// and [`poll_ingress_single()`](Self::poll_ingress_single).
    /// This allows you to insert yields or process other events between processing
    /// individual ingress packets.
    pub fn poll(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
    ) -> PollResult {
        self.inner.now = timestamp;

        let mut res = PollResult::None;

        self.poll_maintenance(timestamp);

        // Process ingress while there's packets available.
        loop {
            match self.socket_ingress(device, sockets) {
                PollIngressSingleResult::None => break,
                PollIngressSingleResult::PacketProcessed => {}
                PollIngressSingleResult::SocketStateChanged => res = PollResult::SocketStateChanged,
            }
        }

        // Process egress. Stop immediately when the device reports TX
        // exhaustion so we never run a redundant full-table pass. Reuse the
        // stack-local neighbor cache across passes and drain active slots
        // directly without re-scanning idle sockets.
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
        let mut hw_cache: Option<(IpAddress, HardwareAddress)> = None;
        loop {
            #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
            let mut pass = self.poll_egress_inner(timestamp, device, sockets, &mut hw_cache);
            #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
            let mut pass = self.poll_egress_inner(timestamp, device, sockets);
            match pass.poll_result {
                PollResult::None => break,
                PollResult::SocketStateChanged => res = PollResult::SocketStateChanged,
            }
            if pass.exhausted {
                break;
            }
            if pass.active_count == 1 {
                #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
                let outcome = self.dispatch_single_socket_burst(
                    pass.active_slots[0],
                    device,
                    sockets,
                    &mut hw_cache,
                );
                #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
                let outcome =
                    self.dispatch_single_socket_burst(pass.active_slots[0], device, sockets);
                match outcome {
                    SingleBurstOutcome::Drained | SingleBurstOutcome::Exhausted => break,
                    SingleBurstOutcome::Continue => {}
                }
            } else if pass.active_count > 1 && pass.active_count <= ACTIVE_SLOT_CACHE_CAP {
                let active_len = pass.active_count;
                #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
                let outcome = self.dispatch_active_slots_burst(
                    &mut pass.active_slots[..active_len],
                    device,
                    sockets,
                    &mut hw_cache,
                );
                #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
                let outcome = self.dispatch_active_slots_burst(
                    &mut pass.active_slots[..active_len],
                    device,
                    sockets,
                );
                match outcome {
                    SingleBurstOutcome::Drained | SingleBurstOutcome::Exhausted => break,
                    SingleBurstOutcome::Continue => {}
                }
            }
        }

        res
    }

    /// Transmit packets queued in the sockets.
    ///
    /// This function returns a value indicating whether the state of any socket
    /// might have changed.
    ///
    /// This is guaranteed to always perform a bounded amount of work.
    pub fn poll_egress(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
    ) -> PollResult {
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
        let mut hw_cache: Option<(IpAddress, HardwareAddress)> = None;
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
        {
            self.poll_egress_inner(timestamp, device, sockets, &mut hw_cache)
                .poll_result
        }
        #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
        {
            self.poll_egress_inner(timestamp, device, sockets)
                .poll_result
        }
    }

    fn poll_egress_inner(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))] hw_cache: &mut Option<
            (IpAddress, HardwareAddress),
        >,
    ) -> EgressPassResult {
        self.inner.now = timestamp;

        match self.inner.caps.medium {
            #[cfg(feature = "medium-ieee802154")]
            Medium::Ieee802154 => {
                #[cfg(feature = "proto-sixlowpan-fragmentation")]
                self.sixlowpan_egress(device);
            }
            #[cfg(any(feature = "medium-ethernet", feature = "medium-ip"))]
            _ => {
                #[cfg(feature = "proto-ipv4-fragmentation")]
                self.ipv4_egress(device);
            }
        }

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled {
            self.ndisc_rs_egress(device);
        }

        #[cfg(feature = "multicast")]
        self.multicast_egress(device);

        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
        {
            self.socket_egress(device, sockets, hw_cache)
        }
        #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
        {
            self.socket_egress(device, sockets)
        }
    }

    /// Process one incoming packet queued in the device.
    ///
    /// Returns a value indicating:
    /// - whether a packet was processed, in which case you have to call this method again in case there's more packets queued.
    /// - whether the state of any socket might have changed.
    ///
    /// Since it processes at most one packet, this is guaranteed to always perform a bounded amount of work.
    pub fn poll_ingress_single(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
    ) -> PollIngressSingleResult {
        self.inner.now = timestamp;

        #[cfg(feature = "_proto-fragmentation")]
        self.fragments.assembler.remove_expired(timestamp);

        self.socket_ingress(device, sockets)
    }

    /// Maintain stateful processing on the device.
    ///
    /// This is guaranteed to always perform a bounded amount of work.
    pub fn poll_maintenance(&mut self, timestamp: Instant) {
        self.inner.now = timestamp;

        #[cfg(feature = "_proto-fragmentation")]
        self.fragments.assembler.remove_expired(timestamp);

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac.sync_required(timestamp) {
            self.sync_slaac_state(timestamp)
        }
    }

    /// Return a _soft deadline_ for calling [poll] the next time.
    /// The [Instant] returned is the time at which you should call [poll] next.
    /// It is harmless (but wastes energy) to call it before the [Instant], and
    /// potentially harmful (impacting quality of service) to call it after the
    /// [Instant]
    ///
    /// [poll]: #method.poll
    /// [Instant]: struct.Instant.html
    pub fn poll_at(&mut self, timestamp: Instant, sockets: &SocketSet<'_>) -> Option<Instant> {
        self.inner.now = timestamp;

        #[cfg(feature = "_proto-fragmentation")]
        if !self.fragmenter.is_empty() {
            return Some(Instant::from_millis(0));
        }

        #[allow(unused_mut)]
        let mut res = sockets
            .items()
            .filter_map(|item| {
                let socket_poll_at = item.socket.poll_at(&mut self.inner);
                match item.meta.poll_at(
                    socket_poll_at,
                    |ip_addr| self.inner.has_neighbor(&ip_addr),
                    timestamp,
                ) {
                    PollAt::Ingress => None,
                    PollAt::Time(instant) => Some(instant),
                    PollAt::Now => Some(Instant::from_millis(0)),
                }
            })
            .min();

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled {
            res = res.min(self.inner.slaac.poll_at(timestamp));
        }

        res
    }

    /// Return an _advisory wait time_ for calling [poll] the next time.
    /// The [Duration] returned is the time left to wait before calling [poll] next.
    /// It is harmless (but wastes energy) to call it before the [Duration] has passed,
    /// and potentially harmful (impacting quality of service) to call it after the
    /// [Duration] has passed.
    ///
    /// [poll]: #method.poll
    /// [Duration]: struct.Duration.html
    pub fn poll_delay(&mut self, timestamp: Instant, sockets: &SocketSet<'_>) -> Option<Duration> {
        match self.poll_at(timestamp, sockets) {
            Some(poll_at) if timestamp < poll_at => Some(poll_at - timestamp),
            Some(_) => Some(Duration::from_millis(0)),
            _ => None,
        }
    }

    fn socket_ingress(
        &mut self,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
    ) -> PollIngressSingleResult {
        let Some((rx_token, tx_token)) = device.receive(self.inner.now) else {
            return PollIngressSingleResult::None;
        };

        let rx_meta = rx_token.meta();
        rx_token.consume(|frame| {
            if frame.is_empty() {
                return PollIngressSingleResult::PacketProcessed;
            }

            match self.inner.caps.medium {
                #[cfg(feature = "medium-ethernet")]
                Medium::Ethernet => {
                    if let Some(packet) =
                        self.inner
                            .process_ethernet(sockets, rx_meta, frame, &mut self.fragments)
                        && let Err(err) =
                            self.inner.dispatch(tx_token, packet, &mut self.fragmenter)
                    {
                        net_debug!("Failed to send response: {:?}", err);
                    }
                }
                #[cfg(feature = "medium-ip")]
                Medium::Ip => {
                    if let Some(packet) =
                        self.inner
                            .process_ip(sockets, rx_meta, frame, &mut self.fragments)
                        && let Err(err) = self.inner.dispatch_ip(
                            tx_token,
                            PacketMeta::default(),
                            packet,
                            &mut self.fragmenter,
                        )
                    {
                        net_debug!("Failed to send response: {:?}", err);
                    }
                }
                #[cfg(feature = "medium-ieee802154")]
                Medium::Ieee802154 => {
                    if let Some(packet) =
                        self.inner
                            .process_ieee802154(sockets, rx_meta, frame, &mut self.fragments)
                        && let Err(err) = self.inner.dispatch_ip(
                            tx_token,
                            PacketMeta::default(),
                            packet,
                            &mut self.fragmenter,
                        )
                    {
                        net_debug!("Failed to send response: {:?}", err);
                    }
                }
            }

            // TODO: Propagate the PollIngressSingleResult from deeper.
            // There's many received packets that we process but can't cause sockets
            // to change state. For example IP fragments, multicast stuff, ICMP pings
            // if they dont't match any raw socket...
            // We should return `PacketProcessed` for these to save the user from
            // doing useless socket polls.
            PollIngressSingleResult::SocketStateChanged
        })
    }

    fn dispatch_socket_item(
        &mut self,
        device: &mut (impl Device + ?Sized),
        item: &mut super::socket_set::Item<'_>,
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
        hw_cache: &mut Option<(IpAddress, HardwareAddress)>,
    ) -> SocketDispatchOutcome {
        enum EgressError {
            Exhausted,
            Dispatch,
        }

        if !item
            .meta
            .egress_permitted(self.inner.now, |ip_addr| self.inner.has_neighbor(&ip_addr))
        {
            return SocketDispatchOutcome::None;
        }

        let mut neighbor_addr = None;
        let mut emitted = false;
        let mut respond = |inner: &mut InterfaceInner, meta: PacketMeta, response: Packet| {
            neighbor_addr = Some(response.ip_repr().dst_addr());
            let t = device.transmit(inner.now).ok_or_else(|| {
                net_debug!("failed to transmit IP: device exhausted");
                EgressError::Exhausted
            })?;

            #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
            let dispatch_res = inner.dispatch_ip_cached(
                t,
                meta,
                response,
                &mut self.fragmenter,
                Some(hw_cache),
            );
            #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
            let dispatch_res = inner.dispatch_ip(t, meta, response, &mut self.fragmenter);

            dispatch_res.map_err(|_| EgressError::Dispatch)?;

            emitted = true;
            Ok(())
        };

        let result = match &mut item.socket {
            #[cfg(feature = "socket-raw")]
            Socket::Raw(socket) => socket.dispatch(&mut self.inner, |inner, (ip, raw)| {
                respond(
                    inner,
                    PacketMeta::default(),
                    Packet::new(ip, IpPayload::Raw(raw)),
                )
            }),
            #[cfg(feature = "socket-icmp")]
            Socket::Icmp(socket) => {
                socket.dispatch(&mut self.inner, |inner, response| match response {
                    #[cfg(feature = "proto-ipv4")]
                    (IpRepr::Ipv4(ipv4_repr), IcmpRepr::Ipv4(icmpv4_repr)) => respond(
                        inner,
                        PacketMeta::default(),
                        Packet::new_ipv4(ipv4_repr, IpPayload::Icmpv4(icmpv4_repr)),
                    ),
                    #[cfg(feature = "proto-ipv6")]
                    (IpRepr::Ipv6(ipv6_repr), IcmpRepr::Ipv6(icmpv6_repr)) => respond(
                        inner,
                        PacketMeta::default(),
                        Packet::new_ipv6(ipv6_repr, IpPayload::Icmpv6(icmpv6_repr)),
                    ),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                })
            }
            #[cfg(feature = "socket-udp")]
            Socket::Udp(socket) => {
                socket.dispatch(&mut self.inner, |inner, meta, (ip, udp, payload)| {
                    respond(inner, meta, Packet::new(ip, IpPayload::Udp(udp, payload)))
                })
            }
            #[cfg(feature = "socket-tcp")]
            Socket::Tcp(socket) => socket.dispatch(&mut self.inner, |inner, (ip, tcp)| {
                respond(
                    inner,
                    PacketMeta::default(),
                    Packet::new(ip, IpPayload::Tcp(tcp)),
                )
            }),
            #[cfg(feature = "socket-dhcpv4")]
            Socket::Dhcpv4(socket) => socket.dispatch(&mut self.inner, |inner, (ip, udp, dhcp)| {
                respond(
                    inner,
                    PacketMeta::default(),
                    Packet::new_ipv4(ip, IpPayload::Dhcpv4(udp, dhcp)),
                )
            }),
            #[cfg(feature = "socket-dns")]
            Socket::Dns(socket) => socket.dispatch(&mut self.inner, |inner, (ip, udp, dns)| {
                respond(
                    inner,
                    PacketMeta::default(),
                    Packet::new(ip, IpPayload::Udp(udp, dns)),
                )
            }),
        };

        match result {
            Err(EgressError::Exhausted) => SocketDispatchOutcome::Exhausted,
            Err(EgressError::Dispatch) => {
                // `NeighborCache` already takes care of rate limiting the neighbor discovery
                // requests from the socket. However, without an additional rate limiting
                // mechanism, we would spin on every socket that has yet to discover its
                // neighbor.
                item.meta.neighbor_missing(
                    self.inner.now,
                    neighbor_addr.expect("non-IP response packet"),
                );
                SocketDispatchOutcome::NeighborMissing
            }
            Ok(()) if emitted => SocketDispatchOutcome::Emitted,
            Ok(()) => SocketDispatchOutcome::None,
        }
    }

    fn dispatch_single_socket_burst(
        &mut self,
        slot_idx: usize,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))] hw_cache: &mut Option<
            (IpAddress, HardwareAddress),
        >,
    ) -> SingleBurstOutcome {
        const SINGLE_SOCKET_BURST_MAX: usize = 64;

        let Some((found_idx, item)) = sockets.items_mut_from(slot_idx).next() else {
            self.egress_rr_cursor = slot_idx.wrapping_add(1);
            return SingleBurstOutcome::Drained;
        };
        if found_idx != slot_idx {
            self.egress_rr_cursor = slot_idx.wrapping_add(1);
            return SingleBurstOutcome::Drained;
        }

        for _ in 0..SINGLE_SOCKET_BURST_MAX {
            #[cfg(feature = "_proto-fragmentation")]
            if !self.fragmenter.is_empty() {
                self.egress_rr_cursor = slot_idx.wrapping_add(1);
                return SingleBurstOutcome::Continue;
            }

            #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
            let outcome = self.dispatch_socket_item(device, item, hw_cache);
            #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
            let outcome = self.dispatch_socket_item(device, item);

            match outcome {
                SocketDispatchOutcome::Emitted => {}
                SocketDispatchOutcome::Exhausted => {
                    self.egress_rr_cursor = slot_idx;
                    return SingleBurstOutcome::Exhausted;
                }
                SocketDispatchOutcome::None | SocketDispatchOutcome::NeighborMissing => {
                    self.egress_rr_cursor = slot_idx.wrapping_add(1);
                    return SingleBurstOutcome::Drained;
                }
            }
        }

        self.egress_rr_cursor = slot_idx.wrapping_add(1);
        SingleBurstOutcome::Continue
    }

    fn dispatch_active_slots_burst(
        &mut self,
        active_slots: &mut [usize],
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))] hw_cache: &mut Option<
            (IpAddress, HardwareAddress),
        >,
    ) -> SingleBurstOutcome {
        const MULTI_SOCKET_BURST_ROUNDS: usize = 64;
        let mut active_len = active_slots.len();

        for _ in 0..MULTI_SOCKET_BURST_ROUNDS {
            let mut next_len = 0usize;
            for i in 0..active_len {
                let slot_idx = active_slots[i];
                #[cfg(feature = "_proto-fragmentation")]
                if !self.fragmenter.is_empty() {
                    self.egress_rr_cursor = slot_idx;
                    return SingleBurstOutcome::Continue;
                }
                let Some((found_idx, item)) = sockets.items_mut_from(slot_idx).next() else {
                    self.egress_rr_cursor = slot_idx.wrapping_add(1);
                    continue;
                };
                if found_idx != slot_idx {
                    self.egress_rr_cursor = slot_idx.wrapping_add(1);
                    continue;
                }

                #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
                let outcome = self.dispatch_socket_item(device, item, hw_cache);
                #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
                let outcome = self.dispatch_socket_item(device, item);

                match outcome {
                    SocketDispatchOutcome::Emitted => {
                        active_slots[next_len] = slot_idx;
                        next_len += 1;
                        self.egress_rr_cursor = slot_idx.wrapping_add(1);
                    }
                    SocketDispatchOutcome::Exhausted => {
                        self.egress_rr_cursor = slot_idx;
                        return SingleBurstOutcome::Exhausted;
                    }
                    SocketDispatchOutcome::None | SocketDispatchOutcome::NeighborMissing => {
                        self.egress_rr_cursor = slot_idx.wrapping_add(1);
                    }
                }
            }
            active_len = next_len;
            if active_len == 0 {
                return SingleBurstOutcome::Drained;
            }
            if active_len == 1 {
                #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
                return self.dispatch_single_socket_burst(
                    active_slots[0],
                    device,
                    sockets,
                    hw_cache,
                );
                #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
                return self.dispatch_single_socket_burst(active_slots[0], device, sockets);
            }
        }

        SingleBurstOutcome::Continue
    }

    fn socket_egress(
        &mut self,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet<'_>,
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))] hw_cache: &mut Option<
            (IpAddress, HardwareAddress),
        >,
    ) -> EgressPassResult {
        #[cfg(test)]
        {
            self.egress_pass_count = self.egress_pass_count.saturating_add(1);
        }

        let mut poll_result = PollResult::None;
        let mut exhausted = false;
        let mut active_count: usize = 0;
        let mut active_slots = [0usize; ACTIVE_SLOT_CACHE_CAP];
        let mut next_cursor = self.egress_rr_cursor;
        for (slot_idx, item) in sockets.items_mut_from(self.egress_rr_cursor) {
            #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
            let outcome = self.dispatch_socket_item(device, item, hw_cache);
            #[cfg(not(any(feature = "medium-ethernet", feature = "medium-ieee802154")))]
            let outcome = self.dispatch_socket_item(device, item);

            match outcome {
                SocketDispatchOutcome::Exhausted => {
                    exhausted = true;
                    next_cursor = slot_idx;
                    break; // Device buffer full; resume from this socket next poll.
                }
                SocketDispatchOutcome::Emitted => {
                    poll_result = PollResult::SocketStateChanged;
                    if active_count < ACTIVE_SLOT_CACHE_CAP {
                        active_slots[active_count] = slot_idx;
                    }
                    active_count += 1;
                }
                SocketDispatchOutcome::NeighborMissing | SocketDispatchOutcome::None => {}
            }
            next_cursor = slot_idx.wrapping_add(1);
        }
        self.egress_rr_cursor = next_cursor;
        EgressPassResult {
            poll_result,
            exhausted,
            active_count,
            active_slots,
        }
    }
}

impl InterfaceInner {
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn now(&self) -> Instant {
        self.now
    }

    #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn hardware_addr(&self) -> HardwareAddress {
        self.hardware_addr
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn checksum_caps(&self) -> ChecksumCapabilities {
        self.caps.checksum.clone()
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn ip_mtu(&self) -> usize {
        self.caps.ip_mtu()
    }

    #[allow(unused)] // unused depending on which sockets are enabled, and in tests
    pub(crate) fn rand(&mut self) -> &mut Rand {
        &mut self.rand
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn get_source_address(&self, dst_addr: &IpAddress) -> Option<IpAddress> {
        match dst_addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(addr) => self.get_source_address_ipv4(addr).map(|a| a.into()),
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(addr) => Some(self.get_source_address_ipv6(addr).into()),
        }
    }

    #[cfg(test)]
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn set_now(&mut self, now: Instant) {
        self.now = now
    }

    #[cfg(test)]
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn set_ip_addrs(&mut self, addrs: Vec<IpCidr, IFACE_MAX_ADDR_COUNT>) {
        self.ip_addrs = addrs;
    }

    #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
    fn check_hardware_addr(addr: &HardwareAddress) {
        if !addr.is_unicast() {
            panic!("Hardware address {addr} is not unicast")
        }
    }

    fn check_ip_addrs(addrs: &[IpCidr]) {
        for cidr in addrs {
            if !cidr.address().is_unicast() && !cidr.address().is_unspecified() {
                panic!("IP address {} is not unicast", cidr.address())
            }
        }
    }

    /// Check whether the interface has the given IP address assigned.
    ///
    /// Always returns true if [`InterfaceInner::any_ip`].
    pub(crate) fn has_ip_addr<T: Into<IpAddress>>(&self, addr: T) -> bool {
        // If any IP is set to true, we don't bother about checking the IP.
        if self.any_ip {
            return true;
        }

        let addr = addr.into();
        self.ip_addrs.iter().any(|probe| probe.address() == addr)
    }

    /// Check whether the interface listens to given destination multicast IP address.
    fn has_multicast_group<T: Into<IpAddress>>(&self, addr: T) -> bool {
        let addr = addr.into();

        #[cfg(feature = "multicast")]
        if self.multicast.has_multicast_group(addr) {
            return true;
        }

        match addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(key) => key == IPV4_MULTICAST_ALL_SYSTEMS,
            #[cfg(feature = "proto-rpl")]
            IpAddress::Ipv6(IPV6_LINK_LOCAL_ALL_RPL_NODES) => true,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(key) => {
                key == IPV6_LINK_LOCAL_ALL_NODES || self.has_solicited_node(key)
            }
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    #[cfg(feature = "medium-ip")]
    fn process_ip<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        meta: PacketMeta,
        ip_payload: &'frame [u8],
        frag: &'frame mut FragmentsBuffer,
    ) -> Option<Packet<'frame>> {
        match IpVersion::of_packet(ip_payload) {
            #[cfg(feature = "proto-ipv4")]
            Ok(IpVersion::Ipv4) => {
                let ipv4_packet = check!(Ipv4Packet::new_checked(ip_payload));
                self.process_ipv4(sockets, meta, HardwareAddress::Ip, &ipv4_packet, frag)
            }
            #[cfg(feature = "proto-ipv6")]
            Ok(IpVersion::Ipv6) => {
                let ipv6_packet = check!(Ipv6Packet::new_checked(ip_payload));
                self.process_ipv6(sockets, meta, HardwareAddress::Ip, &ipv6_packet)
            }
            // Drop all other traffic.
            _ => None,
        }
    }

    #[cfg(feature = "socket-raw")]
    fn raw_socket_filter(
        &mut self,
        sockets: &mut SocketSet,
        ip_repr: &IpRepr,
        ip_payload: &[u8],
    ) -> bool {
        let mut handled_by_raw_socket = false;

        // Pass every IP packet to all raw sockets we have registered.
        for raw_socket in sockets
            .items_mut()
            .filter_map(|i| raw::Socket::downcast_mut(&mut i.socket))
        {
            if raw_socket.accepts(ip_repr) {
                raw_socket.process(self, ip_repr, ip_payload);
                handled_by_raw_socket = true;
            }
        }
        handled_by_raw_socket
    }

    /// Checks if an address is broadcast, taking into account ipv4 subnet-local
    /// broadcast addresses.
    pub(crate) fn is_broadcast(&self, address: &IpAddress) -> bool {
        match address {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(address) => self.is_broadcast_v4(*address),
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => false,
        }
    }

    #[cfg(feature = "medium-ethernet")]
    fn dispatch<Tx>(
        &mut self,
        tx_token: Tx,
        packet: EthernetPacket,
        frag: &mut Fragmenter,
    ) -> Result<(), DispatchError>
    where
        Tx: TxToken,
    {
        match packet {
            #[cfg(feature = "proto-ipv4")]
            EthernetPacket::Arp(arp_repr) => {
                let dst_hardware_addr = match arp_repr {
                    ArpRepr::EthernetIpv4 {
                        target_hardware_addr,
                        ..
                    } => target_hardware_addr,
                };

                self.dispatch_ethernet(tx_token, arp_repr.buffer_len(), |mut frame| {
                    frame.set_dst_addr(dst_hardware_addr);
                    frame.set_ethertype(EthernetProtocol::Arp);

                    let mut packet = ArpPacket::new_unchecked(frame.payload_mut());
                    arp_repr.emit(&mut packet);
                })
            }
            EthernetPacket::Ip(packet) => {
                self.dispatch_ip(tx_token, PacketMeta::default(), packet, frag)
            }
        }
    }

    fn in_same_network(&self, addr: &IpAddress) -> bool {
        self.ip_addrs.iter().any(|cidr| cidr.contains_addr(addr))
    }

    fn route(&self, addr: &IpAddress, timestamp: Instant) -> Option<IpAddress> {
        // Send directly.
        // note: no need to use `self.is_broadcast()` to check for subnet-local broadcast addrs
        //       here because `in_same_network` will already return true.
        if self.in_same_network(addr) || addr.is_broadcast() {
            return Some(*addr);
        }

        // Route via a router.
        self.routes.lookup(addr, timestamp)
    }

    fn has_neighbor(&self, addr: &IpAddress) -> bool {
        match self.route(addr, self.now) {
            Some(_routed_addr) => match self.caps.medium {
                #[cfg(feature = "medium-ethernet")]
                Medium::Ethernet => self.neighbor_cache.lookup(&_routed_addr, self.now).found(),
                #[cfg(feature = "medium-ieee802154")]
                Medium::Ieee802154 => self.neighbor_cache.lookup(&_routed_addr, self.now).found(),
                #[cfg(feature = "medium-ip")]
                Medium::Ip => true,
            },
            None => false,
        }
    }

    #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
    fn lookup_hardware_addr<Tx>(
        &mut self,
        tx_token: Tx,
        dst_addr: &IpAddress,
        #[cfg_attr(not(feature = "proto-ipv6"), allow(unused_variables))]
        fragmenter: &mut Fragmenter,
    ) -> Result<(HardwareAddress, Tx), DispatchError>
    where
        Tx: TxToken,
    {
        if self.is_broadcast(dst_addr) {
            let hardware_addr = match self.caps.medium {
                #[cfg(feature = "medium-ethernet")]
                Medium::Ethernet => HardwareAddress::Ethernet(EthernetAddress::BROADCAST),
                #[cfg(feature = "medium-ieee802154")]
                Medium::Ieee802154 => HardwareAddress::Ieee802154(Ieee802154Address::BROADCAST),
                #[cfg(feature = "medium-ip")]
                Medium::Ip => unreachable!(),
            };

            return Ok((hardware_addr, tx_token));
        }

        if dst_addr.is_multicast() {
            let hardware_addr = match *dst_addr {
                #[cfg(feature = "proto-ipv4")]
                IpAddress::Ipv4(addr) => match self.caps.medium {
                    #[cfg(feature = "medium-ethernet")]
                    Medium::Ethernet => {
                        let b = addr.octets();
                        HardwareAddress::Ethernet(EthernetAddress::from_bytes(&[
                            0x01,
                            0x00,
                            0x5e,
                            b[1] & 0x7F,
                            b[2],
                            b[3],
                        ]))
                    }
                    #[cfg(feature = "medium-ieee802154")]
                    Medium::Ieee802154 => unreachable!(),
                    #[cfg(feature = "medium-ip")]
                    Medium::Ip => unreachable!(),
                },
                #[cfg(feature = "proto-ipv6")]
                IpAddress::Ipv6(addr) => match self.caps.medium {
                    #[cfg(feature = "medium-ethernet")]
                    Medium::Ethernet => {
                        let b = addr.octets();
                        HardwareAddress::Ethernet(EthernetAddress::from_bytes(&[
                            0x33, 0x33, b[12], b[13], b[14], b[15],
                        ]))
                    }
                    #[cfg(feature = "medium-ieee802154")]
                    Medium::Ieee802154 => {
                        // Not sure if this is correct
                        HardwareAddress::Ieee802154(Ieee802154Address::BROADCAST)
                    }
                    #[cfg(feature = "medium-ip")]
                    Medium::Ip => unreachable!(),
                },
            };

            return Ok((hardware_addr, tx_token));
        }

        let dst_addr = self
            .route(dst_addr, self.now)
            .ok_or(DispatchError::NoRoute)?;

        match self.neighbor_cache.lookup(&dst_addr, self.now) {
            NeighborAnswer::Found(hardware_addr) => return Ok((hardware_addr, tx_token)),
            NeighborAnswer::RateLimited => return Err(DispatchError::NeighborPending),
            _ => (), // XXX
        }

        match dst_addr {
            #[cfg(all(feature = "medium-ethernet", feature = "proto-ipv4"))]
            IpAddress::Ipv4(dst_addr) if matches!(self.caps.medium, Medium::Ethernet) => {
                net_debug!(
                    "address {} not in neighbor cache, sending ARP request",
                    dst_addr
                );
                let src_hardware_addr = self.hardware_addr.ethernet_or_panic();

                let arp_repr = ArpRepr::EthernetIpv4 {
                    operation: ArpOperation::Request,
                    source_hardware_addr: src_hardware_addr,
                    source_protocol_addr: self
                        .get_source_address_ipv4(&dst_addr)
                        .ok_or(DispatchError::NoRoute)?,
                    target_hardware_addr: EthernetAddress::BROADCAST,
                    target_protocol_addr: dst_addr,
                };

                if let Err(e) =
                    self.dispatch_ethernet(tx_token, arp_repr.buffer_len(), |mut frame| {
                        frame.set_dst_addr(EthernetAddress::BROADCAST);
                        frame.set_ethertype(EthernetProtocol::Arp);

                        arp_repr.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()))
                    })
                {
                    net_debug!("Failed to dispatch ARP request: {:?}", e);
                    return Err(DispatchError::NeighborPending);
                }
            }

            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(dst_addr) => {
                net_debug!(
                    "address {} not in neighbor cache, sending Neighbor Solicitation",
                    dst_addr
                );

                let solicit = Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                    target_addr: dst_addr,
                    lladdr: Some(self.hardware_addr.into()),
                });

                let packet = Packet::new_ipv6(
                    Ipv6Repr {
                        src_addr: self.get_source_address_ipv6(&dst_addr),
                        dst_addr: dst_addr.solicited_node(),
                        next_header: IpProtocol::Icmpv6,
                        payload_len: solicit.buffer_len(),
                        hop_limit: 0xff,
                    },
                    IpPayload::Icmpv6(solicit),
                );

                if let Err(e) =
                    self.dispatch_ip(tx_token, PacketMeta::default(), packet, fragmenter)
                {
                    net_debug!("Failed to dispatch NDISC solicit: {:?}", e);
                    return Err(DispatchError::NeighborPending);
                }
            }

            #[allow(unreachable_patterns)]
            _ => (),
        }

        // The request got dispatched, limit the rate on the cache.
        self.neighbor_cache.limit_rate(self.now);
        Err(DispatchError::NeighborPending)
    }

    fn flush_neighbor_cache(&mut self) {
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
        self.neighbor_cache.flush()
    }

    fn dispatch_ip<Tx: TxToken>(
        &mut self,
        tx_token: Tx,
        meta: PacketMeta,
        packet: Packet,
        frag: &mut Fragmenter,
    ) -> Result<(), DispatchError> {
        self.dispatch_ip_cached(
            tx_token,
            meta,
            packet,
            frag,
            #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
            None,
        )
    }

    fn dispatch_ip_cached<Tx: TxToken>(
        &mut self,
        // NOTE(unused_mut): tx_token isn't always mutated, depending on
        // the feature set that is used.
        #[allow(unused_mut)] mut tx_token: Tx,
        meta: PacketMeta,
        packet: Packet,
        frag: &mut Fragmenter,
        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))] hw_cache: Option<
            &mut Option<(IpAddress, HardwareAddress)>,
        >,
    ) -> Result<(), DispatchError> {
        let mut ip_repr = packet.ip_repr();
        let dst_ip = ip_repr.dst_addr();
        assert!(!dst_ip.is_unspecified());

        // Dispatch IEEE802.15.4:

        #[cfg(feature = "medium-ieee802154")]
        if matches!(self.caps.medium, Medium::Ieee802154) {
            let (addr, tx_token) = if let Some(Some((cached_ip, cached_hw))) = hw_cache.as_deref()
                && *cached_ip == dst_ip
            {
                (*cached_hw, tx_token)
            } else {
                let (addr, tx_token) = self.lookup_hardware_addr(tx_token, &dst_ip, frag)?;
                if let Some(slot) = hw_cache {
                    *slot = Some((dst_ip, addr));
                }
                (addr, tx_token)
            };
            let addr = addr.ieee802154_or_panic();

            self.dispatch_ieee802154(addr, tx_token, meta, packet, frag);
            return Ok(());
        }

        // Dispatch IP/Ethernet:

        // First we calculate the total length that we will have to emit.
        let total_ip_len = ip_repr.buffer_len();
        let mut total_len = total_ip_len;

        // Add the size of the Ethernet header if the medium is Ethernet.
        #[cfg(feature = "medium-ethernet")]
        if matches!(self.caps.medium, Medium::Ethernet) {
            total_len = EthernetFrame::<&[u8]>::buffer_len(total_len);
        }

        // If the medium is Ethernet, then we need to retrieve the destination hardware address.
        #[cfg(feature = "medium-ethernet")]
        let (dst_hardware_addr, mut tx_token) = match self.caps.medium {
            Medium::Ethernet => {
                if let Some(Some((cached_ip, HardwareAddress::Ethernet(addr)))) =
                    hw_cache.as_deref()
                    && *cached_ip == dst_ip
                {
                    (*addr, tx_token)
                } else {
                    match self.lookup_hardware_addr(tx_token, &dst_ip, frag)? {
                        (HardwareAddress::Ethernet(addr), tx_token) => {
                            if let Some(slot) = hw_cache {
                                *slot = Some((dst_ip, HardwareAddress::Ethernet(addr)));
                            }
                            (addr, tx_token)
                        }
                        #[allow(unreachable_patterns)]
                        (_, _) => unreachable!(),
                    }
                }
            }
            #[allow(unreachable_patterns)]
            _ => (EthernetAddress([0; 6]), tx_token),
        };

        #[cfg(feature = "proto-ipv4-fragmentation")]
        let ipv4_id = if matches!(ip_repr, IpRepr::Ipv4(_)) && total_ip_len > self.caps.ip_mtu() {
            self.next_ipv4_frag_ident()
        } else {
            0
        };

        // Emit function for the Ethernet header.
        #[cfg(feature = "medium-ethernet")]
        let emit_ethernet = |repr: &IpRepr, tx_buffer: &mut [u8]| {
            let mut frame = EthernetFrame::new_unchecked(tx_buffer);

            let src_addr = self.hardware_addr.ethernet_or_panic();
            frame.set_src_addr(src_addr);
            frame.set_dst_addr(dst_hardware_addr);

            match repr.version() {
                #[cfg(feature = "proto-ipv4")]
                IpVersion::Ipv4 => frame.set_ethertype(EthernetProtocol::Ipv4),
                #[cfg(feature = "proto-ipv6")]
                IpVersion::Ipv6 => frame.set_ethertype(EthernetProtocol::Ipv6),
            }
        };

        // Emit function for the IP header and payload.
        let emit_ip = |repr: &IpRepr, tx_buffer: &mut [u8]| {
            repr.emit(&mut *tx_buffer, &self.caps.checksum);

            let payload = &mut tx_buffer[repr.header_len()..];
            packet.emit_payload(repr, payload, &self.caps)
        };

        match &mut ip_repr {
            #[cfg(feature = "proto-ipv4")]
            #[cfg_attr(not(feature = "proto-ipv4-fragmentation"), allow(unused_variables))]
            IpRepr::Ipv4(repr) => {
                // If we have an IPv4 packet, then we need to check if we need to fragment it.
                if total_ip_len > self.caps.ip_mtu() {
                    #[cfg(feature = "proto-ipv4-fragmentation")]
                    {
                        net_debug!("start fragmentation");

                        // Calculate how much we will send now (including the Ethernet header).

                        let ip_header_len = repr.buffer_len();
                        let first_frag_data_len =
                            self.caps.max_ipv4_fragment_size(repr.buffer_len());
                        let first_frag_ip_len = first_frag_data_len + ip_header_len;
                        let mut tx_len = first_frag_ip_len;
                        #[cfg(feature = "medium-ethernet")]
                        if matches!(self.caps.medium, Medium::Ethernet) {
                            tx_len += EthernetFrame::<&[u8]>::header_len();
                        }

                        if frag.buffer.len() < total_ip_len {
                            net_debug!(
                                "Fragmentation buffer is too small, at least {} needed. Dropping",
                                total_ip_len
                            );
                            return Ok(());
                        }

                        #[cfg(feature = "medium-ethernet")]
                        {
                            frag.ipv4.dst_hardware_addr = dst_hardware_addr;
                        }

                        // Save the total packet len (without the Ethernet header, but with the first
                        // IP header).
                        frag.packet_len = total_ip_len;

                        // Save the IP header for other fragments.
                        frag.ipv4.repr = *repr;

                        // Modify the IP header
                        repr.payload_len = first_frag_data_len;

                        // Save the number of bytes we will send now.
                        frag.sent_bytes = first_frag_ip_len;

                        // Emit the IP header to the buffer.
                        emit_ip(&ip_repr, &mut frag.buffer);

                        let mut ipv4_packet = Ipv4Packet::new_unchecked(&mut frag.buffer[..]);
                        frag.ipv4.ident = ipv4_id;
                        ipv4_packet.set_ident(ipv4_id);
                        ipv4_packet.set_more_frags(true);
                        ipv4_packet.set_dont_frag(false);
                        ipv4_packet.set_frag_offset(0);

                        if self.caps.checksum.ipv4.tx() {
                            ipv4_packet.fill_checksum();
                        }

                        // Transmit the first packet.
                        tx_token.consume(tx_len, |mut tx_buffer| {
                            #[cfg(feature = "medium-ethernet")]
                            if matches!(self.caps.medium, Medium::Ethernet) {
                                emit_ethernet(&ip_repr, tx_buffer);
                                tx_buffer = &mut tx_buffer[EthernetFrame::<&[u8]>::header_len()..];
                            }

                            // Change the offset for the next packet.
                            frag.ipv4.frag_offset = (first_frag_ip_len - ip_header_len) as u16;

                            // Copy the IP header and the payload.
                            tx_buffer[..first_frag_ip_len]
                                .copy_from_slice(&frag.buffer[..first_frag_ip_len]);
                        });

                        Ok(())
                    }

                    #[cfg(not(feature = "proto-ipv4-fragmentation"))]
                    {
                        net_debug!(
                            "Enable the `proto-ipv4-fragmentation` feature for fragmentation support."
                        );
                        Ok(())
                    }
                } else {
                    tx_token.set_meta(meta);

                    // No fragmentation is required.
                    tx_token.consume(total_len, |mut tx_buffer| {
                        #[cfg(feature = "medium-ethernet")]
                        if matches!(self.caps.medium, Medium::Ethernet) {
                            emit_ethernet(&ip_repr, tx_buffer);
                            tx_buffer = &mut tx_buffer[EthernetFrame::<&[u8]>::header_len()..];
                        }

                        emit_ip(&ip_repr, tx_buffer);
                    });

                    Ok(())
                }
            }
            // We don't support IPv6 fragmentation yet.
            #[cfg(feature = "proto-ipv6")]
            IpRepr::Ipv6(_) => {
                // Check if we need to fragment it.
                if total_ip_len > self.caps.ip_mtu() {
                    net_debug!("IPv6 fragmentation support is unimplemented. Dropping.");
                    Ok(())
                } else {
                    tx_token.consume(total_len, |mut tx_buffer| {
                        #[cfg(feature = "medium-ethernet")]
                        if matches!(self.caps.medium, Medium::Ethernet) {
                            emit_ethernet(&ip_repr, tx_buffer);
                            tx_buffer = &mut tx_buffer[EthernetFrame::<&[u8]>::header_len()..];
                        }

                        emit_ip(&ip_repr, tx_buffer);
                    });
                    Ok(())
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum DispatchError {
    /// No route to dispatch this packet. Retrying won't help unless
    /// configuration is changed.
    NoRoute,
    /// We do have a route to dispatch this packet, but we haven't discovered
    /// the neighbor for it yet. Discovery has been initiated, dispatch
    /// should be retried later.
    NeighborPending,
}

#[cfg(all(
    test,
    feature = "std",
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "socket-tcp"
))]
mod egress_baseline_bench {
    use super::*;
    use crate::socket::tcp;
    use std::collections::VecDeque;
    use std::time::Instant as StdInstant;
    use std::vec;
    use std::vec::Vec;

    struct BudgetDevice {
        tx_budget: usize,
        tx_granted: u64,
        tx_exhausted: u64,
        rx_queue: VecDeque<Vec<u8>>,
        tx_frames: Vec<Vec<u8>>,
    }

    struct BudgetRxToken(Vec<u8>);

    impl RxToken for BudgetRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    struct BudgetTxToken<'a> {
        frames: &'a mut Vec<Vec<u8>>,
    }

    impl TxToken for BudgetTxToken<'_> {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len];
            let res = f(&mut buf);
            self.frames.push(buf);
            res
        }
    }

    impl Device for BudgetDevice {
        type RxToken<'a> = BudgetRxToken;
        type TxToken<'a> = BudgetTxToken<'a>;

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ethernet;
            caps.max_transmission_unit = 1514;
            caps
        }

        fn receive(
            &mut self,
            _timestamp: Instant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            self.rx_queue.pop_front().map(|buf| {
                (
                    BudgetRxToken(buf),
                    BudgetTxToken {
                        frames: &mut self.tx_frames,
                    },
                )
            })
        }

        fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
            if self.tx_budget == 0 {
                self.tx_exhausted += 1;
                return None;
            }
            self.tx_budget -= 1;
            self.tx_granted += 1;
            Some(BudgetTxToken {
                frames: &mut self.tx_frames,
            })
        }
    }

    fn build_tcp_frame(
        src_mac: EthernetAddress,
        dst_mac: EthernetAddress,
        src_ip: Ipv4Address,
        dst_ip: Ipv4Address,
        tcp_repr: &TcpRepr<'_>,
    ) -> Vec<u8> {
        let tcp_len = tcp_repr.buffer_len();
        let ip_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_len,
            hop_limit: 64,
        };
        let total_len = EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + tcp_len);
        let mut buf = vec![0u8; total_len];
        let mut eth = EthernetFrame::new_unchecked(&mut buf);
        eth.set_src_addr(src_mac);
        eth.set_dst_addr(dst_mac);
        eth.set_ethertype(EthernetProtocol::Ipv4);

        let checksum_caps = ChecksumCapabilities::default();
        let mut ipv4 = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ipv4, &checksum_caps);
        let mut tcp = TcpPacket::new_unchecked(ipv4.payload_mut());
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &checksum_caps,
        );
        buf
    }

    fn parse_tx_tcp(frame: &[u8]) -> Option<(u16, TcpSeqNumber, usize)> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        let ipv4 = Ipv4Packet::new_checked(eth.payload()).ok()?;
        if ipv4.next_header() != IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(ipv4.payload()).ok()?;
        Some((tcp.src_port(), tcp.seq_number(), tcp.payload().len()))
    }

    #[test]
    fn bench_iface_poll_egress_exhaustion_and_fairness() {
        const ROUNDS: u64 = 500;
        const BUDGET_PER_ROUND: usize = 20;
        const BULK_COUNT: usize = 3;
        const IDLE_COUNT: usize = 7;
        const BULK_BASE_PORT: u16 = 8080;
        const PEER_BASE_PORT: u16 = 40000;
        const BUF_FILL: [u8; 65536] = [0xAB; 65536];

        let local_mac = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let peer_mac = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let local_ip = Ipv4Address::new(192, 168, 1, 1);
        let peer_ip = Ipv4Address::new(192, 168, 1, 2);

        let mut device = BudgetDevice {
            tx_budget: 64,
            tx_granted: 0,
            tx_exhausted: 0,
            rx_queue: VecDeque::new(),
            tx_frames: Vec::new(),
        };

        let mut now = Instant::ZERO;
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(local_mac)),
            &mut device,
            now,
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(local_ip), 24))
                .unwrap();
        });
        iface.inner.neighbor_cache.fill_with_expiration(
            IpAddress::Ipv4(peer_ip),
            HardwareAddress::Ethernet(peer_mac),
            Instant::from_secs(3600),
        );

        let mut sockets = SocketSet::new(vec![]);
        let mut bulk_handles = Vec::with_capacity(BULK_COUNT);
        for _ in 0..BULK_COUNT {
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 4096]),
                tcp::SocketBuffer::new(vec![0u8; 65536]),
            );
            sock.set_nagle_enabled(false);
            sock.set_ack_delay(None);
            bulk_handles.push(sockets.add(sock));
        }

        for idle_idx in 0..IDLE_COUNT {
            let sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 4096]),
                tcp::SocketBuffer::new(vec![0u8; 4096]),
            );
            let h = sockets.add(sock);
            sockets
                .get_mut::<tcp::Socket>(h)
                .listen(8090 + idle_idx as u16)
                .unwrap();
        }

        // Complete 3-way handshake for the 3 bulk senders and queue 64 KiB each.
        let mut peer_ack_seq = [TcpSeqNumber(0); BULK_COUNT];
        for (idx, &handle) in bulk_handles.iter().enumerate() {
            let local_port = BULK_BASE_PORT + idx as u16;
            let peer_port = PEER_BASE_PORT + idx as u16;
            sockets
                .get_mut::<tcp::Socket>(handle)
                .listen(local_port)
                .unwrap();

            let syn = TcpRepr {
                src_port: peer_port,
                dst_port: local_port,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(1000),
                ack_number: None,
                window_len: 65535,
                window_scale: Some(2),
                max_seg_size: Some(1460),
                sack_permitted: true,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            device.rx_queue.push_back(build_tcp_frame(
                peer_mac, local_mac, peer_ip, local_ip, &syn,
            ));
            let _ = iface.poll(now, &mut device, &mut sockets);

            assert_eq!(device.tx_frames.len(), 1, "expected SYN-ACK");
            let (src_port, server_isn, _) =
                parse_tx_tcp(&device.tx_frames.pop().unwrap()).expect("expected TCP SYN-ACK");
            assert_eq!(src_port, local_port);

            let ack = TcpRepr {
                src_port: peer_port,
                dst_port: local_port,
                control: TcpControl::None,
                seq_number: TcpSeqNumber(1001),
                ack_number: Some(server_isn + 1),
                window_len: 65535,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            device.rx_queue.push_back(build_tcp_frame(
                peer_mac, local_mac, peer_ip, local_ip, &ack,
            ));
            let _ = iface.poll(now, &mut device, &mut sockets);

            let sock = sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(sock.state(), tcp::State::Established);
            peer_ack_seq[idx] = server_isn + 1;
        }

        // Queue 64 KiB into each established bulk sender after all handshakes complete.
        for &handle in &bulk_handles {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(sock.send_slice(&BUF_FILL).unwrap(), BUF_FILL.len());
        }

        // Reset counters before the timed 500-round measurement.
        device.tx_granted = 0;
        device.tx_exhausted = 0;
        device.tx_frames.clear();
        iface.egress_rr_cursor = 0;

        let mut per_socket_tx = [0u64; BULK_COUNT];
        let mut total_poll_ns: u128 = 0;

        for _round in 0..ROUNDS {
            device.tx_budget = BUDGET_PER_ROUND;
            now += Duration::from_millis(1);

            let t0 = StdInstant::now();
            let _ = iface.poll(now, &mut device, &mut sockets);
            total_poll_ns += t0.elapsed().as_nanos();

            let mut advanced = [false; BULK_COUNT];
            for frame in device.tx_frames.drain(..) {
                let (src_port, seq, payload_len) =
                    parse_tx_tcp(&frame).expect("expected TCP/IPv4/Ethernet frame");
                assert!(payload_len > 0, "expected TCP data segment");
                let idx = usize::from(src_port - BULK_BASE_PORT);
                per_socket_tx[idx] += 1;
                let end_seq = seq + payload_len;
                if end_seq > peer_ack_seq[idx] {
                    peer_ack_seq[idx] = end_seq;
                    advanced[idx] = true;
                }
            }

            for (idx, &handle) in bulk_handles.iter().enumerate() {
                if advanced[idx] {
                    let ack = TcpRepr {
                        src_port: PEER_BASE_PORT + idx as u16,
                        dst_port: BULK_BASE_PORT + idx as u16,
                        control: TcpControl::None,
                        seq_number: TcpSeqNumber(1001),
                        ack_number: Some(peer_ack_seq[idx]),
                        window_len: 65535,
                        window_scale: None,
                        max_seg_size: None,
                        sack_permitted: false,
                        sack_ranges: [None, None, None],
                        timestamp: None,
                        payload: &[],
                    };
                    device.rx_queue.push_back(build_tcp_frame(
                        peer_mac, local_mac, peer_ip, local_ip, &ack,
                    ));
                }
                let sock = sockets.get_mut::<tcp::Socket>(handle);
                let free = sock.send_capacity() - sock.send_queue();
                if free > 0 {
                    let _ = sock.send_slice(&BUF_FILL[..free]);
                }
            }
        }

        assert_eq!(device.tx_granted, ROUNDS * BUDGET_PER_ROUND as u64);
        assert_eq!(per_socket_tx.iter().sum::<u64>(), device.tx_granted);
        let min_tx = *per_socket_tx.iter().min().unwrap();
        let max_tx = *per_socket_tx.iter().max().unwrap();
        assert!(max_tx > 0);
        let fairness_pct = (min_tx * 100) / max_tx;
        let ns_per_poll = total_poll_ns / u128::from(ROUNDS);

        println!("METRIC iface_egress_tx_ok={}", device.tx_granted);
        println!("METRIC iface_egress_tx_exhausted={}", device.tx_exhausted);
        println!("METRIC iface_egress_ns_per_poll={ns_per_poll}");
        println!("METRIC iface_egress_fairness_min_over_max_pct={fairness_pct}");
    }

    struct CountingBudgetDevice {
        inner: BudgetDevice,
        caps_calls: core::cell::Cell<usize>,
    }

    impl Device for CountingBudgetDevice {
        type RxToken<'a> = BudgetRxToken;
        type TxToken<'a> = BudgetTxToken<'a>;

        fn capabilities(&self) -> DeviceCapabilities {
            self.caps_calls.set(self.caps_calls.get() + 1);
            self.inner.capabilities()
        }

        fn receive(
            &mut self,
            timestamp: Instant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            self.inner.receive(timestamp)
        }

        fn transmit(&mut self, timestamp: Instant) -> Option<Self::TxToken<'_>> {
            self.inner.transmit(timestamp)
        }
    }

    #[test]
    fn bench_iface_single_socket_burst_vs_dual() {
        const TOTAL_SOCKETS: usize = 10;
        const SINGLE_IDLE_COUNT: usize = 9;
        const BURST_ROUNDS: usize = 500;
        const BURST_SEGS: usize = 10;
        const BURST_BYTES: usize = BURST_SEGS * 1460;
        const GENEROUS_TX_BUDGET: usize = 64;
        static BURST_PAYLOAD: [u8; BURST_BYTES] = [0xCD; BURST_BYTES];

        const DUAL_ACTIVE_COUNT: usize = 2;
        const DUAL_IDLE_COUNT: usize = TOTAL_SOCKETS - DUAL_ACTIVE_COUNT;
        const DUAL_ROUNDS: usize = 200;
        const DUAL_BUDGET: usize = 11;
        static DUAL_FILL: [u8; 65536] = [0xAB; 65536];

        const ACTIVE_BASE_PORT: u16 = 8080;
        const IDLE_BASE_PORT: u16 = 8090;
        const PEER_BASE_PORT: u16 = 40000;

        let local_mac = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let peer_mac = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let local_ip = Ipv4Address::new(192, 168, 1, 1);
        let peer_ip = Ipv4Address::new(192, 168, 1, 2);

        // Part 1: 1 active socket + 9 idle sockets bursting 14,600 B (10 segments) per poll.
        let mut device = CountingBudgetDevice {
            inner: BudgetDevice {
                tx_budget: GENEROUS_TX_BUDGET,
                tx_granted: 0,
                tx_exhausted: 0,
                rx_queue: VecDeque::new(),
                tx_frames: Vec::new(),
            },
            caps_calls: core::cell::Cell::new(0),
        };
        let mut now = Instant::ZERO;
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(local_mac)),
            &mut device,
            now,
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(local_ip), 24))
                .unwrap();
        });
        iface.inner.neighbor_cache.fill_with_expiration(
            IpAddress::Ipv4(peer_ip),
            HardwareAddress::Ethernet(peer_mac),
            Instant::from_secs(3600),
        );

        let mut sockets = SocketSet::new(vec![]);
        let mut active_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 65536]),
        );
        active_sock.set_nagle_enabled(false);
        active_sock.set_ack_delay(None);
        let active_handle = sockets.add(active_sock);

        for idle_idx in 0..SINGLE_IDLE_COUNT {
            let sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 4096]),
                tcp::SocketBuffer::new(vec![0u8; 4096]),
            );
            let h = sockets.add(sock);
            sockets
                .get_mut::<tcp::Socket>(h)
                .listen(IDLE_BASE_PORT + idle_idx as u16)
                .unwrap();
        }

        sockets
            .get_mut::<tcp::Socket>(active_handle)
            .listen(ACTIVE_BASE_PORT)
            .unwrap();
        let syn = TcpRepr {
            src_port: PEER_BASE_PORT,
            dst_port: ACTIVE_BASE_PORT,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1000),
            ack_number: None,
            window_len: 65535,
            window_scale: Some(2),
            max_seg_size: Some(1460),
            sack_permitted: true,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        device.inner.rx_queue.push_back(build_tcp_frame(
            peer_mac, local_mac, peer_ip, local_ip, &syn,
        ));
        let _ = iface.poll(now, &mut device, &mut sockets);
        assert_eq!(device.inner.tx_frames.len(), 1, "expected SYN-ACK");
        let (src_port, server_isn, _) =
            parse_tx_tcp(&device.inner.tx_frames.pop().unwrap()).expect("expected TCP SYN-ACK");
        assert_eq!(src_port, ACTIVE_BASE_PORT);

        let handshake_ack = TcpRepr {
            src_port: PEER_BASE_PORT,
            dst_port: ACTIVE_BASE_PORT,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(1001),
            ack_number: Some(server_isn + 1),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        device.inner.rx_queue.push_back(build_tcp_frame(
            peer_mac,
            local_mac,
            peer_ip,
            local_ip,
            &handshake_ack,
        ));
        let _ = iface.poll(now, &mut device, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(active_handle).state(),
            tcp::State::Established
        );

        let mut peer_ack_seq = server_isn + 1;
        device.inner.tx_granted = 0;
        device.inner.tx_exhausted = 0;
        device.inner.tx_frames.clear();
        device.caps_calls.set(0);
        iface.egress_rr_cursor = 0;

        let mut total_burst_ns: u128 = 0;
        let mut total_egress_passes: usize = 0;

        for _round in 0..BURST_ROUNDS {
            assert_eq!(
                sockets
                    .get_mut::<tcp::Socket>(active_handle)
                    .send_slice(&BURST_PAYLOAD)
                    .unwrap(),
                BURST_BYTES
            );
            device.inner.tx_budget = GENEROUS_TX_BUDGET;
            now += Duration::from_millis(1);

            let passes_before = iface.egress_pass_count;
            let t0 = StdInstant::now();
            let poll_res = iface.poll(now, &mut device, &mut sockets);
            total_burst_ns += t0.elapsed().as_nanos();
            std::hint::black_box(poll_res);
            total_egress_passes += iface.egress_pass_count - passes_before;

            assert_eq!(device.inner.tx_frames.len(), BURST_SEGS);
            let mut burst_bytes = 0usize;
            for frame in device.inner.tx_frames.drain(..) {
                let (port, seq, payload_len) =
                    parse_tx_tcp(&frame).expect("expected TCP/IPv4/Ethernet frame");
                assert_eq!(port, ACTIVE_BASE_PORT);
                assert!(payload_len > 0);
                burst_bytes += payload_len;
                let end_seq = seq + payload_len;
                if end_seq > peer_ack_seq {
                    peer_ack_seq = end_seq;
                }
            }
            assert_eq!(burst_bytes, BURST_BYTES);

            let cum_ack = TcpRepr {
                src_port: PEER_BASE_PORT,
                dst_port: ACTIVE_BASE_PORT,
                control: TcpControl::None,
                seq_number: TcpSeqNumber(1001),
                ack_number: Some(peer_ack_seq),
                window_len: 65535,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            device.inner.rx_queue.push_back(build_tcp_frame(
                peer_mac, local_mac, peer_ip, local_ip, &cum_ack,
            ));
            let _ = iface.poll_ingress_single(now, &mut device, &mut sockets);
            assert!(device.inner.rx_queue.is_empty());
            assert!(device.inner.tx_frames.is_empty());
            assert_eq!(sockets.get::<tcp::Socket>(active_handle).send_queue(), 0);
        }

        assert_eq!(device.inner.tx_granted, (BURST_ROUNDS * BURST_SEGS) as u64);
        assert_eq!(device.inner.tx_exhausted, 0);
        let single_ns_per_burst = total_burst_ns as f64 / BURST_ROUNDS as f64;
        let single_socket_checks = (total_egress_passes * TOTAL_SOCKETS) / BURST_ROUNDS;

        // Part 2: 2 active sockets + 8 idle sockets under simultaneous burst pressure.
        let mut dual_device = BudgetDevice {
            tx_budget: GENEROUS_TX_BUDGET,
            tx_granted: 0,
            tx_exhausted: 0,
            rx_queue: VecDeque::new(),
            tx_frames: Vec::new(),
        };
        let mut dual_now = Instant::ZERO;
        let mut dual_iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(local_mac)),
            &mut dual_device,
            dual_now,
        );
        dual_iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(local_ip), 24))
                .unwrap();
        });
        dual_iface.inner.neighbor_cache.fill_with_expiration(
            IpAddress::Ipv4(peer_ip),
            HardwareAddress::Ethernet(peer_mac),
            Instant::from_secs(3600),
        );

        let mut dual_sockets = SocketSet::new(vec![]);
        let mut dual_handles = Vec::with_capacity(DUAL_ACTIVE_COUNT);
        for _ in 0..DUAL_ACTIVE_COUNT {
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 4096]),
                tcp::SocketBuffer::new(vec![0u8; 65536]),
            );
            sock.set_nagle_enabled(false);
            sock.set_ack_delay(None);
            dual_handles.push(dual_sockets.add(sock));
        }
        for idle_idx in 0..DUAL_IDLE_COUNT {
            let sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 4096]),
                tcp::SocketBuffer::new(vec![0u8; 4096]),
            );
            let h = dual_sockets.add(sock);
            dual_sockets
                .get_mut::<tcp::Socket>(h)
                .listen(IDLE_BASE_PORT + idle_idx as u16)
                .unwrap();
        }

        let mut dual_peer_ack = [TcpSeqNumber(0); DUAL_ACTIVE_COUNT];
        for (idx, &handle) in dual_handles.iter().enumerate() {
            let local_port = ACTIVE_BASE_PORT + idx as u16;
            let peer_port = PEER_BASE_PORT + idx as u16;
            dual_sockets
                .get_mut::<tcp::Socket>(handle)
                .listen(local_port)
                .unwrap();

            let syn = TcpRepr {
                src_port: peer_port,
                dst_port: local_port,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(1000),
                ack_number: None,
                window_len: 65535,
                window_scale: Some(2),
                max_seg_size: Some(1460),
                sack_permitted: true,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            dual_device.rx_queue.push_back(build_tcp_frame(
                peer_mac, local_mac, peer_ip, local_ip, &syn,
            ));
            let _ = dual_iface.poll(dual_now, &mut dual_device, &mut dual_sockets);
            assert_eq!(dual_device.tx_frames.len(), 1, "expected dual SYN-ACK");
            let (port, isn, _) =
                parse_tx_tcp(&dual_device.tx_frames.pop().unwrap()).expect("expected TCP SYN-ACK");
            assert_eq!(port, local_port);

            let ack = TcpRepr {
                src_port: peer_port,
                dst_port: local_port,
                control: TcpControl::None,
                seq_number: TcpSeqNumber(1001),
                ack_number: Some(isn + 1),
                window_len: 65535,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            dual_device.rx_queue.push_back(build_tcp_frame(
                peer_mac, local_mac, peer_ip, local_ip, &ack,
            ));
            let _ = dual_iface.poll(dual_now, &mut dual_device, &mut dual_sockets);
            assert_eq!(
                dual_sockets.get::<tcp::Socket>(handle).state(),
                tcp::State::Established
            );
            dual_peer_ack[idx] = isn + 1;
        }

        for &handle in &dual_handles {
            let sock = dual_sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(sock.send_slice(&DUAL_FILL).unwrap(), DUAL_FILL.len());
        }

        dual_device.tx_granted = 0;
        dual_device.tx_exhausted = 0;
        dual_device.tx_frames.clear();
        dual_iface.egress_rr_cursor = 0;

        let mut per_socket_tx = [0u64; DUAL_ACTIVE_COUNT];
        for _round in 0..DUAL_ROUNDS {
            dual_device.tx_budget = DUAL_BUDGET;
            dual_now += Duration::from_millis(1);
            let _ = dual_iface.poll(dual_now, &mut dual_device, &mut dual_sockets);

            let mut advanced = [false; DUAL_ACTIVE_COUNT];
            for frame in dual_device.tx_frames.drain(..) {
                let (port, seq, payload_len) =
                    parse_tx_tcp(&frame).expect("expected TCP/IPv4/Ethernet frame");
                assert!(payload_len > 0);
                let idx = usize::from(port - ACTIVE_BASE_PORT);
                per_socket_tx[idx] += 1;
                let end_seq = seq + payload_len;
                if end_seq > dual_peer_ack[idx] {
                    dual_peer_ack[idx] = end_seq;
                    advanced[idx] = true;
                }
            }

            for (idx, &handle) in dual_handles.iter().enumerate() {
                if advanced[idx] {
                    let ack = TcpRepr {
                        src_port: PEER_BASE_PORT + idx as u16,
                        dst_port: ACTIVE_BASE_PORT + idx as u16,
                        control: TcpControl::None,
                        seq_number: TcpSeqNumber(1001),
                        ack_number: Some(dual_peer_ack[idx]),
                        window_len: 65535,
                        window_scale: None,
                        max_seg_size: None,
                        sack_permitted: false,
                        sack_ranges: [None, None, None],
                        timestamp: None,
                        payload: &[],
                    };
                    dual_device.rx_queue.push_back(build_tcp_frame(
                        peer_mac, local_mac, peer_ip, local_ip, &ack,
                    ));
                }
                let sock = dual_sockets.get_mut::<tcp::Socket>(handle);
                let free = sock.send_capacity() - sock.send_queue();
                if free > 0 {
                    let _ = sock.send_slice(&DUAL_FILL[..free]);
                }
            }
        }

        assert_eq!(dual_device.tx_granted, (DUAL_ROUNDS * DUAL_BUDGET) as u64);
        assert_eq!(
            per_socket_tx.iter().sum::<u64>(),
            dual_device.tx_granted
        );
        let min_tx = *per_socket_tx.iter().min().unwrap();
        let max_tx = *per_socket_tx.iter().max().unwrap();
        assert!(max_tx > 0);
        let dual_fairness_pct = ((min_tx * 100) / max_tx) as usize;
        assert!(
            dual_fairness_pct >= 99,
            "dual active socket burst fairness degraded: {per_socket_tx:?} ({dual_fairness_pct}%)"
        );

        println!("METRIC iface_single_burst_ns_per_burst={single_ns_per_burst:.3}");
        println!("METRIC iface_single_burst_socket_checks={single_socket_checks}");
        println!("METRIC iface_dual_burst_fairness_pct={dual_fairness_pct}");
    }
}
