use std::{
    fmt::{self, Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};

#[derive(Debug)]
pub struct Packet {
    pub timestamp_ns: u64,
    pub packet_len: u32,
    pub captured_len: u32,
    pub source_mac: [u8; 6],
    pub destination_mac: [u8; 6],

    pub source_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,

    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,

    pub protocol: String,

    pub payload: Vec<u8>,
}

pub fn parse_packet(
    data: &[u8],
    timestamp_ns: u64,
    packet_len: u32,
    captured_len: u32,
) -> Option<Packet> {
    let parsed = SlicedPacket::from_ethernet(data).ok()?;

    let (source_mac, destination_mac) = get_mac_addresses(&parsed)?;
    let (source_ip, destination_ip) = get_ip_addresses(&parsed);

    let (source_port, destination_port, protocol, payload) = get_transport_info(&parsed);

    Some(Packet {
        timestamp_ns,
        packet_len,
        captured_len,
        source_mac,
        destination_mac,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        protocol,
        payload,
    })
}
fn get_mac_addresses(packet: &SlicedPacket) -> Option<([u8; 6], [u8; 6])> {
    match &packet.link {
        Some(etherparse::LinkSlice::Ethernet2(eth)) => {
            let header = eth.to_header();
            Some((header.source, header.destination))
        }
        _ => None,
    }
}

fn get_ip_addresses(packet: &SlicedPacket) -> (Option<IpAddr>, Option<IpAddr>) {
    match &packet.net {
        Some(NetSlice::Ipv4(ip)) => (
            Some(IpAddr::V4(ip.header().source_addr())),
            Some(IpAddr::V4(ip.header().destination_addr())),
        ),
        Some(NetSlice::Ipv6(ip)) => (
            Some(IpAddr::V6(ip.header().source().into())),
            Some(IpAddr::V6(ip.header().destination().into())),
        ),
        _ => (None, None),
    }
}

fn get_transport_info(packet: &SlicedPacket) -> (Option<u16>, Option<u16>, String, Vec<u8>) {
    match &packet.transport {
        Some(TransportSlice::Tcp(tcp)) => (
            Some(tcp.source_port()),
            Some(tcp.destination_port()),
            "TCP".to_string(),
            tcp.payload().to_vec(),
        ),
        Some(TransportSlice::Udp(udp)) => (
            Some(udp.source_port()),
            Some(udp.destination_port()),
            "UDP".to_string(),
            udp.payload().to_vec(),
        ),
        Some(TransportSlice::Icmpv4(_)) => (None, None, "ICMPv4".to_string(), Vec::new()),
        Some(TransportSlice::Icmpv6(_)) => (None, None, "ICMPv6".to_string(), Vec::new()),
        _ => (None, None, "OTHER".to_string(), Vec::new()),
    }
}

impl Display for Packet {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(f, "\n╔══════════════════════════════════════════╗")?;
        writeln!(f, "║                 PACKET                   ║")?;
        writeln!(f, "╠══════════════════════════════════════════╣")?;

        // Ethernet
        writeln!(f, "║ ETHERNET                                 ║")?;
        writeln!(f, "║   Source MAC      : {}", format_mac(&self.source_mac))?;
        writeln!(
            f,
            "║   Destination MAC : {}",
            format_mac(&self.destination_mac)
        )?;

        // Network
        writeln!(f, "╠══════════════════════════════════════════╣")?;
        writeln!(f, "║ NETWORK                                  ║")?;
        writeln!(
            f,
            "║   Source IP       : {}",
            display_option(&self.source_ip)
        )?;
        writeln!(
            f,
            "║   Destination IP  : {}",
            display_option(&self.destination_ip)
        )?;

        // Transport
        writeln!(f, "╠══════════════════════════════════════════╣")?;
        writeln!(f, "║ TRANSPORT                                ║")?;
        writeln!(f, "║   Protocol        : {}", self.protocol)?;
        writeln!(
            f,
            "║   Source port     : {}",
            display_option(&self.source_port)
        )?;
        writeln!(
            f,
            "║   Destination port: {}",
            display_option(&self.destination_port)
        )?;

        // Payload
        writeln!(f, "╠══════════════════════════════════════════╣")?;
        writeln!(f, "║ PAYLOAD                                  ║")?;
        writeln!(f, "║   Size            : {} bytes", self.payload.len())?;

        if self.payload.is_empty() {
            writeln!(f, "║   (empty)")?;
        } else if let Ok(text) = std::str::from_utf8(&self.payload) {
            for line in text.lines() {
                writeln!(f, "║   {line}")?;
            }
        } else {
            writeln!(f, "║   Binary data:")?;

            for chunk in self.payload.chunks(16) {
                let hex = chunk
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");

                writeln!(f, "║   {hex}")?;
            }
        }

        write!(f, "╚══════════════════════════════════════════╝")
    }
}

fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn display_option<T: Display>(value: &Option<T>) -> String {
    value
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "-".to_string())
}
