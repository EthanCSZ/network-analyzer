#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PacketHeader {
    pub timestamp_ns: u64,
    pub packet_len: u32,
    pub captured_len: u32,
}
