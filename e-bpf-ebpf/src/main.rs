#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    bindings::{BPF_F_CURRENT_CPU, xdp_action},
    helpers::generated::{bpf_ktime_get_ns, bpf_perf_event_output},
    macros::{map, xdp},
    maps::PerfEventArray,
    programs::XdpContext,
};
use e_bpf_common::PacketHeader;

const MAX_CAPTURE_BYTES: u64 = 1514;

#[map]
static CAPTURED_PACKETS: PerfEventArray<PacketHeader> = PerfEventArray::new(0);

#[xdp]
fn e_bpf(ctx: XdpContext) -> u32 {
    let packet_len = (ctx.data_end() - ctx.data()) as u64;
    let captured_len = packet_len.min(MAX_CAPTURE_BYTES);

    let headers = PacketHeader {
        timestamp_ns: unsafe { bpf_ktime_get_ns() },
        packet_len: packet_len as u32,
        captured_len: captured_len as u32,
    };

    let output_flag: u64 = (captured_len << 32) | BPF_F_CURRENT_CPU;

    let _ = unsafe {
        bpf_perf_event_output(
            ctx.as_ptr(),
            &CAPTURED_PACKETS as *const _ as *mut _,
            output_flag,
            &headers as *const _ as *mut _,
            core::mem::size_of::<PacketHeader>() as u64,
        );
    };
    xdp_action::XDP_PASS
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
