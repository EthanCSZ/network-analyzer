mod lib;

use std::{mem, ptr};

use anyhow::{Result, anyhow};
use aya::{
    Ebpf,
    maps::{PerfEventArray, perf::PerfEvent},
    programs::{Xdp, XdpMode},
    util::online_cpus,
};
use e_bpf_common::PacketHeader;
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal,
};

use crate::lib::*;

const PERF_BUFFER_PAGES: usize = 1024;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/e-bpf"
    )))?;

    let prog: &mut Xdp = match ebpf.program_mut("e_bpf") {
        Some(p) => match p.try_into() {
            Ok(x) => x,
            Err(e) => return Err(anyhow!("Convert eBPF prog into Xdp type failed: {e}")),
        },
        None => return Err(anyhow!("Program eBPF 'e_bpf' not found !")),
    };

    prog.load()?;
    prog.attach("eth0", XdpMode::Skb)?;

    let mut perf_map = match ebpf.take_map("CAPTURED_PACKETS") {
        Some(generic_map) => match PerfEventArray::try_from(generic_map) {
            Ok(map) => map,
            Err(e) => return Err(anyhow!("Error during map's conversion: {e}")),
        },
        None => return Err(anyhow!("Map not found")),
    };

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
    tokio::spawn(async move {
        while let Some(event_bytes) = rx.recv().await {
            handle_event(&event_bytes);
        }
    });

    for cpu in online_cpus().map_err(|(_, error)| error)? {
        let tx = tx.clone();
        let cpu_buff = perf_map.open(cpu, Some(PERF_BUFFER_PAGES))?;

        let mut cpu_buff_watcher =
            unsafe { AsyncFd::register_with_interest(cpu_buff, Interest::READABLE) }?;

        tokio::spawn(async move {
            let mut full_event: Vec<u8> = Vec::new();
            loop {
                let mut async_fd_guard = match cpu_buff_watcher.readable_mut().await {
                    Ok(fd) => fd,
                    Err(e) => {
                        eprintln!("CPU {cpu}: failed while waiting for data: {e}");
                        break;
                    }
                };
                async_fd_guard
                    .get_inner_mut()
                    .for_each(|event| match event {
                        PerfEvent::Sample {
                            head: first_part,
                            tail: second_part,
                        } => {
                            full_event.clear();
                            full_event.extend_from_slice(first_part);
                            full_event.extend_from_slice(second_part);

                            let buffer = std::mem::take(&mut full_event);

                            match tx.try_send(buffer) {
                                Ok(()) => {}
                                Err(e) => full_event = e.into_inner(),
                            }
                        }
                        PerfEvent::Lost {
                            count: lost_counter,
                        } => {
                            eprintln!("CPU {cpu}: {lost_counter} event lost (buffer full)")
                        }
                    });
                async_fd_guard.clear_ready();
            }
        });
    }
    signal::ctrl_c().await?;
    Ok(())
}

fn handle_event(event_bytes: &[u8]) {
    let header_size = mem::size_of::<PacketHeader>();

    if event_bytes.len() < header_size {
        return;
    }

    let header = unsafe { (event_bytes.as_ptr() as *const PacketHeader).read_unaligned() };

    if event_bytes.len() < header_size + header.captured_len as usize {
        return;
    }

    let packet_data = &event_bytes[header_size..header_size + header.captured_len as usize];

    if let Some(packet) = parse_packet(
        packet_data,
        header.timestamp_ns,
        header.packet_len,
        header.captured_len,
    ) {
        println!("{packet}");
    }
}
