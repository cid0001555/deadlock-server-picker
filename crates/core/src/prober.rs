use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};

use crate::models::{LatencySample, ProbeMethod};

pub const MAX_CONCURRENCY: usize = 16;
pub const PROBE_COUNT: usize = 3;
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
pub const ICMP_PAYLOAD_MAGIC: [u8; 8] = *b"DSP_PING";

/// RFC 1071 Internet checksum for ICMP echo packets.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a 16-byte ICMPv4 Echo Request packet (type=8, code=0).
pub fn build_icmp_echo_request(id: u16, seq: u16, payload: &[u8; 8]) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0; // Code 0
    // pkt[2..4] checksum left zero while computing
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(payload);
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Validates an ICMPv4 Echo Reply payload (without the IPv4 header).
///
/// Deliberately ignores the ICMP identifier field because Linux unprivileged
/// `SOCK_DGRAM` ICMP sockets rewrite it in the kernel.
pub fn parse_icmp_echo_reply(buf: &[u8], expected_seq: u16, expected_payload: &[u8; 8]) -> bool {
    if buf.len() < 16 {
        return false;
    }
    let icmp_type = buf[0];
    let icmp_code = buf[1];
    if icmp_type != 0 || icmp_code != 0 {
        return false;
    }
    let seq = u16::from_be_bytes([buf[6], buf[7]]);
    if seq != expected_seq {
        return false;
    }
    &buf[8..16] == expected_payload
}

pub async fn probe_pops_bounded(
    targets: Vec<(String, Ipv4Addr, u16)>,
    progress_tx: Option<mpsc::UnboundedSender<(String, Option<LatencySample>)>>,
) -> BTreeMap<String, Option<LatencySample>> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENCY));
    let mut handles = Vec::with_capacity(targets.len());

    for (code, ip, port) in targets {
        let sem = Arc::clone(&sem);
        let tx = progress_tx.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let sample = probe_single_pop(ip, port).await;
            if let Some(tx) = tx {
                let _ = tx.send((code.clone(), sample));
            }
            (code, sample)
        }));
    }

    let mut results = BTreeMap::new();
    for handle in handles {
        if let Ok((code, sample)) = handle.await {
            results.insert(code, sample);
        }
    }
    results
}

pub async fn probe_single_pop(ip: Ipv4Addr, port: u16) -> Option<LatencySample> {
    let mut rtts = Vec::with_capacity(PROBE_COUNT);
    let mut used_method: Option<ProbeMethod> = None;

    for seq in 1..=(PROBE_COUNT as u16) {
        if let Some((rtt, method)) = probe_once(ip, port, seq).await {
            rtts.push(rtt);
            used_method = Some(method);
        }
    }

    if rtts.is_empty() {
        return None;
    }

    let sum: u64 = rtts.iter().map(|&v| v as u64).sum();
    let avg = (sum as f64 / rtts.len() as f64).round() as u32;
    Some(LatencySample {
        rtt_ms: avg,
        method: used_method.unwrap_or(ProbeMethod::Icmp),
        is_cached: false,
    })
}

async fn probe_once(ip: Ipv4Addr, port: u16, seq: u16) -> Option<(u32, ProbeMethod)> {
    #[cfg(windows)]
    {
        let _ = seq;
        if let Some(rtt) = probe_icmp_windows(ip, PROBE_TIMEOUT).await {
            return Some((rtt, ProbeMethod::Icmp));
        }
        if let Some(rtt) = probe_tcp_rtt(ip, port, PROBE_TIMEOUT).await {
            return Some((rtt, ProbeMethod::Tcp));
        }
        None
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(rtt) = probe_icmp_linux(ip, seq, PROBE_TIMEOUT).await {
            return Some((rtt, ProbeMethod::Icmp));
        }
        if let Some(rtt) = probe_tcp_rtt(ip, port, PROBE_TIMEOUT).await {
            return Some((rtt, ProbeMethod::Tcp));
        }
        if let Some(rtt) = probe_udp_rtt(ip, port, PROBE_TIMEOUT).await {
            return Some((rtt, ProbeMethod::Udp));
        }
        None
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = seq;
        probe_tcp_rtt(ip, port, PROBE_TIMEOUT)
            .await
            .map(|rtt| (rtt, ProbeMethod::Tcp))
    }
}

async fn probe_tcp_rtt(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<u32> {
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => Some(start.elapsed().as_millis() as u32),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            // RST arrived from remote host, giving a valid RTT measurement.
            Some(start.elapsed().as_millis() as u32)
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
async fn probe_udp_rtt(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<u32> {
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(addr).await.ok()?;
    let start = Instant::now();
    socket.send(&ICMP_PAYLOAD_MAGIC).await.ok()?;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(timeout, socket.recv(&mut buf)).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis() as u32),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            // ICMP Port Unreachable maps to ConnectionRefused on connected UDP sockets.
            Some(start.elapsed().as_millis() as u32)
        }
        _ => None,
    }
}

#[cfg(windows)]
async fn probe_icmp_windows(ip: Ipv4Addr, timeout: Duration) -> Option<u32> {
    tokio::task::spawn_blocking(move || {
        use std::ffi::c_void;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::NetworkManagement::IpHelper::{
            IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
        };

        // IcmpSendEcho requires the IPv4 address in network byte order (u32::from_ne_bytes).
        let dest_addr = u32::from_ne_bytes(ip.octets());
        let timeout_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let payload = ICMP_PAYLOAD_MAGIC;
        let mut reply_buf = [0u8; 128];

        unsafe {
            let handle: HANDLE = IcmpCreateFile().ok()?;
            let result = IcmpSendEcho(
                handle,
                dest_addr,
                payload.as_ptr() as *const c_void,
                payload.len() as u16,
                None,
                reply_buf.as_mut_ptr() as *mut c_void,
                reply_buf.len() as u32,
                timeout_ms,
            );
            let _ = IcmpCloseHandle(handle);

            if result == 0 {
                return None;
            }
            let reply = &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY);
            if reply.Status != 0 {
                return None;
            }
            Some(reply.RoundTripTime)
        }
    })
    .await
    .ok()
    .flatten()
}

#[cfg(target_os = "linux")]
async fn probe_icmp_linux(ip: Ipv4Addr, seq: u16, timeout: Duration) -> Option<u32> {
    use std::mem::MaybeUninit;
    use socket2::{Domain, Protocol, Socket, Type};

    tokio::task::spawn_blocking(move || {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).ok()?;
        socket.set_read_timeout(Some(timeout)).ok()?;
        socket.set_write_timeout(Some(timeout)).ok()?;

        let target = SocketAddr::V4(SocketAddrV4::new(ip, 0));
        let id = (std::process::id() & 0xFFFF) as u16;
        let req = build_icmp_echo_request(id, seq, &ICMP_PAYLOAD_MAGIC);

        let start = Instant::now();
        socket.send_to(&req, &target.into()).ok()?;

        let mut buf = [MaybeUninit::<u8>::uninit(); 128];
        loop {
            if start.elapsed() >= timeout {
                return None;
            }
            let Ok((n, _from)) = socket.recv_from(&mut buf) else {
                return None;
            };
            let slice = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
            // Some kernels may include the IPv4 header; handle both raw and stripped ICMP.
            let icmp_offset = if slice.len() >= 20 && (slice[0] >> 4) == 4 {
                ((slice[0] & 0x0F) as usize) * 4
            } else {
                0
            };
            if icmp_offset <= slice.len()
                && parse_icmp_echo_reply(&slice[icmp_offset..], seq, &ICMP_PAYLOAD_MAGIC)
            {
                return Some(start.elapsed().as_millis() as u32);
            }
        }
    })
    .await
    .ok()
    .flatten()
}
