//! Windows: the options through Winsock, the silence through the Windows Filtering Platform.
//!
//! Not with a rule of Windows Firewall: that one leaves traffic within the computer alone. The filters
//! belong to a dynamic session, so the system takes them away when this process ends, however it ends.

use std::net::{Ipv4Addr, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT8,
    FWP_UINT16, FWP_UINT32, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER_CONDITION0,
    FWPM_FILTER0, FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
    FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmSubLayerAdd0,
};
use windows_sys::Win32::Networking::WinSock::{
    IPPROTO_TCP, SO_KEEPALIVE, SOCKET, SOL_SOCKET, TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL,
    TCP_MAXRT, getsockopt, setsockopt,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use crate::{OptionName, Setting};

/// Level and number of an option. All of them take a DWORD; the times are seconds.
fn number(name: OptionName) -> (i32, i32) {
    match name {
        OptionName::KeepAlive => (SOL_SOCKET, SO_KEEPALIVE),
        OptionName::Idle => (IPPROTO_TCP, TCP_KEEPIDLE),
        OptionName::Interval => (IPPROTO_TCP, TCP_KEEPINTVL),
        OptionName::Count => (IPPROTO_TCP, TCP_KEEPCNT),
        OptionName::Unanswered => (IPPROTO_TCP, TCP_MAXRT),
    }
}

pub fn set(stream: &TcpStream, (name, value): Setting) -> std::io::Result<()> {
    let (level, option) = number(name);
    // SAFETY: a socket that is open, and a number with its size.
    let result = unsafe {
        setsockopt(
            stream.as_raw_socket() as SOCKET,
            level,
            option,
            (&raw const value).cast(),
            4,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub fn get(stream: &TcpStream, name: OptionName) -> std::io::Result<u32> {
    let (level, option) = number(name);
    let (mut value, mut size) = (0_u32, 4_i32);
    // SAFETY: a socket that is open, and room with its size.
    let result = unsafe {
        getsockopt(
            stream.as_raw_socket() as SOCKET,
            level,
            option,
            (&raw mut value).cast(),
            &mut size,
        )
    };
    if result == 0 {
        Ok(value)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// While this lives, no TCP segment from this address and port arrives, and none that was sent to that port
/// from this address.
pub struct Silence {
    engine: HANDLE,
}

fn check(code: u32, step: &str) -> Result<(), String> {
    match code {
        0 => Ok(()),
        // 5: not an administrator.
        _ => Err(format!(
            "{step}: code {code:#x}, {}",
            std::io::Error::from_raw_os_error(code.cast_signed())
        )),
    }
}

fn condition(field: GUID, kind: i32, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

/// Ours alone; made for this program.
const SUBLAYER: GUID = GUID::from_u128(0x6f0c0b52_2d0e_4c5b_9f6e_0a57a3c1e4d1);

impl Silence {
    pub fn new(address: Ipv4Addr, port: u16) -> Result<Self, String> {
        let mut name: Vec<u16> = "asya-measure".encode_utf16().chain([0]).collect();
        // SAFETY: all zero is a valid structure: nothing but the flag is said.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = name.as_mut_ptr();
        let mut engine = null_mut();
        // SAFETY: this computer, the user's own identity, a place for the handle.
        let code =
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) };
        check(code, "FwpmEngineOpen0")?;
        let silence = Self { engine };

        // SAFETY: all zero is a valid structure.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.weight = u16::MAX;
        // SAFETY: an open session and a structure that lives until the call returns.
        check(
            unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) },
            "FwpmSubLayerAdd0",
        )?;

        // Only what arrives is dropped. What is sent leaves the sender's stack as always, so the sender
        // learns nothing, just as when a cable is cut somewhere on the way.
        for field in [FWPM_CONDITION_IP_REMOTE_PORT, FWPM_CONDITION_IP_LOCAL_PORT] {
            let mut conditions = [
                condition(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_UINT8,
                    FWP_CONDITION_VALUE0_0 {
                        uint8: IPPROTO_TCP as u8,
                    },
                ),
                // In the order of this computer, not of the network.
                condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 {
                        uint32: u32::from(address),
                    },
                ),
                condition(field, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port }),
            ];
            // SAFETY: all zero is a valid structure: no provider, and a weight the system chooses.
            let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
            filter.displayData.name = name.as_mut_ptr();
            filter.layerKey = FWPM_LAYER_INBOUND_TRANSPORT_V4;
            filter.subLayerKey = SUBLAYER;
            filter.numFilterConditions = conditions.len() as u32;
            filter.filterCondition = conditions.as_mut_ptr();
            filter.action.r#type = FWP_ACTION_BLOCK;
            let mut id = 0;
            // SAFETY: an open session and structures that live until the call returns.
            check(
                unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), &mut id) },
                "FwpmFilterAdd0",
            )?;
        }
        Ok(silence)
    }
}

impl Drop for Silence {
    fn drop(&mut self) {
        // SAFETY: the session of this value; its filters go with it.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

/// Nothing outlives the process here.
pub fn cleanup() -> Result<(), String> {
    Ok(())
}
