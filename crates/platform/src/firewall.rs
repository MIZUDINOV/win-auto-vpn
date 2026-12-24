//! Windows Defender Firewall rules that let direct connections reach the
//! service.

use std::io;
use std::net::IpAddr;
use std::path::Path;

use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_IP_PROTOCOL_TCP,
    NET_FW_IP_PROTOCOL_UDP, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::core::BSTR;

const TCP_RULE: &str = "VPN Service: direct TCP";
const UDP_RULE: &str = "VPN Service: direct UDP";

struct Com;

impl Com {
    fn new() -> io::Result<Self> {
        // SAFETY: balanced by CoUninitialize in `drop` on the same thread.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        Ok(Self)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: `new` succeeded on this thread.
        unsafe { CoUninitialize() };
    }
}

/// Adds both rules for `program`, which is this service:
///
/// - TCP from each made-up peer to its listener;
/// - UDP from anywhere, because other players may be the first to send. The
///   packets then go through the TUN adapter, where the firewall applies the
///   game's own rules to them.
pub fn allow(program: &Path, listeners: &[(IpAddr, IpAddr)]) -> io::Result<()> {
    let _com = Com::new()?;
    let list = |f: fn(&(IpAddr, IpAddr)) -> IpAddr| {
        let all: Vec<_> = listeners.iter().map(|p| f(p).to_string()).collect();
        all.join(",")
    };
    let tcp = Some((list(|p| p.0), list(|p| p.1)));
    // SAFETY: COM is initialised on this thread for the whole block.
    unsafe {
        let rules = rules()?;
        add(&rules, TCP_RULE, program, NET_FW_IP_PROTOCOL_TCP.0, tcp)?;
        add(&rules, UDP_RULE, program, NET_FW_IP_PROTOCOL_UDP.0, None)
    }
}

/// # Safety
/// COM must be initialised on this thread.
unsafe fn add(
    rules: &INetFwRules,
    name: &str,
    program: &Path,
    protocol: i32,
    addresses: Option<(String, String)>,
) -> io::Result<()> {
    // SAFETY: plain COM calls on live interfaces; the caller initialised COM.
    unsafe {
        // Rules are not unique by name, so an old copy goes first.
        let _ = rules.Remove(&BSTR::from(name));
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
        rule.SetName(&BSTR::from(name))?;
        rule.SetApplicationName(&BSTR::from(program.to_string_lossy().as_ref()))?;
        rule.SetProtocol(protocol)?;
        if let Some((local, remote)) = addresses {
            rule.SetLocalAddresses(&BSTR::from(local))?;
            rule.SetRemoteAddresses(&BSTR::from(remote))?;
        }
        rule.SetDirection(NET_FW_RULE_DIR_IN)?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
        rule.SetAction(NET_FW_ACTION_ALLOW)?;
        rule.SetEnabled(VARIANT_TRUE)?;
        rules.Add(&rule)?;
    }
    Ok(())
}

pub fn remove_rules() -> io::Result<()> {
    let _com = Com::new()?;
    // SAFETY: COM is initialised on this thread for the whole block.
    unsafe {
        let rules = rules()?;
        let tcp = rules.Remove(&BSTR::from(TCP_RULE));
        rules.Remove(&BSTR::from(UDP_RULE))?;
        tcp?;
    }
    Ok(())
}

/// # Safety
/// COM must be initialised on this thread.
unsafe fn rules() -> io::Result<INetFwRules> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        Ok(policy.Rules()?)
    }
}
