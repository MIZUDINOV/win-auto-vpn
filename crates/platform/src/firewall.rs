//! A Windows Defender Firewall rule that lets the network stack hand direct
//! TCP connections to our listener on the TUN adapter.

use std::io;
use std::net::IpAddr;
use std::path::Path;

use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_IP_PROTOCOL_TCP,
    NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::core::BSTR;

const RULE_NAME: &str = "VPN Service: direct TCP";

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

/// Allows TCP from each made-up peer to its listener, for this program only.
pub fn allow_listener(program: &Path, pairs: &[(IpAddr, IpAddr)]) -> io::Result<()> {
    let _com = Com::new()?;
    let list = |f: fn(&(IpAddr, IpAddr)) -> IpAddr| {
        let all: Vec<_> = pairs.iter().map(|p| f(p).to_string()).collect();
        BSTR::from(all.join(","))
    };
    // SAFETY: plain COM calls on interfaces owned by this function.
    unsafe {
        let rules = rules()?;
        // Rules are not unique by name, so an old copy goes first.
        let _ = rules.Remove(&BSTR::from(RULE_NAME));
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
        rule.SetName(&BSTR::from(RULE_NAME))?;
        rule.SetApplicationName(&BSTR::from(program.to_string_lossy().as_ref()))?;
        rule.SetProtocol(NET_FW_IP_PROTOCOL_TCP.0)?;
        rule.SetLocalAddresses(&list(|p| p.0))?;
        rule.SetRemoteAddresses(&list(|p| p.1))?;
        rule.SetDirection(NET_FW_RULE_DIR_IN)?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
        rule.SetAction(NET_FW_ACTION_ALLOW)?;
        rule.SetEnabled(VARIANT_TRUE)?;
        rules.Add(&rule)?;
    }
    Ok(())
}

pub fn remove_rule() -> io::Result<()> {
    let _com = Com::new()?;
    // SAFETY: as above.
    unsafe { rules()?.Remove(&BSTR::from(RULE_NAME))? };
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
