//! Kill switch: Windows Filtering Platform rules held by a dynamic session.
//!
//! Rules vanish when the session closes, including after a crash. That avoids
//! locking the user out of the network, at the cost of no protection while
//! the service is not running.

use std::io;
use std::path::Path;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::check;

const SUBLAYER: GUID = GUID::from_u128(0x3b1f_6a52_0c7e_4d0b_9a55_e2c4_1f86_7d13);

const V4_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
];
const V6_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

const UDP: u8 = 17;
const TCP: u8 = 6;
const ICMPV6: u8 = 58;

// Higher weight wins inside the sublayer.
const W_LOOPBACK: u8 = 15;
const W_SERVICE: u8 = 14;
const W_TUN: u8 = 13;
const W_DNS_BLOCK: u8 = 12;
const W_SYSTEM: u8 = 11;
const W_LAN: u8 = 10;
const W_BLOCK: u8 = 0;

pub struct KillSwitch {
    engine: HANDLE,
}

// SAFETY: the engine handle may be used from any thread.
unsafe impl Send for KillSwitch {}
// SAFETY: methods take `&mut self` or only read the handle.
unsafe impl Sync for KillSwitch {}

struct AppId(*mut FWP_BYTE_BLOB);

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: allocated by FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

impl KillSwitch {
    /// Blocks everything except loopback, `service`, DHCP, neighbour discovery
    /// and, if asked, the local network. Applied as a single transaction.
    pub fn enable(service: &Path, allow_lan: bool) -> io::Result<Self> {
        let mut name = crate::wide("VPN kill switch");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            // Wait for another program's transaction instead of failing.
            txnWaitTimeoutInMSec: 5_000,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        // SAFETY: all pointers are valid for the duration of the call.
        unsafe {
            check(FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            ))?;
        }
        // From here on, dropping `this` removes everything.
        let this = Self { engine };
        this.transaction(|| this.add_base(service, allow_lan))?;
        Ok(this)
    }

    /// Opens the TUN adapter for everybody, once it exists.
    pub fn allow_tun(&self, luid: u64) -> io::Result<()> {
        self.transaction(|| {
            let mut value = luid;
            for layer in V4_LAYERS.iter().chain(&V6_LAYERS) {
                let cond = condition(
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint64: &raw mut value,
                        },
                    },
                );
                self.add(layer, W_TUN, true, &mut [cond])?;
            }
            Ok(())
        })
    }

    fn transaction(&self, f: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        // SAFETY: `engine` is open for the lifetime of `self`.
        unsafe {
            check(FwpmTransactionBegin0(self.engine, 0))?;
            match f() {
                Ok(()) => check(FwpmTransactionCommit0(self.engine)),
                Err(e) => {
                    FwpmTransactionAbort0(self.engine);
                    Err(e)
                }
            }
        }
    }

    fn add_base(&self, service: &Path, allow_lan: bool) -> io::Result<()> {
        let mut name = crate::wide("VPN kill switch");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            weight: u16::MAX,
            ..Default::default()
        };
        // SAFETY: `sublayer` and the strings it points to outlive the call.
        unsafe { check(FwpmSubLayerAdd0(self.engine, &sublayer, None))? };

        let path = crate::wide(service);
        let mut app = AppId(std::ptr::null_mut());
        // SAFETY: null-terminated path and a valid output pointer.
        unsafe { check(FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut app.0))? };

        for layer in V4_LAYERS.iter().chain(&V6_LAYERS) {
            self.add(
                layer,
                W_LOOPBACK,
                true,
                &mut [condition(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    uint32(FWP_CONDITION_FLAG_IS_LOOPBACK),
                )],
            )?;
            self.add(
                layer,
                W_SERVICE,
                true,
                &mut [condition(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app.0 },
                    },
                )],
            )?;
            // Wins over the local network rule: a router's DNS is a leak too.
            for proto in [UDP, TCP] {
                self.add(
                    layer,
                    W_DNS_BLOCK,
                    false,
                    &mut [protocol(proto), remote_port(53)],
                )?;
            }
            self.add(layer, W_BLOCK, false, &mut [])?;
        }

        // DHCP and DHCPv6.
        for layer in &V4_LAYERS {
            self.add(
                layer,
                W_SYSTEM,
                true,
                &mut [protocol(UDP), local_port(68), remote_port(67)],
            )?;
        }
        for layer in &V6_LAYERS {
            self.add(
                layer,
                W_SYSTEM,
                true,
                &mut [protocol(UDP), local_port(546), remote_port(547)],
            )?;
            // Neighbour discovery: router and neighbour messages, redirect.
            // For ICMP the port fields hold the message type and code.
            for kind in 133..=137 {
                self.add(
                    layer,
                    W_SYSTEM,
                    true,
                    &mut [protocol(ICMPV6), local_port(kind), remote_port(0)],
                )?;
            }
        }

        if allow_lan {
            self.add_lan()?;
        }
        Ok(())
    }

    fn add_lan(&self) -> io::Result<()> {
        const V4: [([u8; 4], u8); 6] = [
            ([10, 0, 0, 0], 8),
            ([172, 16, 0, 0], 12),
            ([192, 168, 0, 0], 16),
            ([169, 254, 0, 0], 16),
            // Local multicast (mDNS, SSDP) and broadcast.
            ([224, 0, 0, 0], 4),
            ([255, 255, 255, 255], 32),
        ];
        const V6: [(u8, u8, u8); 3] = [(0xfe, 0x80, 10), (0xfc, 0, 7), (0xff, 0, 8)];

        for (net, prefix) in V4 {
            let mut range = FWP_V4_ADDR_AND_MASK {
                addr: u32::from_be_bytes(net),
                mask: u32::MAX << (32 - prefix),
            };
            for layer in &V4_LAYERS {
                let value = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &raw mut range,
                    },
                };
                let cond = condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, value);
                self.add(layer, W_LAN, true, &mut [cond])?;
            }
        }
        for (a, b, prefix) in V6 {
            let mut range = FWP_V6_ADDR_AND_MASK {
                prefixLength: prefix,
                ..Default::default()
            };
            range.addr[..2].copy_from_slice(&[a, b]);
            for layer in &V6_LAYERS {
                let value = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &raw mut range,
                    },
                };
                let cond = condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, value);
                self.add(layer, W_LAN, true, &mut [cond])?;
            }
        }
        Ok(())
    }

    fn add(
        &self,
        layer: &GUID,
        weight: u8,
        permit: bool,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> io::Result<()> {
        let mut name = crate::wide("VPN kill switch");
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            layerKey: *layer,
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: if permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: the filter, its conditions and everything they point to are
        // alive for the duration of the call, which copies them.
        unsafe { check(FwpmFilterAdd0(self.engine, &filter, None, None)) }
    }
}

impl Drop for KillSwitch {
    fn drop(&mut self) {
        // SAFETY: closing a dynamic session removes all of its objects.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

fn condition(
    field: GUID,
    match_type: FWP_MATCH_TYPE,
    value: FWP_CONDITION_VALUE0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: value,
    }
}

fn uint16(v: u16) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: v },
    }
}

fn uint32(v: u32) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint32: v },
    }
}

fn protocol(p: u8) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_PROTOCOL,
        FWP_MATCH_EQUAL,
        FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: p },
        },
    )
}

fn local_port(p: u16) -> FWPM_FILTER_CONDITION0 {
    condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, uint16(p))
}

fn remote_port(p: u16) -> FWPM_FILTER_CONDITION0 {
    condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, uint16(p))
}
