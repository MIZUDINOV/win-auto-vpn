//! Process start and exit events from the kernel's ETW provider.
//!
//! Events arrive with up to about a second of delay, so connection routing
//! never waits for them: it queries unknown processes directly.

use std::io;

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{UserTrace, stop_trace_by_name};

const KERNEL_PROCESS: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const KEYWORD_PROCESS: u64 = 0x10;
const EVENT_START: u16 = 1;
const EVENT_STOP: u16 = 2;
const TRACE_NAME: &str = "VpnServiceProcessTrace";

#[derive(Debug, Clone, Copy)]
pub enum ProcessEvent {
    Started { pid: u32, parent: u32 },
    Exited { pid: u32 },
}

/// Stops the trace when dropped.
pub struct ProcessMonitor(#[allow(dead_code)] UserTrace);

impl ProcessMonitor {
    /// `on_event` runs on the trace thread and must not block for long.
    pub fn start(on_event: impl Fn(ProcessEvent) + Send + Sync + 'static) -> io::Result<Self> {
        // A trace outlives a crashed process and would block the name.
        let _ = stop_trace_by_name(TRACE_NAME);
        let callback = move |record: &EventRecord, schemas: &SchemaLocator| {
            let id = record.event_id();
            if id != EVENT_START && id != EVENT_STOP {
                return;
            }
            let Ok(schema) = schemas.event_schema(record) else {
                return;
            };
            let parser = Parser::create(record, &schema);
            let Ok(pid) = parser.try_parse::<u32>("ProcessID") else {
                return;
            };
            if id == EVENT_STOP {
                on_event(ProcessEvent::Exited { pid });
            } else {
                let parent = parser.try_parse("ParentProcessID").unwrap_or(0);
                on_event(ProcessEvent::Started { pid, parent });
            }
        };
        let provider = Provider::by_guid(KERNEL_PROCESS)
            .any(KEYWORD_PROCESS)
            .add_callback(callback)
            .build();
        UserTrace::new()
            .named(TRACE_NAME.into())
            .enable(provider)
            .start_and_process()
            .map(Self)
            .map_err(|e| io::Error::other(format!("ETW: {e:?}")))
    }
}
