//! The VPN service. Runs as SYSTEM and does all work that needs privileges.

mod app;
mod games;
mod server;
mod store;
mod vpn;

use std::ffi::OsString;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::oneshot;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use store::Store;

const SERVICE_NAME: &str = "VpnService";
const ALLOW_FLAG: &str = "--allow-network-changes";
const BACKGROUND_FLAG: &str = "--background";
const LOG_NAME: &str = "service";

const HELP: &str = "\
Служба VPN. Обычно её запускает диспетчер служб Windows (аргумент --service).

  --allow-network-changes   запустить в этой консоли, нужны права администратора
  --allow-network-changes --background
                            так службу запускает окно программы: журнал пишется
                            в папку logs рядом, без окна и VPN служба сама завершится

В этом режиме программа меняет маршруты, DNS и правила фильтрации трафика.
Без аргументов она ничего не делает.";

define_windows_service!(ffi_service_main, service_main);

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        // Fails unless the process was started by the service manager.
        ["--service"] => {
            service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(io::Error::other)
        }
        [ALLOW_FLAG] => run_in_console(),
        [ALLOW_FLAG, BACKGROUND_FLAG] => run_in_background(),
        _ => {
            println!("{HELP}");
            Ok(())
        }
    }
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

fn run_in_console() -> io::Result<()> {
    vpn_log::to_console();
    let store = Store::open()?;
    let (stop, stopped) = oneshot::channel();
    let result = runtime()?.block_on(async {
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = stop.send(());
        });
        app::run(store, stopped, false).await
    });
    log_end(&result);
    result
}

/// Started by the interface. Nobody sees this process, so it ends by itself
/// once it has neither a client nor a VPN to keep up.
fn run_in_background() -> io::Result<()> {
    // First of all, so that every later failure can be found in the log.
    let logged = vpn_log::dir_beside_exe().and_then(|dir| vpn_log::to_file(&dir, LOG_NAME));
    let result = (|| {
        let store = Store::open()?;
        if let Err(e) = logged {
            vpn_log::to_file(&store.log_dir(), LOG_NAME)?;
            tracing::warn!("cannot write next to the program: {e}");
        }
        // Dropping the sender would count as a request to stop.
        let (_stop, stopped) = oneshot::channel();
        runtime()?.block_on(app::run(store, stopped, true))
    })();
    log_end(&result);
    result
}

fn log_end(result: &io::Result<()>) {
    match result {
        Ok(()) => tracing::info!("service stopped"),
        Err(e) => tracing::error!("service failed: {e}"),
    }
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_as_service() {
        tracing::error!("service failed: {e}");
    }
}

fn run_as_service() -> Result<(), Box<dyn std::error::Error>> {
    let (stop, stopped) = oneshot::channel();
    let stop = Mutex::new(Some(stop));
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Ok(mut s) = stop.lock()
                && let Some(s) = s.take()
            {
                let _ = s.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let report = |state, exit_code| {
        let running = state == ServiceState::Running;
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(20),
            process_id: None,
        })
    };
    report(ServiceState::StartPending, 0)?;
    let result = (|| {
        let store = Store::open()?;
        vpn_log::to_file(&store.log_dir(), LOG_NAME)?;
        let runtime = runtime()?;
        report(ServiceState::Running, 0).map_err(io::Error::other)?;
        runtime.block_on(app::run(store, stopped, false))
    })();
    log_end(&result);
    // A non-zero code lets the service manager restart the service.
    report(ServiceState::Stopped, u32::from(result.is_err()))?;
    Ok(result?)
}
