mod commands;
mod security;
mod sidecar;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use security::DesktopSecurityState;
use sidecar::{SidecarManager, DEFAULT_STARTUP_TIMEOUT};
use tauri::{Manager, RunEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitAction {
    AllowExit,
    PreventAndSpawnCleanup,
    PreventOnly,
}

struct ExitCoordinator {
    shutdown_started: AtomicBool,
    shutdown_done: AtomicBool,
}

impl ExitCoordinator {
    fn new() -> Self {
        Self {
            shutdown_started: AtomicBool::new(false),
            shutdown_done: AtomicBool::new(false),
        }
    }

    fn on_exit_requested(&self, needs_shutdown: bool) -> ExitAction {
        if self.shutdown_done.load(Ordering::Acquire) {
            return ExitAction::AllowExit;
        }
        if needs_shutdown {
            if !self.shutdown_started.swap(true, Ordering::AcqRel) {
                ExitAction::PreventAndSpawnCleanup
            } else {
                ExitAction::PreventOnly
            }
        } else {
            ExitAction::AllowExit
        }
    }

    fn mark_cleanup_done(&self) {
        self.shutdown_done.store(true, Ordering::Release);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let security_state =
        DesktopSecurityState::new().expect("failed to initialize desktop security state");
    let sidecar_manager =
        Arc::new(SidecarManager::new().expect("failed to initialize sidecar manager"));

    let manager_for_setup = Arc::clone(&sidecar_manager);
    let manager_for_exit = Arc::clone(&sidecar_manager);
    let exit_coordinator = Arc::new(ExitCoordinator::new());

    let app = tauri::Builder::default()
        .manage(security_state)
        .manage(sidecar_manager)
        .setup(move |app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("cloudlog-lens-desktop"));
            // Synchronously register startup intent before spawning the worker so an
            // immediate ExitRequested never observes `needs_shutdown() == false`.
            if manager_for_setup.reserve_startup().is_ok() {
                let app_handle = app.handle().clone();
                let manager = Arc::clone(&manager_for_setup);
                std::thread::spawn(move || {
                    let security = app_handle.state::<DesktopSecurityState>();
                    if let Err(err) =
                        manager.start_reserved(&security, &data_dir, DEFAULT_STARTUP_TIMEOUT)
                    {
                        eprintln!("CloudLog Lens sidecar startup failed: {err}");
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard_summary,
            commands::list_jobs,
            commands::list_findings,
            commands::list_job_events,
            commands::list_job_findings,
            commands::upload_log,
        ])
        .build(tauri::generate_context!())
        .expect("error while building CloudLog Lens desktop application");

    app.run(move |app_handle, event| match event {
        RunEvent::ExitRequested { api, .. } => {
            match exit_coordinator.on_exit_requested(manager_for_exit.needs_shutdown()) {
                ExitAction::AllowExit => {}
                ExitAction::PreventOnly => {
                    api.prevent_exit();
                }
                ExitAction::PreventAndSpawnCleanup => {
                    api.prevent_exit();
                    let manager = Arc::clone(&manager_for_exit);
                    let coordinator = Arc::clone(&exit_coordinator);
                    let handle = app_handle.clone();
                    std::thread::spawn(move || {
                        manager.shutdown();
                        coordinator.mark_cleanup_done();
                        handle.exit(0);
                    });
                }
            }
        }
        RunEvent::Exit => {
            // Fallback for macOS Cmd+Q / NSApplication::terminate when ExitRequested
            // is bypassed; no-op when ExitRequested cleanup already completed.
            if manager_for_exit.needs_shutdown() {
                manager_for_exit.shutdown();
                exit_coordinator.mark_cleanup_done();
            }
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn repeated_exit_requests_spawn_single_cleanup_worker_and_single_final_exit() {
        let mgr = Arc::new(SidecarManager::new().expect("mgr"));
        mgr.reserve_startup().expect("reserve_startup");

        let coordinator = Arc::new(ExitCoordinator::new());
        let worker_spawns = Arc::new(AtomicUsize::new(0));
        let exit_calls = Arc::new(AtomicUsize::new(0));
        let (worker_started_tx, worker_started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));

        let mut handles = Vec::new();
        for _ in 0..3 {
            match coordinator.on_exit_requested(mgr.needs_shutdown()) {
                ExitAction::PreventAndSpawnCleanup => {
                    worker_spawns.fetch_add(1, Ordering::SeqCst);
                    let mgr_c = Arc::clone(&mgr);
                    let coord_c = Arc::clone(&coordinator);
                    let exits_c = Arc::clone(&exit_calls);
                    let started_tx = worker_started_tx.clone();
                    let rx_holder = Arc::clone(&release_rx);
                    handles.push(std::thread::spawn(move || {
                        let _ = started_tx.send(());
                        if let Some(rx) = rx_holder.lock().unwrap().take() {
                            let _ = rx.recv();
                        }
                        mgr_c.shutdown();
                        coord_c.mark_cleanup_done();
                        exits_c.fetch_add(1, Ordering::SeqCst);
                    }));
                }
                ExitAction::PreventOnly => {
                    // Repeated exit request while cleanup is active: prevented, no new worker.
                }
                ExitAction::AllowExit => panic!("exit should be prevented until cleanup completes"),
            }
        }

        worker_started_rx.recv().unwrap();
        // Even while cleanup is still running, another ExitRequested only prevents exit.
        assert_eq!(
            coordinator.on_exit_requested(mgr.needs_shutdown()),
            ExitAction::PreventOnly
        );
        assert_eq!(worker_spawns.load(Ordering::SeqCst), 1);

        release_tx.send(()).unwrap();
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(worker_spawns.load(Ordering::SeqCst), 1);
        assert_eq!(exit_calls.load(Ordering::SeqCst), 1);
        // Once cleanup is marked done, the final exit(0) triggers ExitRequested -> AllowExit.
        assert_eq!(
            coordinator.on_exit_requested(mgr.needs_shutdown()),
            ExitAction::AllowExit
        );
    }
}
