//! Test suite for CSRSS and Services implementation
//!
//! Verifies the functionality of task P2.1:
//! - CSRSS session management
//! - CSRSS console I/O
//! - CSRSS process notifications
//! - Services dependency management
//! - Services process lifecycle
//! - IPC communication

#[cfg(test)]
mod tests {
    use crate::servers::{csrss, services};
    use alloc::{string::String, vec::Vec};

    // CSRSS and SCM state is process-global; parallel tests calling
    // `csrss::init()` would reset statistics out from under each other.
    static CSRSS_TEST_MUTEX: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    struct CsrssTestGuard;

    impl CsrssTestGuard {
        fn new() -> Self {
            while CSRSS_TEST_MUTEX
                .compare_exchange_weak(
                    false,
                    true,
                    core::sync::atomic::Ordering::Acquire,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_err()
            {
                core::hint::spin_loop();
            }
            CsrssTestGuard
        }
    }

    impl Drop for CsrssTestGuard {
        fn drop(&mut self) {
            CSRSS_TEST_MUTEX.store(false, core::sync::atomic::Ordering::Release);
        }
    }

    #[test]
    fn test_csrss_session_management() {
        let _guard = CsrssTestGuard::new();
        // Initialize CSRSS
        csrss::init();

        // create additional sessions
        assert!(csrss::create_session(2));
        assert!(csrss::create_session(3));

        // Verify session retrieval
        assert!(csrss::get_session(0).is_some());
        assert!(csrss::get_session(1).is_some());
        assert!(csrss::get_session(2).is_some());
        assert!(csrss::get_session(3).is_some());

        // Destroy a session
        assert!(csrss::destroy_session(3));
        assert!(csrss::get_session(3).is_none());
    }

    #[test]
    fn test_csrss_console_management() {
        let _guard = CsrssTestGuard::new();
        csrss::init();

        // Allocate console for a process
        let console_handle = csrss::alloc_console(1000, 0);
        assert_ne!(console_handle, 0);

        // Set console mode
        assert!(csrss::set_console_mode(console_handle, 0x0001));

        // Get console mode
        let mode = csrss::get_console_mode(console_handle);
        assert_eq!(mode, Some(0x0001));

        // Free console
        assert!(csrss::free_console(console_handle));
    }

    #[test]
    fn test_csrss_process_notification() {
        let _guard = CsrssTestGuard::new();
        csrss::init();

        // Notify of process creation
        csrss::notify_process_created(1234, 1000, 0, "test.exe");

        // Notify of thread creation
        csrss::notify_thread_created(1234, 5678);

        // Get statistics
        let (session_count, notification_count, _api_port) = csrss::get_statistics();
        assert!(session_count >= 2);
        assert!(notification_count >= 1);
    }

    #[test]
    fn test_csrss_win32_connection() {
        let _guard = CsrssTestGuard::new();
        csrss::init();

        // A process must already be registered in the CSRSS process list before
        // it can attach to the Win32 subsystem: CSRSS creates the CSR_PROCESS
        // record when it is notified of process creation, and the win32k
        // connection (ReactOS: win32k/ssinit.c UserInitProcess) operates on that
        // existing record. Connecting an unregistered process must fail.
        assert!(!csrss::connect_to_win32(1000, 0));
        assert!(csrss::notify_process_created(1000, 0, 0, "csrss_test.exe"));

        // Connect process to Win32 subsystem
        assert!(csrss::connect_to_win32(1000, 0));
    }

    #[test]
    fn test_services_initialization() {
        let _guard = CsrssTestGuard::new();
        // Initialize SCM
        services::init();

        // Verify default services are registered
        let all_services = services::list_services();
        assert!(all_services.len() > 0);

        // Check for specific core services
        let service_names: Vec<String> = all_services.iter().map(|(n, _)| n.clone()).collect();
        assert!(service_names.iter().any(|n| n == "RpcSs"));
        assert!(service_names.iter().any(|n| n == "EventSystem"));
        assert!(service_names.iter().any(|n| n == "CryptSvc"));
    }

    #[test]
    fn test_services_control() {
        let _guard = CsrssTestGuard::new();
        services::init();

        // Open a service
        let handle = services::open_service("RpcSs");
        assert!(handle.is_some());

        let idx = handle.unwrap();

        // Query service configuration
        let config = services::query_service_config(idx);
        assert!(config.is_some());

        // Query service status
        let status = services::query_service_status("RpcSs");
        assert!(status.is_some());
    }

    #[test]
    fn test_services_enumeration() {
        let _guard = CsrssTestGuard::new();
        services::init();

        // Enumerate services by type
        let share_process_services =
            services::enumerate_services(services::ServiceType::ShareProcess);
        assert!(share_process_services.len() > 0);

        // Enumerate services by state
        let stopped_services =
            services::enumerate_services_by_state(services::ServiceState::Stopped);
        assert!(stopped_services.len() > 0);
    }

    #[test]
    fn test_services_dependency_management() {
        let _guard = CsrssTestGuard::new();
        services::init();

        assert!(!services::check_dependencies("RpcSs"));

        let handlers = ["RpcEptMapper", "DcomLaunch"].map(|name| {
            let name: Vec<u16> = name.encode_utf16().collect();
            services::register_service_ctrl_handler(&name, |_| 0).unwrap()
        });
        let running = services::ServiceStatus {
            current_state: services::ServiceState::Running,
            ..services::ServiceStatus::new()
        };
        assert!(services::set_service_status(handlers[0], running));
        assert!(!services::check_dependencies("RpcSs"));
        assert!(services::set_service_status(handlers[1], running));
        assert!(services::check_dependencies("RpcSs"));

        for handler in handlers {
            assert!(services::set_service_status(
                handler,
                services::ServiceStatus::new()
            ));
        }
        assert!(!services::check_dependencies("RpcSs"));
    }

    #[test]
    fn test_services_process_management() {
        let _guard = CsrssTestGuard::new();
        services::init();

        // create a control pipe for a service
        let pipe = services::create_service_pipe("RpcSs");
        assert!(pipe.is_some());
    }

    #[test]
    fn test_services_query_info() {
        let _guard = CsrssTestGuard::new();
        services::init();

        // Query detailed service information
        let info = services::query_service_info("RpcSs");
        assert!(info.is_some());

        let service_info = info.unwrap();
        assert_eq!(service_info.name.trim_end_matches('\0'), "RpcSs");
        assert_eq!(
            service_info.service_type,
            services::ServiceType::ShareProcess
        );
    }

    #[test]
    fn test_services_query_all() {
        let _guard = CsrssTestGuard::new();
        services::init();

        // Query all services
        let all_services = services::query_all_services();
        assert!(all_services.len() > 0);

        // Verify structure
        for (name, state, _pid) in all_services.iter() {
            assert!(!name.is_empty());
            // State should be valid
            let _ = state;
        }
    }

    #[test]
    fn test_service_control_handler() {
        let _guard = CsrssTestGuard::new();
        services::init();

        // Register a test service control handler
        fn test_handler(_control: u32) -> u32 {
            1 // Return success
        }

        let service_name: Vec<u16> = "Nt61CsrssServiceControlFixture".encode_utf16().collect();
        let idx = services::register_service_ctrl_handler(&service_name, test_handler);
        assert!(idx.is_some());

        let handle_idx = idx.unwrap();

        // Set service status
        let mut status = services::ServiceStatus::new();
        status.current_state = services::ServiceState::Running;
        assert!(services::set_service_status(handle_idx, status));

        // Query service status
        let queried = services::query_service_status_ex(handle_idx);
        assert!(queried.is_some());
        assert_eq!(
            queried.unwrap().current_state,
            services::ServiceState::Running
        );

        // Dispatch control code
        let result = services::dispatch_service_control(&service_name, 0x04);
        assert_eq!(result, 1);
    }

    #[test]
    fn test_integration_csrss_services() {
        let _guard = CsrssTestGuard::new();
        // Initialize both subsystems
        csrss::init();
        services::init();

        // Verify CSRSS statistics
        let (session_count, _notif_count, api_port) = csrss::get_statistics();
        assert!(session_count >= 2);
        assert!(api_port > 0);

        // Verify Services statistics
        let all_services = services::list_services();
        assert!(all_services.len() > 0);

        // Simulate a process connecting to CSRSS and starting a service
        let console = csrss::alloc_console(2000, 0);
        assert_ne!(console, 0);

        // Register the process first (CSR process-creation notification), then
        // attach it to the Win32 subsystem.
        assert!(csrss::notify_process_created(2000, 1000, 0, "services.exe"));

        let win32_connected = csrss::connect_to_win32(2000, 0);
        assert!(win32_connected);

        // Verify the notification was recorded
        let (_sessions, notifications, _port) = csrss::get_statistics();
        assert!(notifications >= 1);
    }
}

/// Run all CSRSS and Services tests
use crate::servers::{csrss, services};

pub fn run_tests() -> bool {
    // In a real implementation, this would run the test suite
    // For now, just verify basic initialization
    csrss::init();
    services::init();

    let (session_count, _notif, _port) = csrss::get_statistics();
    let all_services = services::list_services();

    session_count >= 2 && !all_services.is_empty()
}
