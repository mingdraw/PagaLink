#![forbid(unsafe_code)]

fn main() {
    // The TLS frame readers now share this runtime with the IPC pumps.
    pagalink_session::run_with_workers(&pagalink_atrust::ATrust, 3)
}
