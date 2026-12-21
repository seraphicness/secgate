//! The proto-scan plugin program. See the library for what it recognises.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    secgate_plugin::main(proto_scan::ProtoScan)
}
