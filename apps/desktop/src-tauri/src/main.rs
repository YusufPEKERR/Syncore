#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = syncore_desktop_lib::run() {
        eprintln!("syncore desktop failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
