//! The service's log is a file, and its disk can be full.

#[test]
fn a_log_that_cannot_be_written_does_not_end_the_program() {
    let kite = env!("CARGO_BIN_EXE_kite");
    // Open for reading only, so that every write to it fails.
    let log = std::fs::File::open(kite).unwrap();
    let ended = std::process::Command::new(kite)
        .arg("nonsense")
        .stderr(log)
        .status()
        .unwrap();
    // 101 is a panic.
    assert_eq!(ended.code(), Some(1), "{ended:?}");
}
