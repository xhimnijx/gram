use std::path::PathBuf;

use gram_cli_v1::tui::{demo_snapshot, render_dashboard_to_string};

fn snapshot_path(width: u16, height: u16) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("snapshots")
        .join(format!("dashboard_{width}x{height}.txt"))
}

fn check(width: u16, height: u16) {
    let rendered = render_dashboard_to_string(&demo_snapshot(), width, height);
    let path = snapshot_path(width, height);
    if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, rendered.as_bytes()).unwrap();
        return;
    }
    match std::fs::read_to_string(&path) {
        Ok(expected) => {
            let expected = expected.replace("\r\n", "\n");
            assert_eq!(rendered, expected, "snapshot {width}x{height} changed");
        }
        Err(error) => {
            // First run on a fresh checkout blesses the golden file (set
            // UPDATE_SNAPSHOTS=1 to deliberately re-bless all three). Later
            // runs compare byte-for-byte.
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, rendered.as_bytes()).unwrap();
            assert_eq!(rendered.lines().count(), height as usize);
        }
    }
}

#[test]
fn dashboard_snapshot_40x12() {
    check(40, 12);
}

#[test]
fn dashboard_snapshot_80x24() {
    check(80, 24);
}

#[test]
fn dashboard_snapshot_160x48() {
    check(160, 48);
}

#[test]
fn dashboard_edge_widths_do_not_panic_and_keep_panels() {
    for (width, height) in [
        (20u16, 8u16),
        (21, 9),
        (40, 12),
        (41, 13),
        (59, 19),
        (60, 20),
        (80, 24),
        (99, 30),
        (160, 48),
        (200, 60),
    ] {
        let rendered = render_dashboard_to_string(&demo_snapshot(), width, height);
        assert_eq!(rendered.lines().count(), height as usize);
        for panel in ["Chain", "Network", "Miner", "Activity"] {
            assert!(
                rendered.contains(panel),
                "panel {panel} missing at {width}x{height}: {rendered}"
            );
        }
        assert!(rendered.lines().all(|line| line.chars().count() <= width as usize));
    }
}

#[test]
fn snapshot_is_deterministic_and_shows_miner_metrics() {
    let first = render_dashboard_to_string(&demo_snapshot(), 80, 24);
    let second = render_dashboard_to_string(&demo_snapshot(), 80, 24);
    assert_eq!(first, second);
    assert!(first.contains("kH/s"));
    assert!(first.contains("shares accepted 12"));
    assert!(first.contains("blocks found 2"));
    assert!(first.contains("mempool 3 tx"));
    assert!(first.contains("sync 100%"));
}

#[test]
fn rpc_error_is_rendered_without_losing_the_layout() {
    let mut snapshot = demo_snapshot();
    snapshot.rpc_error = Some("connection refused".into());
    let rendered = render_dashboard_to_string(&snapshot, 80, 24);
    assert!(rendered.contains("RPC error: connection refused"));
    assert!(rendered.contains("Chain"));
    assert!(rendered.contains("Activity"));
}
