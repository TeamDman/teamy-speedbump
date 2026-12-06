use std::env::temp_dir;
use std::fs;
use std::process::Command;
use std::process::Stdio;
use std::process::{self};
use teamy_cancellation::CancellationToken;
use teamy_speedbump::speedbump::DEFAULT_RAMP_NAME;
use teamy_speedbump::speedbump::IncidentRecord;
use teamy_speedbump::speedbump::IncidentStatus;
use teamy_speedbump::speedbump::IncidentStoreV1;
use teamy_speedbump::speedbump::ProtectedRootPath;
use teamy_speedbump::speedbump::RampEnsureRequest;
use teamy_speedbump::speedbump::ResponseAction;
use teamy_speedbump::speedbump::SpeedbumpConfigV1;
use teamy_speedbump::speedbump::SpeedbumpTimestamp;
use teamy_speedbump::speedbump::inspect_process;
use teamy_speedbump::speedbump::resume_process_tree;
use teamy_speedbump::speedbump::suspend_process_tree;
use teamy_speedbump::speedbump::terminate_process_tree;

#[test]
fn config_roundtrip_and_fail_closed() {
    let dir = temp_dir().join(format!("teamy-speedbump-cfg-test-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let cfg_path = dir.join("config.json");
    let mut cfg = SpeedbumpConfigV1::default();
    cfg.file_count = 10_000;
    cfg.response_action = ResponseAction::Suspend;
    cfg.roots = vec![ProtectedRootPath::from_path(&dir)];
    cfg.save_atomic(&cfg_path).unwrap();

    let loaded = SpeedbumpConfigV1::load(&cfg_path).unwrap();
    assert_eq!(loaded, cfg);

    // Unknown fields must fail closed.
    let bad_path = dir.join("bad-config.json");
    fs::write(&bad_path, r#"{"version":1,"unknown_field":true}"#).unwrap();
    assert!(SpeedbumpConfigV1::load(&bad_path).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ramp_ensure_creates_alphabetically_first_hidden_ramp_idempotently() {
    let dir = temp_dir().join(format!("teamy-speedbump-ramp-test-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let token = CancellationToken::new();
    token
        .with_scope(|scope| -> eyre::Result<()> {
            let req = RampEnsureRequest {
                root: ProtectedRootPath::from_path(&dir),
                ramp_name: DEFAULT_RAMP_NAME.to_string(),
                file_count: 250,
            };
            let first = req.execute(&scope)?;
            assert_eq!(first.created_this_run, 250);
            assert_eq!(first.already_present, 0);
            assert!(first.ramp_path.as_path().join("README-SPEEDBUMP.txt").exists());
            assert!(first.ramp_path.as_path().join("b00/c00000.tmp").exists());

            // Second run must be idempotent.
            let second = req.execute(&scope)?;
            assert_eq!(second.created_this_run, 0);
            assert_eq!(second.already_present, 250);

            // Read-only integrity check reports 250/250 intact, then detects 1 missing without recreating it.
            let intact = req.check_integrity(&scope)?;
            assert!(intact.intact);
            assert_eq!(intact.present_file_count, 250);
            assert_eq!(intact.missing_file_count, 0);

            fs::remove_file(first.ramp_path.as_path().join("b00/c00000.tmp"))?;
            let damaged = req.check_integrity(&scope)?;
            assert!(!damaged.intact);
            assert_eq!(damaged.present_file_count, 249);
            assert_eq!(damaged.missing_file_count, 1);
            assert!(!first.ramp_path.as_path().join("b00/c00000.tmp").exists());
            Ok(())
        })
        .unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn incident_store_roundtrip_and_monotonic_ids() {
    let dir = temp_dir().join(format!("teamy-speedbump-inc-test-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let store_path = dir.join("incidents.json");
    let mut store = IncidentStoreV1::load_or_default(&store_path).unwrap();
    let id1 = store.push(IncidentRecord {
        id: 0,
        timestamp: SpeedbumpTimestamp::now(),
        pid: 4242,
        affected_pids: vec![4242],
        parent_pid: Some(1000),
        process_name: "pwsh.exe".to_string(),
        process_exe: Some(r"C:\Program Files\PowerShell\7\pwsh.exe".to_string()),
        triggered_path: r"c:\users\teamy\!000-speedbump\b00\c00000.tmp".to_string(),
        operation: "DeletePath".to_string(),
        action_taken: ResponseAction::Suspend,
        status: IncidentStatus::Suspended,
    });
    assert_eq!(id1, 1);
    store.save_atomic(&store_path).unwrap();

    let reloaded = IncidentStoreV1::load_or_default(&store_path).unwrap();
    assert_eq!(reloaded.incidents.len(), 1);
    assert_eq!(reloaded.incidents[0].id, 1);
    assert_eq!(reloaded.incidents[0].pid, 4242);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn process_tree_suspend_resume_and_terminate_works_on_child() {
    let mut child = Command::new("cmd.exe")
        .args(["/C", "ping", "-n", "30", "127.0.0.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn harmless child");

    let pid = child.id();
    let details = inspect_process(pid);
    assert_eq!(details.pid, pid);

    let suspended = suspend_process_tree(pid).expect("suspend_process_tree should succeed");
    assert!(suspended.contains(&pid));

    let resumed = resume_process_tree(pid).expect("resume_process_tree should succeed");
    assert!(resumed.contains(&pid));

    let killed = terminate_process_tree(pid).expect("terminate_process_tree should succeed");
    assert!(killed.contains(&pid));

    let _ = child.wait();
}

#[test]
fn incident_uri_parsing_roundtrip() {
    use teamy_speedbump::speedbump::parse_incident_uri;

    assert_eq!(parse_incident_uri("teamy-speedbump://incident/27").unwrap(), 27);
    assert_eq!(parse_incident_uri("teamy-speedbump://incident/42/").unwrap(), 42);
    assert!(parse_incident_uri("teamy-speedbump://other/1").is_err());
    assert!(parse_incident_uri("teamy-speedbump://incident/abc").is_err());
}
