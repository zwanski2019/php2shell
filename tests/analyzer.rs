use php2shell::{meets_threshold, render_markdown, scan_path, Severity};
use std::{fs, path::Path};

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(name)
}

#[test]
fn vulnerable_fixture_reports_process_sink_and_unproven_flow() {
    let report = scan_path(&fixture("vulnerable.php")).expect("fixture should scan");

    assert_eq!(report.scanned_files, 1);
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.rule == "PHP-CMD-001"));
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.rule == "PHP-FLOW-001"));
    assert!(meets_threshold(&report, Severity::High));
}

#[test]
fn safe_fixture_has_no_process_execution_finding() {
    let report = scan_path(&fixture("safe.php")).expect("fixture should scan");

    assert!(!report
        .findings
        .iter()
        .any(|finding| finding.rule == "PHP-CMD-001" || finding.rule == "PHP-FLOW-001"));
    assert!(!meets_threshold(&report, Severity::High));
}

#[test]
fn report_renders_rule_and_evidence() {
    let report = scan_path(&fixture("vulnerable.php")).expect("fixture should scan");
    let markdown = render_markdown(&report);

    assert!(markdown.contains("PHP-CMD-001"));
    assert!(markdown.contains("shell_exec"));
    assert!(markdown.contains("not proof of exploitable command injection"));
}

#[test]
fn scan_surfaces_unreadable_php_files() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let php_file = directory.path().join("broken.php");
    fs::write(&php_file, [0xff, 0xfe]).expect("fixture should be written");

    let error = scan_path(directory.path()).expect_err("invalid UTF-8 should be reported");
    assert!(error.to_string().contains("cannot read PHP file"));
}

#[test]
fn lab_simulator_contains_no_process_execution_sink() {
    let lab = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("lab")
        .join("app")
        .join("index.php");
    let source = fs::read_to_string(lab).expect("lab source should be readable");

    for sink in ["shell_exec(", "system(", "passthru(", "proc_open("] {
        assert!(!source.contains(sink), "lab unexpectedly contains {sink}");
    }
    assert!(source.contains("'hostname'"));
    assert!(source.contains("'php-version'"));
}
