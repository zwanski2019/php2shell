use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};
use walkdir::WalkDir;

const MAX_EVIDENCE_CHARS: usize = 220;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub rule: String,
    pub title: String,
    pub evidence: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub scanned_files: usize,
    pub findings: Vec<Finding>,
}

struct Rule {
    pattern: Regex,
    severity: Severity,
    id: &'static str,
    title: &'static str,
    recommendation: &'static str,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            Rule {
                pattern: Regex::new(r"(?i)\b(eval|assert)\s*\(")
                    .expect("built-in PHP dynamic-evaluation pattern is valid"),
                severity: Severity::Critical,
                id: "PHP-DYN-001",
                title: "Dynamic code evaluation",
                recommendation: "Avoid evaluating dynamically supplied PHP code; use explicit, typed operations.",
            },
            Rule {
                pattern: Regex::new(r"(?i)\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(")
                    .expect("built-in PHP process-execution pattern is valid"),
                severity: Severity::High,
                id: "PHP-CMD-001",
                title: "Process execution sink",
                recommendation: "Remove process execution where possible. If essential, use fixed executable paths, argument arrays, strict allowlists, and least privilege.",
            },
            Rule {
                pattern: Regex::new(r"(?i)\b(include|include_once|require|require_once)\s*\(?\s*\$")
                    .expect("built-in PHP dynamic-include pattern is valid"),
                severity: Severity::High,
                id: "PHP-FILE-001",
                title: "Dynamic file inclusion",
                recommendation: "Use a fixed mapping of permitted templates; never derive include paths from request data.",
            },
            Rule {
                pattern: Regex::new(r"(?i)\bunserialize\s*\(")
                    .expect("built-in PHP deserialization pattern is valid"),
                severity: Severity::High,
                id: "PHP-OBJ-001",
                title: "PHP deserialization",
                recommendation: "Avoid unserializing untrusted data; prefer JSON and validate schemas.",
            },
            Rule {
                pattern: Regex::new(r"(?i)\b(move_uploaded_file|file_put_contents|fwrite)\s*\(")
                    .expect("built-in PHP file-write pattern is valid"),
                severity: Severity::Medium,
                id: "PHP-FILE-002",
                title: "File write or upload operation",
                recommendation: "Validate upload type and destination, store outside the web root, randomize names, and prevent execution.",
            },
            Rule {
                pattern: Regex::new(r"(?i)\$_(GET|POST|REQUEST|COOKIE|FILES)\b")
                    .expect("built-in PHP request-input pattern is valid"),
                severity: Severity::Info,
                id: "PHP-INPUT-001",
                title: "Request-controlled input",
                recommendation: "Validate and normalize request input at the boundary; trace its use into sensitive operations.",
            },
            Rule {
                pattern: Regex::new(r"(?i)\b(base64_decode|gzinflate|str_rot13)\s*\(")
                    .expect("built-in PHP obfuscation pattern is valid"),
                severity: Severity::Medium,
                id: "PHP-OBF-001",
                title: "Potential obfuscation primitive",
                recommendation: "Review surrounding code and decoded content; these functions can also have legitimate uses.",
            },
        ]
    })
}

pub fn scan_path(path: &Path) -> Result<Report> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect scan path {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("refusing to scan a symbolic-link root: {}", path.display());
    }
    if !metadata.is_file() && !metadata.is_dir() {
        bail!(
            "scan path is neither a file nor a directory: {}",
            path.display()
        );
    }

    let mut findings = Vec::new();
    let mut scanned_files = 0;
    if metadata.is_file() {
        if is_php_file(path) {
            scanned_files += 1;
            findings.extend(analyze_file(path, path)?);
        }
    } else {
        for entry in WalkDir::new(path).follow_links(false) {
            let entry = entry.with_context(|| format!("failed walking {}", path.display()))?;
            let file_path = entry.path();
            if entry.file_type().is_file() && is_php_file(file_path) {
                scanned_files += 1;
                findings.extend(analyze_file(file_path, path)?);
            }
        }
    }

    findings.sort_by(|left, right| {
        left.file
            .cmp(&right.file)
            .then(left.line.cmp(&right.line))
            .then(left.rule.cmp(&right.rule))
    });

    Ok(Report {
        tool: "PHP2Shell".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        scanned_files,
        findings,
    })
}

fn is_php_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("php"))
}

fn analyze_file(path: &Path, root: &Path) -> Result<Vec<Finding>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("cannot read PHP file {}", path.display()))?;
    let relative_path = if path == root {
        path.file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| path.to_path_buf())
    } else {
        path.strip_prefix(root)
            .with_context(|| {
                format!(
                    "cannot make {} relative to {}",
                    path.display(),
                    root.display()
                )
            })?
            .to_path_buf()
    }
    .display()
    .to_string();

    let mut findings = Vec::new();
    for (index, line) in content.lines().enumerate() {
        for rule in rules() {
            if rule.pattern.is_match(line) {
                findings.push(Finding {
                    file: relative_path.clone(),
                    line: index + 1,
                    severity: rule.severity,
                    rule: rule.id.to_owned(),
                    title: rule.title.to_owned(),
                    evidence: line.trim().chars().take(MAX_EVIDENCE_CHARS).collect(),
                    recommendation: rule.recommendation.to_owned(),
                });
            }
        }
    }

    let request_input = Regex::new(r"(?i)\$_(GET|POST|REQUEST|COOKIE)\b")
        .expect("built-in request-flow pattern is valid");
    let process_sink = rules()
        .iter()
        .find(|rule| rule.id == "PHP-CMD-001")
        .expect("process-execution rule is registered");
    if request_input.is_match(&content) && process_sink.pattern.is_match(&content) {
        findings.push(Finding {
            file: relative_path,
            line: 1,
            severity: Severity::Critical,
            rule: "PHP-FLOW-001".to_owned(),
            title: "Potential request-input to process-execution flow".to_owned(),
            evidence: "Request superglobal and process-execution sink occur in the same file; flow is not proven.".to_owned(),
            recommendation: "Manually trace assignments, sanitization, control flow, and argument construction. Treat this as a review lead, not proof of exploitable command injection.".to_owned(),
        });
    }

    Ok(findings)
}

pub fn render_markdown(report: &Report) -> String {
    let mut output = format!(
        "# PHP2Shell scan report\n\n- Version: {}\n- PHP files scanned: {}\n- Findings: {}\n\n",
        report.version,
        report.scanned_files,
        report.findings.len()
    );
    if report.findings.is_empty() {
        output.push_str("No configured patterns matched.\n");
        return output;
    }

    for finding in &report.findings {
        let evidence = finding.evidence.replace('`', "\\`");
        output.push_str(&format!(
            "## [{}] {} — {}:{}\n\n- Rule: `{}`\n- Evidence: `{}`\n- Recommendation: {}\n\n",
            finding.severity.label().to_uppercase(),
            finding.title,
            finding.file,
            finding.line,
            finding.rule,
            evidence,
            finding.recommendation
        ));
    }
    output
}

pub fn meets_threshold(report: &Report, threshold: Severity) -> bool {
    report
        .findings
        .iter()
        .any(|finding| finding.severity.rank() >= threshold.rank())
}
