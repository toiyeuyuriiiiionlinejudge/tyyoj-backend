//! ZIP/Themis/Codeforces problem test-data parser, safe archive extractor
//! (`Zip Slip` / resource-bomb guarded), and `init.yml` manifest generator.

use roxmltree::Document;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use tyyoj_shared::{
    InitBatchSubcase, InitTestCaseEntry, ProblemInitManifest,
    safety::{
        natural_cmp as shared_natural_cmp, sanitize_identifier_slug, sanitize_relative_path,
        sanitize_single_filename,
    },
};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub const MAX_ZIP_UPLOAD_BYTES: usize = 256 * 1024 * 1024; // 256 MB
pub const MAX_UNCOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024; // 1 GB
pub const MAX_ARCHIVE_ENTRIES: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProblemTestcaseRow {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub order_index: i32,
    pub case_type: String,
    #[serde(default)]
    pub input_file: String,
    #[serde(default)]
    pub output_file: String,
    #[serde(default = "default_points")]
    pub points: f64,
    #[serde(default)]
    pub is_pretest: bool,
    #[serde(default)]
    pub batch_number: i32,
}

fn default_points() -> f64 {
    1.0
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedArchiveResult {
    pub detected_format: String,
    pub archive_files: Vec<String>,
    pub testcases: Vec<ProblemTestcaseRow>,
    pub suggested_io_method: Option<String>,
    pub suggested_io_input_file: Option<String>,
    pub suggested_io_output_file: Option<String>,
    pub suggested_checker: Option<String>,
    pub suggested_custom_checker_file: Option<String>,
    pub suggested_time_limit: Option<f64>,
    pub suggested_memory_limit_kb: Option<i32>,
}

pub fn problems_data_root() -> PathBuf {
    let raw = std::env::var("TYYOJ_PROBLEMS_DIR").unwrap_or_else(|_| "/var/problems".to_string());
    PathBuf::from(raw)
}

/// Validates a problem identifier slug via [`tyyoj_shared::safety::sanitize_identifier_slug`].
pub fn sanitize_problem_code(code: &str) -> Result<String, &'static str> {
    sanitize_identifier_slug(code, 50)
}

pub fn problem_dir_for(code: &str) -> Result<PathBuf, &'static str> {
    let uid = tyyoj_shared::ProblemUid::try_from(code.to_owned())?;
    let dir = problems_data_root().join(uid.as_str());
    if dir.is_symlink() {
        return Err("linked problem directory");
    }
    Ok(dir)
}

pub fn validate_grader(val: &str) -> Result<String, &'static str> {
    let v = val.trim().to_lowercase();
    match v.as_str() {
        "standard" | "interactive" | "communication" | "signature" | "output_only" | "bridged" => {
            Ok(v)
        }
        _ => Err("Invalid grader option."),
    }
}

pub fn validate_io_method(val: &str) -> Result<String, &'static str> {
    let v = val.trim().to_lowercase();
    match v.as_str() {
        "standard" | "file" => Ok(v),
        _ => Err("Invalid I/O method option."),
    }
}

/// Validates a single local I/O filename via [`tyyoj_shared::safety::sanitize_single_filename`].
pub fn validate_io_filename(val: &str) -> Result<String, &'static str> {
    sanitize_single_filename(val, 128, true)
}

pub fn validate_checker(val: &str) -> Result<String, &'static str> {
    let v = val.trim().to_lowercase();
    match v.as_str() {
        "standard" | "floats" | "floatsabs" | "floatsrel" | "identical" | "bridged" | "themis"
        | "custom" => Ok(v),
        _ => Err("Invalid checker option."),
    }
}

pub fn validate_archive_format(val: &str) -> Result<String, &'static str> {
    let v = val.trim().to_lowercase();
    match v.as_str() {
        "auto" | "themis" | "codeforces" => Ok(v),
        _ => Err("Invalid archive format option."),
    }
}

/// Validates and normalizes an archive entry path, blocking Zip Slip (`..`, leading slashes, Windows drives).
pub fn sanitize_zip_entry_path(raw: &str) -> Result<String, &'static str> {
    sanitize_relative_path(raw)
}

/// Natural numeric sorting (`TEST2` < `TEST10`, `01` < `02` < `10`).
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    shared_natural_cmp(a, b)
}

pub fn safe_extract_zip(
    uid: &str,
    checker: Option<&str>,
    zip_bytes: &[u8],
    archive_name: &str,
) -> Result<(Vec<String>, PathBuf), String> {
    if zip_bytes.is_empty() {
        return Err("Uploaded ZIP archive is empty.".into());
    }
    if zip_bytes.len() > MAX_ZIP_UPLOAD_BYTES {
        return Err("ZIP archive exceeds maximum upload limit of 256 MB.".into());
    }

    let dest_dir = problem_dir_for(uid).map_err(|e| e.to_string())?;
    fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("Failed to prepare problem directory: {}", e))?;

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|_| "Uploaded file is not a valid ZIP archive.".to_string())?;

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "ZIP archive contains {} entries, exceeding maximum limit of {}.",
            archive.len(),
            MAX_ARCHIVE_ENTRIES
        ));
    }

    let stage_name = format!(".staging_{}", Uuid::new_v4());
    let staging_dir = dest_dir.join(&stage_name);
    if let Err(e) = fs::create_dir_all(&staging_dir) {
        return Err(format!("Failed to prepare staging directory: {}", e));
    }

    let res = extract_into_staging(&mut archive, &staging_dir);
    let mut extracted_files = match res {
        Ok(files) => files,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(e);
        }
    };

    // A dataset-only upload must keep the configured source unless replaced
    // by this archive. The checker binary will be recompiled from that source.
    if let Some(name) = checker
        && !name.is_empty()
        && Path::new(name).file_name().is_some_and(|base| base == name)
        && !extracted_files.iter().any(|f| f == name)
        && dest_dir
            .join(name)
            .symlink_metadata()
            .is_ok_and(|m| m.is_file())
    {
        fs::copy(dest_dir.join(name), staging_dir.join(name))
            .map_err(|e| format!("Failed to retain checker source: {e}"))?;
        extracted_files.push(name.to_owned());
    }

    if let Ok(entries) = fs::read_dir(&dest_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".staging_") || name == ".archive" {
                continue;
            }
            let p = entry.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }

    // Move staged files into dest_dir
    for rel in &extracted_files {
        let src = staging_dir.join(rel);
        let dst = dest_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create target dir: {}", e))?;
        }
        if fs::rename(&src, &dst).is_err() {
            fs::copy(&src, &dst).map_err(|e| format!("Failed to move extracted file: {}", e))?;
        }
    }
    let _ = fs::remove_dir_all(&staging_dir);

    // Store archive copy under .archive for download link
    let clean_zip_name = Path::new(archive_name)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty() && !s.contains(".."))
        .unwrap_or_else(|| format!("{}-data.zip", uid));
    let archive_store = dest_dir.join(".archive");
    if let Ok(entries) = fs::read_dir(&archive_store) {
        for e in entries.flatten() {
            let _ = fs::remove_file(e.path());
        }
    }
    let _ = fs::create_dir_all(&archive_store);
    let _ = fs::write(archive_store.join(&clean_zip_name), zip_bytes);

    extracted_files.sort_by(|a, b| natural_cmp(a, b));
    Ok((extracted_files, dest_dir))
}

fn extract_into_staging(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    staging_dir: &Path,
) -> Result<Vec<String>, String> {
    let mut declared_total: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|_| "Failed to read ZIP archive entry header.".to_string())?;
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err("Archive contains disallowed symbolic link entries.".into());
        }
        let clean = sanitize_zip_entry_path(entry.name()).map_err(|e| e.to_string())?;
        if clean.is_empty() {
            continue;
        }
        declared_total = declared_total
            .checked_add(entry.size())
            .ok_or_else(|| "Archive uncompressed size overflow.".to_string())?;
        if declared_total > MAX_UNCOMPRESSED_BYTES {
            return Err("Archive uncompressed size exceeds maximum 1 GB limit.".into());
        }
    }

    let mut actual_total: u64 = 0;
    let mut files = Vec::new();
    let canonical_stage = staging_dir
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize staging root: {}", e))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|_| "Failed to read ZIP entry payload.".to_string())?;
        let clean = sanitize_zip_entry_path(entry.name()).map_err(|e| e.to_string())?;
        if clean.is_empty() || entry.is_dir() {
            continue;
        }
        if clean.starts_with("__MACOSX/")
            || clean.ends_with(".DS_Store")
            || clean.ends_with("Thumbs.db")
        {
            continue;
        }

        let target_path = canonical_stage.join(&clean);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed to create subdir: {}", e))?;
        }
        if !target_path.starts_with(&canonical_stage) {
            return Err("Archive path escapes problem sandbox directory.".into());
        }

        let mut out_file = fs::File::create(&target_path)
            .map_err(|e| format!("Failed to write extracted file: {}", e))?;
        let remaining = MAX_UNCOMPRESSED_BYTES.saturating_sub(actual_total) + 1;
        let copied = std::io::copy(&mut (&mut entry).take(remaining), &mut out_file)
            .map_err(|_| "Failed to decompress ZIP entry.".to_string())?;
        actual_total = actual_total.saturating_add(copied);
        if actual_total > MAX_UNCOMPRESSED_BYTES {
            return Err("Archive uncompressed payload exceeds maximum 1 GB limit.".into());
        }
        files.push(clean);
    }

    Ok(files)
}

pub fn build_zip_from_files(files: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>, String> {
    if files.is_empty() {
        return Err("No files provided to build ZIP archive.".into());
    }
    if files.len() > MAX_ARCHIVE_ENTRIES {
        return Err("Too many files to package into ZIP archive.".into());
    }
    let mut total_bytes: u64 = 0;
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let mut seen = HashSet::new();

        for (raw_name, content) in files {
            let clean = sanitize_zip_entry_path(&raw_name).map_err(|e| e.to_string())?;
            if clean.is_empty() {
                continue;
            }
            if !seen.insert(clean.clone()) {
                continue;
            }
            total_bytes += content.len() as u64;
            if total_bytes > MAX_UNCOMPRESSED_BYTES {
                return Err("Uploaded files exceed maximum total size.".into());
            }
            writer
                .start_file(&clean, opts)
                .map_err(|e| format!("Failed to add file to ZIP: {}", e))?;
            writer
                .write_all(&content)
                .map_err(|e| format!("Failed to write file to ZIP: {}", e))?;
        }
        writer
            .finish()
            .map_err(|e| format!("Failed to finalize ZIP archive: {}", e))?;
    }
    Ok(cursor.into_inner())
}

pub fn parse_archive_structure(
    dest_dir: &Path,
    archive_files: &[String],
    requested_format: &str,
) -> ParsedArchiveResult {
    let mut sorted_files = archive_files.to_vec();
    sorted_files.sort_by(|a, b| natural_cmp(a, b));

    let xml_rel = find_problem_xml(&sorted_files);
    if requested_format == "auto"
        && let Some(init_rel) = find_init_yml(&sorted_files)
        && let Some(parsed) =
            parse_init_manifest_archive(dest_dir, &init_rel, &sorted_files, xml_rel.as_deref())
    {
        return parsed;
    }

    let format = match requested_format {
        "themis" => "themis".to_string(),
        "codeforces" => "codeforces".to_string(),
        _ => detect_archive_format(&sorted_files, xml_rel.as_deref()),
    };

    if format == "codeforces" {
        parse_codeforces_archive(dest_dir, &sorted_files, xml_rel.as_deref())
    } else {
        parse_themis_archive(&sorted_files)
    }
}

fn find_init_yml(files: &[String]) -> Option<String> {
    files
        .iter()
        .find(|f| f.eq_ignore_ascii_case("init.yml"))
        .or_else(|| {
            files.iter().find(|f| {
                let lower = f.to_ascii_lowercase();
                lower.ends_with("/init.yml") && lower.matches('/').count() == 1
            })
        })
        .cloned()
}

fn parse_init_manifest_archive(
    dest_dir: &Path,
    init_rel: &str,
    files: &[String],
    xml_rel: Option<&str>,
) -> Option<ParsedArchiveResult> {
    let yaml_str = fs::read_to_string(dest_dir.join(init_rel)).ok()?;
    let manifest = ProblemInitManifest::from_yaml(&yaml_str).ok()?;
    if manifest.test_cases.is_empty() {
        return None;
    }
    let prefix = match init_rel.rfind('/') {
        Some(pos) => &init_rel[..pos],
        None => "",
    };

    let mut rows = Vec::new();
    let mut order = 1i32;
    let mut next_batch = 1i32;

    for entry in manifest.test_cases {
        match entry {
            InitTestCaseEntry::Single {
                input,
                out,
                points,
                is_pretest,
            } => {
                let in_res = resolve_archive_path(files, prefix, &input).unwrap_or(input);
                let out_res = resolve_archive_path(files, prefix, &out).unwrap_or(out);
                rows.push(ProblemTestcaseRow {
                    id: 0,
                    order_index: order,
                    case_type: "normal".to_string(),
                    input_file: in_res,
                    output_file: out_res,
                    points: if points.is_finite() && points >= 0.0 {
                        points
                    } else {
                        1.0
                    },
                    is_pretest,
                    batch_number: 0,
                });
                order += 1;
            }
            InitTestCaseEntry::Batched {
                batched,
                points,
                batch_number,
                is_pretest,
                ..
            } => {
                if batched.is_empty() {
                    continue;
                }
                let bnum = batch_number.unwrap_or(next_batch);
                next_batch = (bnum + 1).max(next_batch + 1);
                rows.push(ProblemTestcaseRow {
                    id: 0,
                    order_index: order,
                    case_type: "batch_start".to_string(),
                    input_file: String::new(),
                    output_file: String::new(),
                    points: if points.is_finite() && points >= 0.0 {
                        points
                    } else {
                        1.0
                    },
                    is_pretest,
                    batch_number: bnum,
                });
                order += 1;
                for sub in batched {
                    let in_res =
                        resolve_archive_path(files, prefix, &sub.input).unwrap_or(sub.input);
                    let out_res = resolve_archive_path(files, prefix, &sub.out).unwrap_or(sub.out);
                    rows.push(ProblemTestcaseRow {
                        id: 0,
                        order_index: order,
                        case_type: "normal".to_string(),
                        input_file: in_res,
                        output_file: out_res,
                        points: 0.0,
                        is_pretest: is_pretest || sub.is_pretest,
                        batch_number: bnum,
                    });
                    order += 1;
                }
                rows.push(ProblemTestcaseRow {
                    id: 0,
                    order_index: order,
                    case_type: "batch_end".to_string(),
                    input_file: String::new(),
                    output_file: String::new(),
                    points: 0.0,
                    is_pretest: false,
                    batch_number: bnum,
                });
                order += 1;
            }
        }
    }

    if rows.is_empty() {
        return None;
    }

    let suggested_io_method = validate_io_method(&manifest.io_method).ok();
    let suggested_io_input_file = if suggested_io_method.as_deref() == Some("file")
        && !manifest.io_input_file.trim().is_empty()
    {
        Some(manifest.io_input_file.trim().to_string())
    } else {
        None
    };
    let suggested_io_output_file = if suggested_io_method.as_deref() == Some("file")
        && !manifest.io_output_file.trim().is_empty()
    {
        Some(manifest.io_output_file.trim().to_string())
    } else {
        None
    };
    let suggested_checker = validate_checker(&manifest.checker).ok();
    let suggested_custom_checker_file = if !manifest.custom_checker_file.trim().is_empty() {
        resolve_archive_path(files, prefix, manifest.custom_checker_file.trim())
            .or_else(|| Some(manifest.custom_checker_file.trim().to_string()))
    } else {
        None
    };

    Some(ParsedArchiveResult {
        detected_format: detect_archive_format(files, xml_rel),
        archive_files: files.to_vec(),
        testcases: rows,
        suggested_io_method,
        suggested_io_input_file,
        suggested_io_output_file,
        suggested_checker,
        suggested_custom_checker_file,
        suggested_time_limit: None,
        suggested_memory_limit_kb: None,
    })
}

fn find_problem_xml(files: &[String]) -> Option<String> {
    files
        .iter()
        .find(|f| {
            let lower = f.to_ascii_lowercase();
            lower == "problem.xml"
                || (lower.ends_with("/problem.xml") && lower.matches('/').count() == 1)
        })
        .cloned()
}

fn is_checker_or_support_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        base,
        "problem.xml"
            | "init.yml"
            | "testlib.h"
            | "check.cpp"
            | "checker.cpp"
            | "checker.pas"
            | "cham.cpp"
            | "cham.pas"
            | "validator.cpp"
            | "interactor.cpp"
    ) || lower.ends_with(".cpp")
        || lower.ends_with(".c")
        || lower.ends_with(".pas")
        || lower.ends_with(".h")
        || lower.ends_with(".py")
        || lower.ends_with(".java")
        || lower.ends_with(".exe")
        || lower.ends_with(".sh")
        || lower.ends_with(".xml")
        || lower.ends_with(".pdf")
}

fn find_bundled_checker(files: &[String]) -> Option<(String, String)> {
    for candidate in [
        "check.cpp",
        "checker.cpp",
        "checker.pas",
        "cham.cpp",
        "cham.pas",
        "files/check.cpp",
    ] {
        if let Some(found) = files.iter().find(|f| {
            let l = f.to_ascii_lowercase();
            l == candidate
                || (l.ends_with(&format!("/{}", candidate)) && l.matches('/').count() <= 2)
        }) {
            let lower = found.to_ascii_lowercase();
            let ctype = if lower.contains("cham.") {
                "themis"
            } else {
                "bridged"
            };
            return Some((found.clone(), ctype.to_string()));
        }
    }
    None
}

fn detect_archive_format(files: &[String], xml_rel: Option<&str>) -> String {
    if xml_rel.is_some() {
        return "codeforces".to_string();
    }

    let mut test_dirs = HashSet::new();
    let mut flat_pair_hits = 0usize;
    let file_set: HashSet<String> = files.iter().map(|s| s.to_ascii_lowercase()).collect();

    for f in files {
        if is_checker_or_support_file(f) {
            continue;
        }
        let lower = f.to_ascii_lowercase();
        let parts: Vec<&str> = f.split('/').collect();
        if parts.len() >= 2 {
            let parent = parts[parts.len() - 2];
            let plower = parent.to_ascii_lowercase();
            if plower.starts_with("test") && plower != "tests" {
                test_dirs.insert(parts[..parts.len() - 1].join("/"));
            }
        }
        if file_set.contains(&format!("{}.a", lower)) {
            flat_pair_hits += 1;
        } else if let Some(stem) = lower
            .strip_suffix(".in")
            .or_else(|| lower.strip_suffix(".inp"))
            && (file_set.contains(&format!("{}.ans", stem))
                || file_set.contains(&format!("{}.out", stem)))
        {
            flat_pair_hits += 1;
        }
    }

    if !test_dirs.is_empty() && test_dirs.len() >= flat_pair_hits {
        "themis".to_string()
    } else if flat_pair_hits > 0
        || files
            .iter()
            .any(|f| f.to_ascii_lowercase().starts_with("tests/"))
    {
        "codeforces".to_string()
    } else {
        "themis".to_string()
    }
}

fn is_themis_input_file(base_lower: &str) -> bool {
    matches!(base_lower, "input.txt" | "input" | "in.txt")
        || base_lower.ends_with(".inp")
        || base_lower.ends_with(".in")
}

fn is_themis_output_file(base_lower: &str) -> bool {
    matches!(
        base_lower,
        "output.txt" | "output" | "out.txt" | "answer.txt"
    ) || base_lower.ends_with(".out")
        || base_lower.ends_with(".ans")
        || base_lower.ends_with(".ok")
        || base_lower.ends_with(".a")
}

fn file_stem_lower(base: &str) -> String {
    match base.rfind('.') {
        Some(idx) => base[..idx].to_ascii_lowercase(),
        None => base.to_ascii_lowercase(),
    }
}

fn parse_themis_archive(files: &[String]) -> ParsedArchiveResult {
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in files {
        if is_checker_or_support_file(f) {
            continue;
        }
        let dir = match f.rfind('/') {
            Some(pos) => f[..pos].to_string(),
            None => String::new(),
        };
        by_dir.entry(dir).or_default().push(f.clone());
    }

    let mut dir_keys: Vec<String> = by_dir.keys().cloned().collect();
    dir_keys.sort_by(|a, b| natural_cmp(a, b));

    let mut pairs: Vec<(String, String)> = Vec::new();

    for dir in dir_keys {
        if dir.is_empty() {
            continue;
        }
        let entries = match by_dir.get(&dir) {
            Some(v) => v,
            None => continue,
        };

        let mut inputs = Vec::new();
        let mut outputs = Vec::new();
        for f in entries {
            let base = f.rsplit('/').next().unwrap_or(f);
            let bl = base.to_ascii_lowercase();
            if is_themis_input_file(&bl) {
                inputs.push((f.clone(), base.to_string()));
            } else if is_themis_output_file(&bl) {
                outputs.push((f.clone(), base.to_string()));
            }
        }

        if inputs.len() == 1 && outputs.len() == 1 {
            pairs.push((inputs[0].0.clone(), outputs[0].0.clone()));
            continue;
        }

        let mut used_out = HashSet::new();
        for (in_path, in_base) in &inputs {
            let in_stem = file_stem_lower(in_base);
            if let Some((idx, (out_path, _))) = outputs.iter().enumerate().find(|(idx, (_, ob))| {
                !used_out.contains(idx)
                    && (file_stem_lower(ob) == in_stem
                        || (in_base.eq_ignore_ascii_case("input.txt")
                            && ob.eq_ignore_ascii_case("output.txt")))
            }) {
                used_out.insert(idx);
                pairs.push((in_path.clone(), out_path.clone()));
            }
        }
    }

    // Fallback to flat pairing if nested test folders weren't found
    if pairs.is_empty() {
        return ParsedArchiveResult {
            detected_format: "themis".to_string(),
            archive_files: files.to_vec(),
            testcases: Vec::new(),
            suggested_io_method: None,
            suggested_io_input_file: None,
            suggested_io_output_file: None,
            suggested_checker: None,
            suggested_custom_checker_file: None,
            suggested_time_limit: None,
            suggested_memory_limit_kb: None,
        };
    }

    // Detect consistent named file I/O (e.g. trappingrain.INP + trappingrain.OUT across folders)
    let mut in_basenames = HashSet::new();
    let mut out_basenames = HashSet::new();
    for (inp, out) in &pairs {
        in_basenames.insert(inp.rsplit('/').next().unwrap_or(inp).to_string());
        out_basenames.insert(out.rsplit('/').next().unwrap_or(out).to_string());
    }

    let (suggested_io_method, suggested_io_input_file, suggested_io_output_file) =
        if in_basenames.len() == 1 && out_basenames.len() == 1 {
            let in_name = in_basenames.into_iter().next().unwrap_or_default();
            let out_name = out_basenames.into_iter().next().unwrap_or_default();
            let in_lower = in_name.to_ascii_lowercase();
            let is_generic = matches!(
                in_lower.as_str(),
                "input.txt" | "input" | "in.txt" | "test.inp" | "test.in" | "01.in" | "1.in"
            );
            if !is_generic && (in_lower.ends_with(".inp") || in_lower.ends_with(".in")) {
                (Some("file".to_string()), Some(in_name), Some(out_name))
            } else {
                (Some("standard".to_string()), None, None)
            }
        } else {
            (Some("standard".to_string()), None, None)
        };

    let (suggested_custom_checker_file, suggested_checker) = match find_bundled_checker(files) {
        Some((f, c)) => (Some(f), Some(c)),
        None => (None, None),
    };

    let testcases = pairs
        .into_iter()
        .enumerate()
        .map(|(idx, (input_file, output_file))| ProblemTestcaseRow {
            id: 0,
            order_index: (idx + 1) as i32,
            case_type: "normal".to_string(),
            input_file,
            output_file,
            points: 1.0,
            is_pretest: false,
            batch_number: 0,
        })
        .collect();

    ParsedArchiveResult {
        detected_format: "themis".to_string(),
        archive_files: files.to_vec(),
        testcases,
        suggested_io_method,
        suggested_io_input_file,
        suggested_io_output_file,
        suggested_checker,
        suggested_custom_checker_file,
        suggested_time_limit: None,
        suggested_memory_limit_kb: None,
    }
}

fn format_polygon_pattern(pattern: &str, idx: usize) -> String {
    if let Some(start) = pattern.find("%0")
        && let Some(d_pos) = pattern[start + 2..].find('d')
    {
        let width_str = &pattern[start + 2..start + 2 + d_pos];
        if let Ok(width) = width_str.parse::<usize>() {
            let formatted = format!("{:0width$}", idx, width = width);
            return format!(
                "{}{}{}",
                &pattern[..start],
                formatted,
                &pattern[start + 2 + d_pos + 1..]
            );
        }
    }
    if pattern.contains("%d") {
        return pattern.replacen("%d", &idx.to_string(), 1);
    }
    pattern.to_string()
}

fn resolve_archive_path(files: &[String], prefix: &str, rel: &str) -> Option<String> {
    let clean_rel = rel.trim_start_matches("./").replace('\\', "/");
    let full = if prefix.is_empty() {
        clean_rel.clone()
    } else {
        format!("{}/{}", prefix, clean_rel)
    };
    if let Some(found) = files.iter().find(|f| *f == &full || *f == &clean_rel) {
        return Some(found.clone());
    }
    files
        .iter()
        .find(|f| f.eq_ignore_ascii_case(&full) || f.eq_ignore_ascii_case(&clean_rel))
        .cloned()
}

fn parse_codeforces_archive(
    dest_dir: &Path,
    files: &[String],
    xml_rel: Option<&str>,
) -> ParsedArchiveResult {
    if let Some(xml_path) = xml_rel
        && let Ok(xml_str) = fs::read_to_string(dest_dir.join(xml_path))
        && let Some(parsed) = parse_polygon_xml(&xml_str, xml_path, files)
        && !parsed.testcases.is_empty()
    {
        return parsed;
    }

    // Fallback: flat pairing in `tests/` or archive root (`01` + `01.a`, `1.in` + `1.out`, etc.)
    let file_map: HashMap<String, String> = files
        .iter()
        .map(|f| (f.to_ascii_lowercase(), f.clone()))
        .collect();
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut seen_inputs = HashSet::new();

    for f in files {
        if is_checker_or_support_file(f) {
            continue;
        }
        let lower = f.to_ascii_lowercase();
        if is_themis_output_file(lower.rsplit('/').next().unwrap_or(&lower))
            && !lower.ends_with(".in")
            && !lower.ends_with(".inp")
        {
            continue;
        }

        // Pattern A: `<stem>` -> `<stem>.a`
        let a_cand = format!("{}.a", lower);
        if let Some(out) = file_map.get(&a_cand)
            && seen_inputs.insert(f.clone())
        {
            pairs.push((f.clone(), out.clone()));
            continue;
        }

        // Pattern B: `<stem>.in` / `<stem>.inp` -> `<stem>.ans` / `<stem>.out` / `<stem>.a`
        for in_ext in [".in", ".inp"] {
            if let Some(stem) = lower.strip_suffix(in_ext) {
                let matched_out = [".ans", ".out", ".a"]
                    .iter()
                    .find_map(|out_ext| file_map.get(&format!("{}{}", stem, out_ext)));
                if let Some(out) = matched_out
                    && seen_inputs.insert(f.clone())
                {
                    pairs.push((f.clone(), out.clone()));
                    break;
                }
            }
        }

        // Pattern C: `input01.txt` -> `output01.txt` or `input_1` -> `output_1`
        if let Some((dir, base)) = match lower.rfind('/') {
            Some(pos) => Some((&lower[..=pos], &lower[pos + 1..])),
            None => Some(("", lower.as_str())),
        } && let Some(rest) = base.strip_prefix("input")
            && let Some(out) = file_map.get(&format!("{}output{}", dir, rest))
            && seen_inputs.insert(f.clone())
        {
            pairs.push((f.clone(), out.clone()));
        }
    }

    let (suggested_custom_checker_file, suggested_checker) = match find_bundled_checker(files) {
        Some((f, c)) => (Some(f), Some(c)),
        None => (None, None),
    };

    let testcases = pairs
        .into_iter()
        .enumerate()
        .map(|(idx, (input_file, output_file))| ProblemTestcaseRow {
            id: 0,
            order_index: (idx + 1) as i32,
            case_type: "normal".to_string(),
            input_file,
            output_file,
            points: 1.0,
            is_pretest: false,
            batch_number: 0,
        })
        .collect();

    ParsedArchiveResult {
        detected_format: "codeforces".to_string(),
        archive_files: files.to_vec(),
        testcases,
        suggested_io_method: Some("standard".to_string()),
        suggested_io_input_file: None,
        suggested_io_output_file: None,
        suggested_checker,
        suggested_custom_checker_file,
        suggested_time_limit: None,
        suggested_memory_limit_kb: None,
    }
}

fn parse_polygon_xml(
    xml_str: &str,
    xml_path: &str,
    files: &[String],
) -> Option<ParsedArchiveResult> {
    let doc = Document::parse(xml_str).ok()?;
    let prefix = match xml_path.rfind('/') {
        Some(pos) => &xml_path[..pos],
        None => "",
    };

    let mut suggested_checker = Some("standard".to_string());
    let mut suggested_custom_checker_file = None;

    if let Some(checker_node) = doc.descendants().find(|n| n.has_tag_name("checker")) {
        let cname = checker_node.attribute("name").unwrap_or("");
        let mut mapped_builtin = false;
        if cname.contains("fcmp") || cname.contains("rcmp") {
            suggested_checker = Some("floats".to_string());
            mapped_builtin = cname.starts_with("std::");
        } else if cname.contains("ncmp") || cname.contains("wcmp") || cname.contains("yesno") {
            suggested_checker = Some("standard".to_string());
            mapped_builtin = cname.starts_with("std::");
        } else if !cname.is_empty() && !cname.starts_with("std::") {
            suggested_checker = Some("custom".to_string());
        }
        if let Some(src_node) = checker_node.children().find(|n| n.has_tag_name("source"))
            && let Some(rel_src) = src_node.attribute("path")
            && let Some(resolved) = resolve_archive_path(files, prefix, rel_src)
            && !mapped_builtin
        {
            suggested_custom_checker_file = Some(resolved);
            suggested_checker = Some("custom".to_string());
        }
    }

    let testset_node = doc
        .descendants()
        .filter(|n| n.has_tag_name("testset"))
        .max_by_key(|n| {
            let name = n.attribute("name").unwrap_or("");
            if name == "tests" { 2usize } else { 1usize }
        })?;

    let tl_ms: Option<f64> = testset_node
        .children()
        .find(|n| n.has_tag_name("time-limit"))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse::<f64>().ok());
    let ml_bytes: Option<i64> = testset_node
        .children()
        .find(|n| n.has_tag_name("memory-limit"))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse::<i64>().ok());

    let in_pattern = testset_node
        .children()
        .find(|n| n.has_tag_name("input-path-pattern"))
        .and_then(|n| n.text())
        .unwrap_or("tests/%02d")
        .trim()
        .to_string();
    let out_pattern = testset_node
        .children()
        .find(|n| n.has_tag_name("answer-path-pattern"))
        .and_then(|n| n.text())
        .unwrap_or("tests/%02d.a")
        .trim()
        .to_string();

    // Parse optional group points map
    let mut group_points_map: HashMap<String, f64> = HashMap::new();
    if let Some(groups_node) = testset_node.children().find(|n| n.has_tag_name("groups")) {
        for g in groups_node.children().filter(|n| n.has_tag_name("group")) {
            if let Some(gname) = g.attribute("name") {
                let pts = g
                    .attribute("points")
                    .and_then(|p| p.parse::<f64>().ok())
                    .unwrap_or(0.0);
                group_points_map.insert(gname.to_string(), pts);
            }
        }
    }

    let mut raw_tests: Vec<(String, String, f64, bool, Option<String>)> = Vec::new();
    if let Some(tests_node) = testset_node.children().find(|n| n.has_tag_name("tests")) {
        for (i, tnode) in tests_node
            .children()
            .filter(|n| n.has_tag_name("test"))
            .enumerate()
        {
            let idx = i + 1;
            let in_cand = format_polygon_pattern(&in_pattern, idx);
            let out_cand = format_polygon_pattern(&out_pattern, idx);
            if let (Some(in_file), Some(out_file)) = (
                resolve_archive_path(files, prefix, &in_cand),
                resolve_archive_path(files, prefix, &out_cand),
            ) {
                let is_sample = tnode
                    .attribute("sample")
                    .map(|v| v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let pts = tnode
                    .attribute("points")
                    .and_then(|p| p.parse::<f64>().ok())
                    .unwrap_or(1.0);
                let grp = tnode.attribute("group").map(|s| s.to_string());
                raw_tests.push((in_file, out_file, pts, is_sample, grp));
            }
        }
    }

    if raw_tests.is_empty() {
        return None;
    }

    let has_groups = raw_tests.iter().any(|t| t.4.is_some());
    let mut rows: Vec<ProblemTestcaseRow> = Vec::new();
    let mut order = 1i32;

    if has_groups {
        let mut current_group: Option<String> = None;
        let mut batch_num = 0i32;
        for (in_file, out_file, pts, is_sample, grp) in raw_tests {
            if grp != current_group {
                if current_group.is_some() {
                    rows.push(ProblemTestcaseRow {
                        id: 0,
                        order_index: order,
                        case_type: "batch_end".to_string(),
                        input_file: String::new(),
                        output_file: String::new(),
                        points: 0.0,
                        is_pretest: false,
                        batch_number: batch_num,
                    });
                    order += 1;
                }
                current_group = grp.clone();
                if let Some(ref gname) = current_group {
                    batch_num += 1;
                    let gpts = *group_points_map.get(gname).unwrap_or(&pts);
                    rows.push(ProblemTestcaseRow {
                        id: 0,
                        order_index: order,
                        case_type: "batch_start".to_string(),
                        input_file: String::new(),
                        output_file: String::new(),
                        points: if gpts > 0.0 { gpts } else { pts },
                        is_pretest: is_sample,
                        batch_number: batch_num,
                    });
                    order += 1;
                }
            }
            rows.push(ProblemTestcaseRow {
                id: 0,
                order_index: order,
                case_type: "normal".to_string(),
                input_file: in_file,
                output_file: out_file,
                points: pts,
                is_pretest: is_sample,
                batch_number: if current_group.is_some() {
                    batch_num
                } else {
                    0
                },
            });
            order += 1;
        }
        if current_group.is_some() {
            rows.push(ProblemTestcaseRow {
                id: 0,
                order_index: order,
                case_type: "batch_end".to_string(),
                input_file: String::new(),
                output_file: String::new(),
                points: 0.0,
                is_pretest: false,
                batch_number: batch_num,
            });
        }
    } else {
        for (in_file, out_file, pts, is_sample, _) in raw_tests {
            rows.push(ProblemTestcaseRow {
                id: 0,
                order_index: order,
                case_type: "normal".to_string(),
                input_file: in_file,
                output_file: out_file,
                points: pts,
                is_pretest: is_sample,
                batch_number: 0,
            });
            order += 1;
        }
    }

    Some(ParsedArchiveResult {
        detected_format: "codeforces".to_string(),
        archive_files: files.to_vec(),
        testcases: rows,
        suggested_io_method: Some("standard".to_string()),
        suggested_io_input_file: None,
        suggested_io_output_file: None,
        suggested_checker,
        suggested_custom_checker_file,
        suggested_time_limit: tl_ms.map(|ms| (ms / 1000.0).clamp(0.1, 60.0)),
        suggested_memory_limit_kb: ml_bytes.map(|b| (b / 1024).clamp(4096, 2_097_152) as i32),
    })
}

/// Configuration parameters for synthesizing normalized `init.yml` manifest data.
pub struct SynthesizeManifestConfig<'a> {
    pub zip_filename: &'a str,
    pub grader: &'a str,
    pub io_method: &'a str,
    pub io_input_file: &'a str,
    pub io_output_file: &'a str,
    pub checker: &'a str,
    pub checker_args: &'a str,
    pub custom_checker_file: &'a str,
    pub output_limit_length: Option<i64>,
    pub short_circuit: bool,
    pub partial_points: bool,
}

/// Validates batch structure & builds normalized testcase rows + init.yml YAML string.
pub fn normalize_and_synthesize_yaml(
    cfg: SynthesizeManifestConfig<'_>,
    raw_rows: Vec<ProblemTestcaseRow>,
) -> Result<(Vec<ProblemTestcaseRow>, String), String> {
    let mut normalized = Vec::with_capacity(raw_rows.len());
    let mut entries = Vec::new();
    let mut in_batch = false;
    let mut batch_num = 0i32;
    let mut batch_points = 0.0f64;
    let mut batch_pretest = false;
    let mut batch_cases: Vec<InitBatchSubcase> = Vec::new();

    for (idx, mut row) in raw_rows.into_iter().enumerate() {
        row.order_index = (idx + 1) as i32;
        row.case_type = match row.case_type.trim() {
            "normal" | "batch_start" | "batch_end" => row.case_type.trim().to_string(),
            _ => {
                return Err(
                    "Invalid testcase type. Expected normal, batch_start, or batch_end.".into(),
                );
            }
        };

        if !row.points.is_finite() || row.points < 0.0 {
            return Err("Testcase points must be a non-negative number.".into());
        }

        match row.case_type.as_str() {
            "batch_start" => {
                if in_batch {
                    return Err(
                        "Nested batch_start is not allowed; close current batch first.".into(),
                    );
                }
                in_batch = true;
                batch_num += 1;
                batch_points = row.points;
                batch_pretest = row.is_pretest;
                batch_cases.clear();
                row.input_file = String::new();
                row.output_file = String::new();
                row.batch_number = batch_num;
                normalized.push(row);
            }
            "batch_end" => {
                if !in_batch {
                    return Err("Found batch_end without a matching batch_start.".into());
                }
                if !batch_cases.is_empty() {
                    entries.push(InitTestCaseEntry::Batched {
                        batched: std::mem::take(&mut batch_cases),
                        points: batch_points,
                        batch_number: Some(batch_num),
                        is_pretest: batch_pretest,
                        short_circuit: false,
                    });
                }
                in_batch = false;
                row.input_file = String::new();
                row.output_file = String::new();
                row.points = 0.0;
                row.batch_number = batch_num;
                normalized.push(row);
            }
            _ => {
                let in_clean = if row.input_file.trim().is_empty() {
                    String::new()
                } else {
                    sanitize_zip_entry_path(row.input_file.trim()).map_err(|e| e.to_string())?
                };
                let out_clean = if row.output_file.trim().is_empty() {
                    String::new()
                } else {
                    sanitize_zip_entry_path(row.output_file.trim()).map_err(|e| e.to_string())?
                };
                row.input_file = in_clean.clone();
                row.output_file = out_clean.clone();
                if in_batch {
                    row.batch_number = batch_num;
                    let sub_pretest = batch_pretest || row.is_pretest;
                    row.is_pretest = sub_pretest;
                    batch_cases.push(InitBatchSubcase {
                        input: in_clean,
                        out: out_clean,
                        is_pretest: sub_pretest,
                    });
                } else {
                    row.batch_number = 0;
                    entries.push(InitTestCaseEntry::Single {
                        input: in_clean,
                        out: out_clean,
                        points: row.points,
                        is_pretest: row.is_pretest,
                    });
                }
                normalized.push(row);
            }
        }
    }

    if in_batch {
        return Err("Unclosed batch_start found; add a matching batch_end row.".into());
    }

    let manifest = ProblemInitManifest {
        archive: cfg.zip_filename.to_string(),
        grader: cfg.grader.to_string(),
        io_method: cfg.io_method.to_string(),
        io_input_file: if cfg.io_method == "file" {
            cfg.io_input_file.to_string()
        } else {
            String::new()
        },
        io_output_file: if cfg.io_method == "file" {
            cfg.io_output_file.to_string()
        } else {
            String::new()
        },
        checker: cfg.checker.to_string(),
        checker_args: cfg.checker_args.to_string(),
        custom_checker_file: cfg.custom_checker_file.to_string(),
        output_limit_length: cfg.output_limit_length,
        short_circuit: cfg.short_circuit,
        partial_points: cfg.partial_points,
        test_cases: entries,
    };

    let yaml = manifest
        .to_yaml()
        .map_err(|e| format!("Failed to serialize init.yml: {}", e))?;

    Ok((normalized, yaml))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zip_slip_blocked() {
        assert!(sanitize_zip_entry_path("../evil.txt").is_err());
        assert!(sanitize_zip_entry_path("a/../../evil.txt").is_err());
        assert!(sanitize_zip_entry_path("/etc/passwd").is_err());
        assert!(sanitize_zip_entry_path("\\Windows\\System32").is_err());
        assert!(sanitize_zip_entry_path("C:\\evil.txt").is_err());
        assert_eq!(
            sanitize_zip_entry_path("TEST01\\trappingrain.INP").unwrap(),
            "TEST01/trappingrain.INP"
        );
    }

    #[test]
    fn test_natural_sort() {
        let mut items = vec!["TEST10", "TEST2", "TEST1", "TEST03"];
        items.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(items, vec!["TEST1", "TEST2", "TEST03", "TEST10"]);
    }
}
