//! Lightweight content-addressed workspace snapshots and rollback (`agent-gate undo`, OWASP ASI08).
//!
//! Stores deduplicated SHA-256 blobs and per-snapshot manifests under
//! `~/.local/share/agent-gate/snapshots/<workspace-hash>/` with zero git history pollution,
//! path-traversal checks, symlink refusal, and integrity verification before restore.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit;
use crate::catalog::SKIP_DIRS;

const MAX_SNAPSHOT_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_SNAPSHOT_FILES: usize = 5_000;
const MAX_SNAPSHOTS_PER_WORKSPACE: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub id: String,
    pub ts: u64,
    pub label: String,
    pub workspace: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RestoreSummary {
    pub snapshot_id: String,
    pub restored: usize,
    pub removed: usize,
    pub unchanged: usize,
}

/// CLI entrypoint for `agent-gate undo <save|list|restore>`.
pub fn run_cli(
    action: &str,
    dir: Option<&Path>,
    id: Option<&str>,
    label: Option<&str>,
    dry_run: bool,
) -> Result<ExitCode> {
    let ws = match dir {
        Some(d) => fs::canonicalize(d).with_context(|| format!("cannot access {}", d.display()))?,
        None => std::env::current_dir().context("cannot determine current working directory")?,
    };
    let store = default_store_root()?;
    match action.trim().to_ascii_lowercase().as_str() {
        "save" | "snapshot" => {
            let m = save_snapshot(&store, &ws, label.unwrap_or("manual"))?;
            println!(
                "agent-gate undo: saved snapshot {} ({} file(s), label='{}')",
                m.id,
                m.files.len(),
                m.label
            );
            Ok(ExitCode::SUCCESS)
        }
        "list" | "ls" => {
            let snaps = list_snapshots(&store, &ws)?;
            if snaps.is_empty() {
                println!(
                    "agent-gate undo: no snapshots found for {} (run `agent-gate undo save`)",
                    ws.display()
                );
            } else {
                println!("ID                 UTC TIME             FILES  LABEL");
                for s in snaps {
                    println!(
                        "{:<18} {:<20} {:>5}  {}",
                        s.id,
                        audit::format_ts(s.ts),
                        s.files.len(),
                        s.label
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        "restore" | "rollback" => {
            let summary = restore_snapshot(&store, &ws, id, dry_run)?;
            let verb = if dry_run { "would restore" } else { "restored" };
            println!(
                "agent-gate undo: {verb} snapshot {} ({} file(s) restored, {} extra file(s) removed, {} unchanged)",
                summary.snapshot_id, summary.restored, summary.removed, summary.unchanged
            );
            Ok(ExitCode::SUCCESS)
        }
        other => bail!("unknown undo action '{other}' (expected save, list, or restore)"),
    }
}

pub fn save_snapshot(store_root: &Path, workspace: &Path, label: &str) -> Result<SnapshotManifest> {
    let ws = fs::canonicalize(workspace)
        .with_context(|| format!("cannot canonicalize workspace {}", workspace.display()))?;
    let ws_dir = workspace_store_dir(store_root, &ws);
    let blobs_dir = ws_dir.join("blobs");
    fs::create_dir_all(&blobs_dir)
        .with_context(|| format!("cannot create snapshot store {}", blobs_dir.display()))?;

    let mut files = BTreeMap::new();
    collect_workspace_blobs(&ws, &ws, &blobs_dir, &mut files)?;

    let ts = audit::now_unix();
    let id = format!(
        "snap-{ts}-{}",
        &sha256_hex(format!("{ts}:{}:{label}", files.len()).as_bytes())[..6]
    );
    let manifest = SnapshotManifest {
        id: id.clone(),
        ts,
        label: label.trim().chars().take(64).collect(),
        workspace: ws.to_string_lossy().into_owned(),
        files,
    };
    let manifest_path = ws_dir.join(format!("{id}.json"));
    let tmp = ws_dir.join(format!("{id}.json.tmp"));
    fs::write(&tmp, serde_json::to_string_pretty(&manifest)?)
        .with_context(|| format!("cannot write snapshot manifest {}", tmp.display()))?;
    fs::rename(&tmp, &manifest_path).with_context(|| {
        format!(
            "cannot finalize snapshot manifest {}",
            manifest_path.display()
        )
    })?;
    prune_old_snapshots(&ws_dir)?;
    Ok(manifest)
}

pub fn list_snapshots(store_root: &Path, workspace: &Path) -> Result<Vec<SnapshotManifest>> {
    let ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let ws_dir = workspace_store_dir(store_root, &ws);
    if !ws_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut manifests = Vec::new();
    for entry in fs::read_dir(&ws_dir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&p) {
            if let Ok(m) = serde_json::from_str::<SnapshotManifest>(&text) {
                manifests.push(m);
            }
        }
    }
    manifests.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));
    Ok(manifests)
}

pub fn restore_snapshot(
    store_root: &Path,
    workspace: &Path,
    snapshot_id: Option<&str>,
    dry_run: bool,
) -> Result<RestoreSummary> {
    let ws = fs::canonicalize(workspace)
        .with_context(|| format!("cannot canonicalize workspace {}", workspace.display()))?;
    let snaps = list_snapshots(store_root, &ws)?;
    let manifest = match snapshot_id {
        Some(wanted) => snaps
            .into_iter()
            .find(|s| s.id == wanted)
            .with_context(|| format!("snapshot '{wanted}' not found for {}", ws.display()))?,
        None => snaps
            .into_iter()
            .next()
            .with_context(|| format!("no snapshots available for {}", ws.display()))?,
    };
    let blobs_dir = workspace_store_dir(store_root, &ws).join("blobs");

    // Pre-validate every manifest path and blob SHA-256 before mutating the workspace (fail closed).
    let mut verified_blobs: Vec<(String, PathBuf, Vec<u8>)> =
        Vec::with_capacity(manifest.files.len());
    for (rel, expected_hash) in &manifest.files {
        let target = safe_join_workspace(&ws, rel)?;
        if target
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            bail!("refusing to restore over symlink '{}'", target.display());
        }
        let blob_path = blobs_dir.join(expected_hash);
        let bytes = fs::read(&blob_path)
            .with_context(|| format!("missing snapshot blob for '{rel}' ({expected_hash})"))?;
        let actual_hash = sha256_hex(&bytes);
        if actual_hash != *expected_hash {
            bail!(
                "snapshot blob integrity check failed for '{rel}': expected {expected_hash}, got {actual_hash}"
            );
        }
        verified_blobs.push((rel.clone(), target, bytes));
    }

    let mut summary = RestoreSummary {
        snapshot_id: manifest.id.clone(),
        ..Default::default()
    };

    for (_rel, target, bytes) in verified_blobs {
        let current_matches = fs::read(&target).is_ok_and(|cur| cur == bytes);
        if current_matches {
            summary.unchanged += 1;
            continue;
        }
        summary.restored += 1;
        if !dry_run {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&target, &bytes)
                .with_context(|| format!("cannot restore {}", target.display()))?;
        }
    }

    let mut current_files = BTreeMap::new();
    collect_workspace_paths(&ws, &ws, &mut current_files)?;
    for (rel, path) in current_files {
        if !manifest.files.contains_key(&rel) {
            summary.removed += 1;
            if !dry_run {
                let _ = fs::remove_file(&path);
            }
        }
    }
    Ok(summary)
}

fn default_store_root() -> Result<PathBuf> {
    let home = audit::home_dir().context("cannot determine home directory")?;
    Ok(home.join(".local/share/agent-gate/snapshots"))
}

fn workspace_store_dir(store_root: &Path, ws: &Path) -> PathBuf {
    let hash = sha256_hex(ws.to_string_lossy().as_bytes());
    store_root.join(&hash[..16])
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn safe_join_workspace(ws: &Path, rel: &str) -> Result<PathBuf> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() || rel.is_empty() {
        bail!("invalid snapshot path '{rel}'");
    }
    let mut out = ws.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            _ => bail!("unsafe path component in snapshot entry '{rel}'"),
        }
    }
    Ok(out)
}

fn collect_workspace_blobs(
    ws: &Path,
    dir: &Path,
    blobs_dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_SNAPSHOT_FILES {
            break;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            collect_workspace_blobs(ws, &path, blobs_dir, out)?;
        } else if ft.is_file() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() > MAX_SNAPSHOT_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else { continue };
            let hash = sha256_hex(&bytes);
            let blob = blobs_dir.join(&hash);
            if !blob.exists() {
                fs::write(&blob, &bytes)?;
            }
            if let Ok(rel) = path.strip_prefix(ws) {
                let rel_key = rel.to_string_lossy().replace('\\', "/");
                out.insert(rel_key, hash);
            }
        }
    }
    Ok(())
}

fn collect_workspace_paths(
    ws: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, PathBuf>,
) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_SNAPSHOT_FILES {
            break;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            collect_workspace_paths(ws, &path, out)?;
        } else if ft.is_file() {
            if let Ok(rel) = path.strip_prefix(ws) {
                out.insert(rel.to_string_lossy().replace('\\', "/"), path);
            }
        }
    }
    Ok(())
}

fn prune_old_snapshots(ws_dir: &Path) -> Result<()> {
    let mut items: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(ws_dir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&p) {
            if let Ok(m) = serde_json::from_str::<SnapshotManifest>(&text) {
                items.push((m.ts, p));
            }
        }
    }
    if items.len() <= MAX_SNAPSHOTS_PER_WORKSPACE {
        return Ok(());
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, old_path) in items.into_iter().skip(MAX_SNAPSHOTS_PER_WORKSPACE) {
        let _ = fs::remove_file(old_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(prefix: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "agent-gate-undo-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn undo_save_list_and_restore_recovers_modified_deleted_and_removes_extra_files() {
        let store = tmp_dir("store");
        let ws = tmp_dir("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        fs::write(ws.join("README.md"), "# keep\n").unwrap();

        let snap = save_snapshot(&store, &ws, "clean-v1").unwrap();
        assert_eq!(snap.files.len(), 2);
        assert_eq!(list_snapshots(&store, &ws).unwrap().len(), 1);

        // Simulate bad AI edit: corrupt main.rs, delete README.md, drop unwanted junk.txt.
        fs::write(ws.join("src/main.rs"), "BROKEN").unwrap();
        fs::remove_file(ws.join("README.md")).unwrap();
        fs::write(ws.join("junk.txt"), "accidental").unwrap();

        let dry = restore_snapshot(&store, &ws, Some(&snap.id), true).unwrap();
        assert_eq!(dry.restored, 2);
        assert_eq!(dry.removed, 1);
        assert_eq!(
            fs::read_to_string(ws.join("src/main.rs")).unwrap(),
            "BROKEN"
        );

        let real = restore_snapshot(&store, &ws, None, false).unwrap();
        assert_eq!(real.restored, 2);
        assert_eq!(real.removed, 1);
        assert_eq!(
            fs::read_to_string(ws.join("src/main.rs")).unwrap(),
            "fn main() { println!(\"v1\"); }\n"
        );
        assert_eq!(
            fs::read_to_string(ws.join("README.md")).unwrap(),
            "# keep\n"
        );
        assert!(!ws.join("junk.txt").exists());

        let _ = fs::remove_dir_all(&store);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn undo_restore_refuses_path_traversal_and_corrupted_blob_sha256() {
        let store = tmp_dir("sec-store");
        let ws = tmp_dir("sec-ws");
        fs::write(ws.join("a.txt"), "good").unwrap();
        let snap = save_snapshot(&store, &ws, "base").unwrap();

        // Corrupt the stored blob on disk -> restore must fail closed before writing workspace.
        let ws_dir = workspace_store_dir(&store, &fs::canonicalize(&ws).unwrap());
        let hash = snap.files.get("a.txt").unwrap();
        fs::write(ws_dir.join("blobs").join(hash), "tampered").unwrap();
        assert!(restore_snapshot(&store, &ws, Some(&snap.id), false).is_err());

        // Path traversal inside manifest -> must fail closed.
        assert!(safe_join_workspace(&ws, "../escape.txt").is_err());
        assert!(safe_join_workspace(&ws, "/etc/passwd").is_err());

        let _ = fs::remove_dir_all(&store);
        let _ = fs::remove_dir_all(&ws);
    }
}
