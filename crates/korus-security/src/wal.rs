//! Crash-Safe SHA-256 Checksummed Write-Ahead Log (`WalLog`)
//! Provides fsync-backed durability across process restarts for Vector stores,
//! 4-tier AgentMemory, HumanGate HITL checkpoints, and KCP replay/budget ledgers.

use crate::crypto::{constant_time_eq, hex_decode, hex_encode, sha256_hex};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    pub kind: String,
    pub k1: String,
    pub k2: String,
    pub val: String,
}

#[derive(Debug, Clone)]
pub struct WalLog {
    path: PathBuf,
}

impl WalLog {
    pub fn open_path(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("WAL mkdir `{}` failed: {e}", parent.display()))?;
            }
        }
        Ok(Self { path })
    }

    pub fn open_in_dir(dir: &Path, filename: &str) -> Result<Self, String> {
        if filename.is_empty()
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains(':')
            || filename.contains("..")
        {
            return Err("invalid WAL filename".into());
        }
        let stem = filename
            .split('.')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "LPT1" | "LPT2" | "LPT3"
        ) {
            return Err("invalid reserved WAL filename".into());
        }
        fs::create_dir_all(dir)
            .map_err(|e| format!("WAL mkdir `{}` failed: {e}", dir.display()))?;
        let mut target_file = dir.to_path_buf();
        target_file.push(filename);
        Ok(Self { path: target_file })
    }

    pub fn append(&self, kind: &str, k1: &str, k2: &str, val: &str) -> Result<(), String> {
        let payload = format!(
            "{kind}|{}|{}|{}",
            hex_encode(k1.as_bytes()),
            hex_encode(k2.as_bytes()),
            hex_encode(val.as_bytes())
        );
        let csum = sha256_hex(payload.as_bytes());
        let line = format!("{csum}|{payload}\n");
        let mut f: File = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("WAL append open `{}` failed: {e}", self.path.display()))?;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("WAL write failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("WAL fsync failed: {e}"))?;
        Ok(())
    }

    /// Replays all checksum-verified records from disk. Detects mid-log tampering loudly.
    pub fn load_verified(&self) -> Result<Vec<WalEntry>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)
            .map_err(|e| format!("WAL read `{}` failed: {e}", self.path.display()))?;
        let mut entries = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let Some((csum, payload)) = t.split_once('|') else {
                return Err(format!("WAL corrupt record at line {}", idx + 1));
            };
            let expected = sha256_hex(payload.as_bytes());
            if !constant_time_eq(expected.as_bytes(), csum.as_bytes()) {
                return Err(format!(
                    "WAL SHA-256 tamper detected at record line {}",
                    idx + 1
                ));
            }
            let mut parts = payload.splitn(4, '|');
            let kind = parts.next().unwrap_or("").to_string();
            let k1_hex = parts.next().unwrap_or("");
            let k2_hex = parts.next().unwrap_or("");
            let val_hex = parts.next().unwrap_or("");

            let k1 = String::from_utf8(hex_decode(k1_hex)?).map_err(|_| "WAL utf8 k1".to_string())?;
            let k2 = String::from_utf8(hex_decode(k2_hex)?).map_err(|_| "WAL utf8 k2".to_string())?;
            let val =
                String::from_utf8(hex_decode(val_hex)?).map_err(|_| "WAL utf8 val".to_string())?;
            entries.push(WalEntry { kind, k1, k2, val });
        }
        Ok(entries)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_persists_fsync_survives_reopen_and_rejects_tamper() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("korus_wal_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let wal = WalLog::open_in_dir(&dir, "state.wal").unwrap();
        wal.append("mem", "episodic", "e1", "first event").unwrap();
        wal.append("vec", "docs", "d1", "ml-dsa-65 signature").unwrap();

        let wal_reopened = WalLog::open_in_dir(&dir, "state.wal").unwrap();
        let rows = wal_reopened.load_verified().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].kind, "mem");
        assert_eq!(rows[0].val, "first event");
        assert_eq!(rows[1].k2, "d1");

        // Tamper 1 byte -> must fail checksum check loudly
        let mut raw = fs::read_to_string(wal.path()).unwrap();
        let flipped = raw.replacen('a', "b", 1);
        raw = if flipped == raw { raw.replacen('0', "1", 1) } else { flipped };
        fs::write(wal.path(), raw).unwrap();
        assert!(wal_reopened.load_verified().unwrap_err().contains("tamper"));

        let _ = fs::remove_dir_all(&dir);
    }
}
