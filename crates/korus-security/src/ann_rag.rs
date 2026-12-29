//! Pure-Rust Binary-Quantized IVF Approximate Nearest Neighbor Vector Engine & Document Chunker
//! Zero external dependencies (`std`-only). Provides multi-bucket coarse routing + binary Hamming pruning
//! + exact cosine reranking + recursive multi-language document chunking + SHA-256 checksummed binary snapshots.

use crate::crypto::{hex_encode, sha256_bytes};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const ANN_DIM: usize = 128;

#[derive(Debug, Clone)]
pub struct AnnRecord {
    pub doc_id: String,
    pub source: String,
    pub text: String,
    pub vec: [f32; ANN_DIM],
    pub bits: u128,
}

#[derive(Debug, Clone)]
pub struct AnnHit {
    pub doc_id: String,
    pub source: String,
    pub score: f32,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct TextChunk {
    pub source: String,
    pub chunk_index: usize,
    pub text: String,
}

fn fnv1a_u64(bytes: &[u8], seed: u64) -> u64 {
    let mut h = 0xcbf29ce484222325u64 ^ seed;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Deterministic signed feature-hashing 128-dim L2-normalized embedding + 128-bit binary quantizer.
pub fn embed_128(text: &str) -> ([f32; ANN_DIM], u128) {
    let mut v = [0.0f32; ANN_DIM];
    let clean = text.to_ascii_lowercase();

    // Word unigrams + bigrams
    let words: Vec<&str> = clean
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .collect();
    for (idx, w) in words.iter().enumerate() {
        let h1 = fnv1a_u64(w.as_bytes(), 0x1111_2222_3333_4444);
        let sign1 = if (h1 & 1) == 0 { 1.0f32 } else { -1.0f32 };
        let dim1 = ((h1 >> 8) as usize) % ANN_DIM;
        v[dim1] += sign1 * 2.0;

        if idx + 1 < words.len() {
            let mut bi = Vec::with_capacity(w.len() + 1 + words[idx + 1].len());
            bi.extend_from_slice(w.as_bytes());
            bi.push(b':');
            bi.extend_from_slice(words[idx + 1].as_bytes());
            let hb = fnv1a_u64(&bi, 0x5555_6666_7777_8888);
            let sb = if (hb & 1) == 0 { 1.0f32 } else { -1.0f32 };
            v[((hb >> 8) as usize) % ANN_DIM] += sb * 1.5;
        }
    }

    // Character trigrams for subword/code identifier recall
    let bytes = clean.as_bytes();
    if bytes.len() >= 3 {
        for win in bytes.windows(3) {
            let h = fnv1a_u64(win, 0x9e37_79b9_7f4a_7c15);
            let sign = if (h & 1) == 0 { 1.0f32 } else { -1.0f32 };
            v[((h >> 8) as usize) % ANN_DIM] += sign * 0.6;
        }
    } else if !bytes.is_empty() {
        let h = fnv1a_u64(bytes, 0x9e37_79b9_7f4a_7c15);
        v[(h as usize) % ANN_DIM] += 1.0;
    }

    let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-9 {
        for x in &mut v {
            *x /= norm;
        }
    }

    let mut bits = 0u128;
    for (i, &val) in v.iter().enumerate() {
        if val >= 0.0 {
            bits |= 1u128 << i;
        }
    }
    (v, bits)
}

fn cosine_128(a: &[f32; ANN_DIM], b: &[f32; ANN_DIM]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

/// Inverted-File + Binary Quantized ANN Index supporting multi-centroid routing and binary disk persistence.
#[derive(Debug, Clone)]
pub struct AnnIndex {
    pub num_centroids: usize,
    centroids: Vec<u128>,
    records: Vec<AnnRecord>,
    buckets: Vec<Vec<usize>>,
    id_map: HashMap<String, usize>,
}

impl AnnIndex {
    pub fn new(num_centroids: usize) -> Self {
        let k = num_centroids.clamp(1, 256);
        let mut centroids = Vec::with_capacity(k);
        for c in 0..k {
            // Deterministic quasi-orthogonal binary centroids using splitmix64
            let lo = fnv1a_u64(&c.to_le_bytes(), 0xA5A5_5A5A_1234_5678);
            let hi = fnv1a_u64(&c.to_le_bytes(), 0xF0E1_D2C3_B4A5_9687);
            centroids.push(((hi as u128) << 64) | (lo as u128));
        }
        Self {
            num_centroids: k,
            centroids,
            records: Vec::new(),
            buckets: vec![Vec::new(); k],
            id_map: HashMap::new(),
        }
    }

    fn nearest_centroids(&self, bits: u128, nprobe: usize) -> Vec<usize> {
        let mut dists: Vec<(u32, usize)> = self
            .centroids
            .iter()
            .enumerate()
            .map(|(i, &c)| ((bits ^ c).count_ones(), i))
            .collect();
        dists.sort_unstable_by_key(|&(d, _)| d);
        dists.into_iter().take(nprobe.min(self.num_centroids)).map(|(_, i)| i).collect()
    }

    pub fn upsert(&mut self, doc_id: &str, source: &str, text: &str) {
        let (vec, bits) = embed_128(text);
        if let Some(&idx) = self.id_map.get(doc_id) {
            self.records[idx] = AnnRecord {
                doc_id: doc_id.to_string(),
                source: source.to_string(),
                text: text.to_string(),
                vec,
                bits,
            };
            return;
        }
        let idx = self.records.len();
        self.id_map.insert(doc_id.to_string(), idx);
        let bucket_id = self.nearest_centroids(bits, 1)[0];
        self.records.push(AnnRecord {
            doc_id: doc_id.to_string(),
            source: source.to_string(),
            text: text.to_string(),
            vec,
            bits,
        });
        self.buckets[bucket_id].push(idx);
    }

    /// Two-stage ANN search:
    /// 1) Coarse IVF bucket probe (`nprobe` nearest binary centroids) + fast XOR popcount filter
    /// 2) Exact L2-normalized 128-dim cosine similarity rerank
    pub fn search(&self, query: &str, top_k: usize, nprobe: usize) -> Vec<AnnHit> {
        if self.records.is_empty() || top_k == 0 {
            return Vec::new();
        }
        let (q_vec, q_bits) = embed_128(query);
        let probe_buckets = self.nearest_centroids(q_bits, nprobe.max(1));
        let mut probed = vec![false; self.num_centroids];
        let mut candidates: Vec<(u32, usize)> = Vec::new();
        for b in probe_buckets {
            probed[b] = true;
            for &rec_idx in &self.buckets[b] {
                let hamming = (q_bits ^ self.records[rec_idx].bits).count_ones();
                candidates.push((hamming, rec_idx));
            }
        }
        // Adaptive probe widening: if sparse IVF buckets yielded fewer candidates than the
        // rerank pool (e.g., small indexes), expand in nearest-centroid order.
        let rerank_pool = (top_k * 8).max(32);
        let needed = rerank_pool.min(self.records.len());
        if candidates.len() < needed {
            for b in self.nearest_centroids(q_bits, self.num_centroids) {
                if !probed[b] {
                    probed[b] = true;
                    for &rec_idx in &self.buckets[b] {
                        let hamming = (q_bits ^ self.records[rec_idx].bits).count_ones();
                        candidates.push((hamming, rec_idx));
                    }
                    if candidates.len() >= needed {
                        break;
                    }
                }
            }
        }
        // Sort by binary Hamming distance first, retain generous rerank beam
        candidates.sort_unstable_by_key(|&(h, _)| h);

        let mut scored: Vec<(f32, usize)> = candidates
            .into_iter()
            .take(rerank_pool)
            .map(|(_, idx)| (cosine_128(&q_vec, &self.records[idx].vec), idx))
            .collect();
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

        scored
            .into_iter()
            .take(top_k)
            .map(|(score, idx)| {
                let r = &self.records[idx];
                let snippet: String = r.text.chars().take(160).collect();
                AnnHit {
                    doc_id: r.doc_id.clone(),
                    source: r.source.clone(),
                    score,
                    snippet,
                }
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn save_binary(&self, path: &Path) -> Result<usize, String> {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"KORANN1!");
        payload.extend_from_slice(&(self.num_centroids as u32).to_le_bytes());
        payload.extend_from_slice(&(self.records.len() as u32).to_le_bytes());
        for r in &self.records {
            let id_b = r.doc_id.as_bytes();
            let src_b = r.source.as_bytes();
            let txt_b = r.text.as_bytes();
            payload.extend_from_slice(&(id_b.len() as u32).to_le_bytes());
            payload.extend_from_slice(id_b);
            payload.extend_from_slice(&(src_b.len() as u32).to_le_bytes());
            payload.extend_from_slice(src_b);
            payload.extend_from_slice(&(txt_b.len() as u32).to_le_bytes());
            payload.extend_from_slice(txt_b);
        }
        let digest = sha256_bytes(&payload);
        let mut out = Vec::with_capacity(payload.len() + 32);
        out.extend_from_slice(&payload);
        out.extend_from_slice(&digest);
        fs::write(path, &out).map_err(|e| format!("failed to write ANN index {}: {e}", path.display()))?;
        Ok(out.len())
    }

    pub fn load_binary(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("failed to read ANN index {}: {e}", path.display()))?;
        if data.len() < 48 || &data[..8] != b"KORANN1!" {
            return Err("invalid KORANN1 header".into());
        }
        let split = data.len() - 32;
        let payload = &data[..split];
        let expected_sha = &data[split..];
        let actual_sha = sha256_bytes(payload);
        if actual_sha.as_slice() != expected_sha {
            return Err(format!(
                "ANN index checksum mismatch (expected {}, got {})",
                hex_encode(expected_sha),
                hex_encode(&actual_sha)
            ));
        }
        let k = u32::from_le_bytes(payload[8..12].try_into().unwrap()) as usize;
        let count = u32::from_le_bytes(payload[12..16].try_into().unwrap()) as usize;
        let mut idx = AnnIndex::new(k);
        let mut pos = 16usize;
        let read_str = |buf: &[u8], cur: &mut usize| -> Result<String, String> {
            if *cur + 4 > buf.len() {
                return Err("truncated ANN record length".into());
            }
            let len = u32::from_le_bytes(buf[*cur..*cur + 4].try_into().unwrap()) as usize;
            *cur += 4;
            if *cur + len > buf.len() {
                return Err("truncated ANN record string".into());
            }
            let s = String::from_utf8_lossy(&buf[*cur..*cur + len]).to_string();
            *cur += len;
            Ok(s)
        };
        for _ in 0..count {
            let doc_id = read_str(payload, &mut pos)?;
            let source = read_str(payload, &mut pos)?;
            let text = read_str(payload, &mut pos)?;
            idx.upsert(&doc_id, &source, &text);
        }
        Ok(idx)
    }
}

/// Splits text/source into overlapping semantic windows respecting line boundaries.
pub fn chunk_text(source: &str, content: &str, max_chars: usize, overlap: usize) -> Vec<TextChunk> {
    let max_c = max_chars.max(64);
    let ov = overlap.min(max_c / 2);
    let mut chunks = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return chunks;
    }

    let mut cur = String::new();
    let mut idx = 0usize;
    let mut chunk_id = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        if !cur.is_empty() && cur.len() + line.len() + 1 > max_c {
            chunks.push(TextChunk {
                source: source.to_string(),
                chunk_index: chunk_id,
                text: cur.trim().to_string(),
            });
            chunk_id += 1;
            let tail: String = cur
                .chars()
                .rev()
                .take(ov)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            cur = tail;
            if !cur.is_empty() && !cur.ends_with('\n') {
                cur.push('\n');
            }
        }
        cur.push_str(line);
        cur.push('\n');
        idx += 1;
    }
    if !cur.trim().is_empty() {
        chunks.push(TextChunk {
            source: source.to_string(),
            chunk_index: chunk_id,
            text: cur.trim().to_string(),
        });
    }
    chunks
}

/// Recursively ingests source & markdown documents from `dir` into an `AnnIndex`.
pub fn ingest_directory(dir: &Path, num_centroids: usize, max_chars: usize) -> Result<AnnIndex, String> {
    let mut files = Vec::new();
    collect_docs(dir, &mut files)?;
    files.sort();
    let mut idx = AnnIndex::new(num_centroids);
    for file in files {
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        let src = file.display().to_string();
        for ch in chunk_text(&src, &content, max_chars, max_chars / 5) {
            let doc_id = format!("{}#{}", ch.source, ch.chunk_index);
            idx.upsert(&doc_id, &ch.source, &ch.text);
        }
    }
    Ok(idx)
}

fn collect_docs(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    if dir.is_file() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.is_dir() {
            if matches!(name, "target" | ".git" | "node_modules" | ".venv" | "dist") {
                continue;
            }
            collect_docs(&p, out)?;
        } else if crate::languages::is_supported_file(&p)
            || matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("md" | "txt" | "toml" | "json" | "yaml" | "yml")
            )
        {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ann_index_routes_buckets_reranks_and_persists_with_sha256() {
        let mut idx = AnnIndex::new(8);
        idx.upsert("d1", "pqc.md", "NIST FIPS 203 ML-KEM-768 Kyber lattice key encapsulation");
        idx.upsert("d2", "food.md", "blueberry pancake syrup recipe flour milk eggs");
        idx.upsert("d3", "sec.md", "FIPS 204 ML-DSA-65 Dilithium post-quantum signature attestation");
        for i in 0..40 {
            idx.upsert(&format!("noise-{i}"), "noise.txt", &format!("unrelated batch item {i} widget invoice"));
        }

        let hits = idx.search("post-quantum ML-KEM lattice encapsulation", 2, 8);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].doc_id, "d1");
        assert!(hits[0].score > 0.35);

        let dir = std::env::temp_dir();
        let p = dir.join(format!("korus_ann_test_{}.ann", std::process::id()));
        let bytes = idx.save_binary(&p).unwrap();
        assert!(bytes > 100);
        let reloaded = AnnIndex::load_binary(&p).unwrap();
        assert_eq!(reloaded.len(), idx.len());
        let hits2 = reloaded.search("Dilithium ML-DSA signature", 2, 8);
        assert_eq!(hits2[0].doc_id, "d3");
        let _ = fs::remove_file(&p);
    }
}
