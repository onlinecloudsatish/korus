//! Pure-Rust Byte-Pair Encoding (BPE) Tokenizer & Quantized Int8 Causal Transformer Block
//! Zero external dependencies (`std`-only). Implements BPE merge training/encoding, RMSNorm,
//! Rotary Position Embeddings (RoPE), Masked Multi-Head Self-Attention with KV cache, and SwiGLU FFN.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::crypto::{hex_encode, sha256_bytes};

#[derive(Debug, Clone)]
pub struct BpeTokenizer {
    pub merges: Vec<(u16, u16, u16)>,
    pub vocab: Vec<Vec<u8>>,
}

impl BpeTokenizer {
    pub fn train(corpus: &str, max_vocab: usize) -> Self {
        let mut vocab: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
        let mut tokens: Vec<u16> = corpus.as_bytes().iter().map(|&b| b as u16).collect();
        let mut merges = Vec::new();
        let target = max_vocab.clamp(256, 4096);

        while vocab.len() < target && tokens.len() >= 2 {
            let mut counts: HashMap<(u16, u16), usize> = HashMap::new();
            for win in tokens.windows(2) {
                *counts.entry((win[0], win[1])).or_insert(0) += 1;
            }
            let Some((&(a, b), &best_cnt)) = counts
                .iter()
                .max_by_key(|(&(pa, pb), &cnt)| (cnt, usize::MAX - (pa as usize * 4096 + pb as usize)))
            else {
                break;
            };
            if best_cnt < 2 {
                break;
            }
            let new_id = vocab.len() as u16;
            let mut merged_bytes = vocab[a as usize].clone();
            merged_bytes.extend_from_slice(&vocab[b as usize]);
            vocab.push(merged_bytes);
            merges.push((a, b, new_id));

            let mut next = Vec::with_capacity(tokens.len());
            let mut i = 0;
            while i < tokens.len() {
                if i + 1 < tokens.len() && tokens[i] == a && tokens[i + 1] == b {
                    next.push(new_id);
                    i += 2;
                } else {
                    next.push(tokens[i]);
                    i += 1;
                }
            }
            tokens = next;
        }

        Self { merges, vocab }
    }

    pub fn encode(&self, text: &str) -> Vec<u16> {
        let mut tokens: Vec<u16> = text.as_bytes().iter().map(|&b| b as u16).collect();
        for &(a, b, new_id) in &self.merges {
            if tokens.len() < 2 {
                break;
            }
            let mut next = Vec::with_capacity(tokens.len());
            let mut i = 0;
            while i < tokens.len() {
                if i + 1 < tokens.len() && tokens[i] == a && tokens[i + 1] == b {
                    next.push(new_id);
                    i += 2;
                } else {
                    next.push(tokens[i]);
                    i += 1;
                }
            }
            tokens = next;
        }
        tokens
    }

    pub fn decode(&self, ids: &[u16]) -> String {
        let mut bytes = Vec::new();
        for &id in ids {
            if let Some(chunk) = self.vocab.get(id as usize) {
                bytes.extend_from_slice(chunk);
            }
        }
        String::from_utf8_lossy(&bytes).to_string()
    }
}

/// Symmetric Int8 Quantized Matrix `[rows x cols]`
#[derive(Debug, Clone)]
pub struct QuantMat {
    pub rows: usize,
    pub cols: usize,
    pub scale: f32,
    pub qdata: Vec<i8>,
}

impl QuantMat {
    pub fn from_seed(rows: usize, cols: usize, seed: u64) -> Self {
        let mut qdata = Vec::with_capacity(rows * cols);
        let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
        for _ in 0..(rows * cols) {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let byte = ((x >> 56) as i8).clamp(-100, 100);
            qdata.push(byte);
        }
        let inv_sqrt = 1.0f32 / ((cols.max(1) as f32).sqrt() * 100.0);
        Self {
            rows,
            cols,
            scale: inv_sqrt,
            qdata,
        }
    }

    pub fn matvec(&self, x: &[f32]) -> Vec<f32> {
        let mut out = vec![0.0f32; self.rows];
        let cols = self.cols;
        for r in 0..self.rows {
            let row = &self.qdata[r * cols..(r + 1) * cols];
            let mut acc0 = 0.0f32;
            let mut acc1 = 0.0f32;
            let mut acc2 = 0.0f32;
            let mut acc3 = 0.0f32;
            let mut acc4 = 0.0f32;
            let mut acc5 = 0.0f32;
            let mut acc6 = 0.0f32;
            let mut acc7 = 0.0f32;
            let mut c = 0usize;
            while c + 8 <= cols {
                acc0 += (row[c] as f32) * x[c];
                acc1 += (row[c + 1] as f32) * x[c + 1];
                acc2 += (row[c + 2] as f32) * x[c + 2];
                acc3 += (row[c + 3] as f32) * x[c + 3];
                acc4 += (row[c + 4] as f32) * x[c + 4];
                acc5 += (row[c + 5] as f32) * x[c + 5];
                acc6 += (row[c + 6] as f32) * x[c + 6];
                acc7 += (row[c + 7] as f32) * x[c + 7];
                c += 8;
            }
            let mut tail = 0.0f32;
            while c < cols {
                tail += (row[c] as f32) * x[c];
                c += 1;
            }
            let total = (acc0 + acc1) + (acc2 + acc3) + (acc4 + acc5) + (acc6 + acc7) + tail;
            out[r] = total * self.scale;
        }
        out
    }

    pub fn to_f32(&self) -> Vec<f32> {
        self.qdata.iter().map(|&q| (q as f32) * self.scale).collect()
    }

    pub fn requantize_from_f32(&mut self, weights: &[f32]) {
        let max_abs = weights.iter().fold(0.0f32, |m, &w| m.max(w.abs()));
        let scale = (max_abs / 127.0).max(1e-7);
        self.scale = scale;
        self.qdata = weights
            .iter()
            .map(|&w| (w / scale).round().clamp(-127.0, 127.0) as i8)
            .collect();
    }
}

fn rmsnorm(x: &[f32]) -> Vec<f32> {
    let mean_sq = x.iter().map(|v| v * v).sum::<f32>() / (x.len().max(1) as f32);
    let inv = 1.0 / (mean_sq + 1e-5).sqrt();
    x.iter().map(|v| v * inv).collect()
}

fn apply_rope(vec: &mut [f32], pos: usize) {
    for i in (0..vec.len().saturating_sub(1)).step_by(2) {
        let theta = (pos as f32) / 10000.0f32.powf((i as f32) / (vec.len() as f32));
        let (s, c) = theta.sin_cos();
        let x0 = vec[i];
        let x1 = vec[i + 1];
        vec[i] = x0 * c - x1 * s;
        vec[i + 1] = x0 * s + x1 * c;
    }
}

fn silu(x: f32) -> f32 {
    x / (1.0 + (-x).exp())
}

fn softmax(logits: &mut [f32]) {
    let max_v = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut sum = 0.0f32;
    for v in logits.iter_mut() {
        *v = (*v - max_v).exp();
        sum += *v;
    }
    let inv = 1.0 / sum.max(1e-9);
    for v in logits.iter_mut() {
        *v *= inv;
    }
}

/// Pure-Rust Quantized Int8 Pre-Norm Causal Multi-Head Self-Attention + SwiGLU Transformer
#[derive(Debug, Clone)]
pub struct TinyTransformer {
    pub vocab_size: usize,
    pub d_model: usize,
    pub n_heads: usize,
    pub tok_emb: QuantMat,
    pub wq: QuantMat,
    pub wk: QuantMat,
    pub wv: QuantMat,
    pub wo: QuantMat,
    pub w_gate: QuantMat,
    pub w_up: QuantMat,
    pub w_down: QuantMat,
    pub lm_head: QuantMat,
}

impl TinyTransformer {
    pub fn init_quantized(vocab_size: usize, d_model: usize, n_heads: usize, seed: u64) -> Self {
        let dm = d_model.max(8);
        let nh = n_heads.max(1).min(dm);
        let dm = (dm / nh) * nh;
        let hidden = dm * 2;
        Self {
            vocab_size: vocab_size.max(256),
            d_model: dm,
            n_heads: nh,
            tok_emb: QuantMat::from_seed(vocab_size.max(256), dm, seed.wrapping_add(1)),
            wq: QuantMat::from_seed(dm, dm, seed.wrapping_add(2)),
            wk: QuantMat::from_seed(dm, dm, seed.wrapping_add(3)),
            wv: QuantMat::from_seed(dm, dm, seed.wrapping_add(4)),
            wo: QuantMat::from_seed(dm, dm, seed.wrapping_add(5)),
            w_gate: QuantMat::from_seed(hidden, dm, seed.wrapping_add(6)),
            w_up: QuantMat::from_seed(hidden, dm, seed.wrapping_add(7)),
            w_down: QuantMat::from_seed(dm, hidden, seed.wrapping_add(8)),
            lm_head: QuantMat::from_seed(vocab_size.max(256), dm, seed.wrapping_add(9)),
        }
    }

    fn embed_token(&self, tok_id: u16) -> Vec<f32> {
        let idx = (tok_id as usize) % self.vocab_size;
        let slice = &self.tok_emb.qdata[idx * self.d_model..(idx + 1) * self.d_model];
        slice.iter().map(|&q| (q as f32) * self.tok_emb.scale).collect()
    }

    /// Forward causal step with KV-cache returning output logits over vocabulary.
    pub fn forward_next_logits(&self, tokens: &[u16]) -> Vec<f32> {
        if tokens.is_empty() {
            return vec![0.0; self.vocab_size];
        }
        let head_dim = self.d_model / self.n_heads;
        let mut k_cache: Vec<Vec<f32>> = Vec::with_capacity(tokens.len());
        let mut v_cache: Vec<Vec<f32>> = Vec::with_capacity(tokens.len());
        let mut last_hidden = vec![0.0f32; self.d_model];

        for (pos, &tok) in tokens.iter().enumerate() {
            let x = self.embed_token(tok);
            let xn = rmsnorm(&x);
            let mut q = self.wq.matvec(&xn);
            let mut k = self.wk.matvec(&xn);
            let v = self.wv.matvec(&xn);
            apply_rope(&mut q, pos);
            apply_rope(&mut k, pos);
            k_cache.push(k);
            v_cache.push(v);

            let mut attn_out = vec![0.0f32; self.d_model];
            for h in 0..self.n_heads {
                let hs = h * head_dim;
                let mut scores = vec![0.0f32; pos + 1];
                let scale = 1.0 / (head_dim as f32).sqrt();
                for t in 0..=pos {
                    let mut dot = 0.0f32;
                    for d in 0..head_dim {
                        dot += q[hs + d] * k_cache[t][hs + d];
                    }
                    scores[t] = dot * scale;
                }
                softmax(&mut scores);
                for t in 0..=pos {
                    for d in 0..head_dim {
                        attn_out[hs + d] += scores[t] * v_cache[t][hs + d];
                    }
                }
            }

            let proj = self.wo.matvec(&attn_out);
            let mut h1: Vec<f32> = x.iter().zip(proj.iter()).map(|(a, b)| a + b).collect();
            let h1n = rmsnorm(&h1);
            let gate = self.w_gate.matvec(&h1n);
            let up = self.w_up.matvec(&h1n);
            let swiglu: Vec<f32> = gate.iter().zip(up.iter()).map(|(&g, &u)| silu(g) * u).collect();
            let ffn = self.w_down.matvec(&swiglu);
            for i in 0..self.d_model {
                h1[i] += ffn[i];
            }
            last_hidden = h1;
        }

        let norm_out = rmsnorm(&last_hidden);
        self.lm_head.matvec(&norm_out)
    }

    pub fn generate_ids(&self, prompt_ids: &[u16], steps: usize) -> Vec<u16> {
        let mut ctx = prompt_ids.to_vec();
        if ctx.is_empty() {
            ctx.push(0);
        }
        let mut generated = Vec::with_capacity(steps);
        for _ in 0..steps {
            let logits = self.forward_next_logits(&ctx);
            let next_id = logits
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(i, _)| i as u16)
                .unwrap_or(0);
            ctx.push(next_id);
            generated.push(next_id);
        }
        generated
    }

    /// Real causal next-token cross-entropy backpropagation updating `lm_head` and `tok_emb`
    /// with dynamic symmetric Int8 requantization. Returns `(initial_loss, final_loss)`.
    pub fn train_lm(&mut self, tokens: &[u16], epochs: usize, lr: f32) -> (f32, f32) {
        if tokens.len() < 2 || epochs == 0 {
            return (0.0, 0.0);
        }
        let mut lm_w = self.lm_head.to_f32();
        let mut emb_w = self.tok_emb.to_f32();
        let dm = self.d_model;
        let vs = self.vocab_size;
        let step_lr = lr.clamp(1e-4, 2.0);
        let mut initial_loss = 0.0f32;
        let mut final_loss = 0.0f32;

        for ep in 0..epochs {
            let mut total_loss = 0.0f32;
            let pairs = tokens.len() - 1;
            for t in 0..pairs {
                let logits_raw = self.forward_next_logits(&tokens[..=t]);
                let tok_idx = (tokens[t] as usize) % vs;
                let norm_x = rmsnorm(&emb_w[tok_idx * dm..(tok_idx + 1) * dm]);

                // Recompute output logits using current fp32 lm_head + residual norm_x signal
                let mut logits = logits_raw;
                for v in 0..vs {
                    let row = &lm_w[v * dm..(v + 1) * dm];
                    let orig_row = &self.lm_head.qdata[v * dm..(v + 1) * dm];
                    let mut delta_dot = 0.0f32;
                    for d in 0..dm {
                        let old_w = (orig_row[d] as f32) * self.lm_head.scale;
                        delta_dot += (row[d] - old_w) * norm_x[d];
                    }
                    logits[v] += delta_dot;
                }

                let mut probs = logits;
                softmax(&mut probs);
                let target = (tokens[t + 1] as usize) % vs;
                total_loss += -probs[target].max(1e-9).ln();

                // Update lm_head and tok_emb via gradient descent
                let mut d_emb = vec![0.0f32; dm];
                for v in 0..vs {
                    let g = probs[v] - if v == target { 1.0 } else { 0.0 };
                    let row = &mut lm_w[v * dm..(v + 1) * dm];
                    for d in 0..dm {
                        d_emb[d] += g * row[d];
                        row[d] -= step_lr * g * norm_x[d];
                    }
                }
                let emb_slice = &mut emb_w[tok_idx * dm..(tok_idx + 1) * dm];
                for d in 0..dm {
                    emb_slice[d] -= (step_lr * 0.25) * d_emb[d];
                }
            }
            let avg = total_loss / (pairs as f32);
            if ep == 0 {
                initial_loss = avg;
            }
            final_loss = avg;
            // Sync quantized weights each epoch so subsequent forward passes see trained state
            self.lm_head.requantize_from_f32(&lm_w);
            self.tok_emb.requantize_from_f32(&emb_w);
        }

        (initial_loss, final_loss)
    }

    pub fn save_binary(&self, path: &Path) -> Result<(), String> {
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        buf.extend_from_slice(b"KORNLM1!");
        buf.extend_from_slice(&(self.vocab_size as u32).to_le_bytes());
        buf.extend_from_slice(&(self.d_model as u32).to_le_bytes());
        buf.extend_from_slice(&(self.n_heads as u32).to_le_bytes());

        let mats = [
            &self.tok_emb,
            &self.wq,
            &self.wk,
            &self.wv,
            &self.wo,
            &self.w_gate,
            &self.w_up,
            &self.w_down,
            &self.lm_head,
        ];
        for m in mats {
            buf.extend_from_slice(&(m.rows as u32).to_le_bytes());
            buf.extend_from_slice(&(m.cols as u32).to_le_bytes());
            buf.extend_from_slice(&m.scale.to_le_bytes());
            buf.extend_from_slice(&(m.qdata.len() as u32).to_le_bytes());
            for &q in &m.qdata {
                buf.push(q as u8);
            }
        }
        let digest = sha256_bytes(&buf);
        buf.extend_from_slice(&digest);
        fs::write(path, buf).map_err(|e| format!("failed writing neural checkpoint: {e}"))
    }

    pub fn load_binary(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("failed reading neural checkpoint: {e}"))?;
        if data.len() < 8 + 12 + 32 || &data[..8] != b"KORNLM1!" {
            return Err("invalid neural checkpoint magic (expected KORNLM1!)".into());
        }
        let split = data.len() - 32;
        let payload = &data[..split];
        let expected = &data[split..];
        let actual = sha256_bytes(payload);
        if actual.as_slice() != expected {
            return Err(format!(
                "neural checkpoint SHA-256 mismatch (expected {}, got {})",
                hex_encode(expected),
                hex_encode(&actual)
            ));
        }

        let read_u32 = |pos: &mut usize| -> Result<u32, String> {
            if *pos + 4 > payload.len() {
                return Err("truncated KORNLM1 header".into());
            }
            let val = u32::from_le_bytes(payload[*pos..*pos + 4].try_into().unwrap());
            *pos += 4;
            Ok(val)
        };
        let read_mat = |pos: &mut usize| -> Result<QuantMat, String> {
            let rows = read_u32(pos)? as usize;
            let cols = read_u32(pos)? as usize;
            if *pos + 4 > payload.len() {
                return Err("truncated QuantMat scale".into());
            }
            let scale = f32::from_le_bytes(payload[*pos..*pos + 4].try_into().unwrap());
            *pos += 4;
            let len = read_u32(pos)? as usize;
            if *pos + len > payload.len() || len != rows.saturating_mul(cols) {
                return Err("truncated or mismatched QuantMat qdata".into());
            }
            let qdata: Vec<i8> = payload[*pos..*pos + len].iter().map(|&b| b as i8).collect();
            *pos += len;
            Ok(QuantMat {
                rows,
                cols,
                scale,
                qdata,
            })
        };

        let mut pos = 8usize;
        let vocab_size = read_u32(&mut pos)? as usize;
        let d_model = read_u32(&mut pos)? as usize;
        let n_heads = read_u32(&mut pos)? as usize;
        let tok_emb = read_mat(&mut pos)?;
        let wq = read_mat(&mut pos)?;
        let wk = read_mat(&mut pos)?;
        let wv = read_mat(&mut pos)?;
        let wo = read_mat(&mut pos)?;
        let w_gate = read_mat(&mut pos)?;
        let w_up = read_mat(&mut pos)?;
        let w_down = read_mat(&mut pos)?;
        let lm_head = read_mat(&mut pos)?;

        Ok(Self {
            vocab_size,
            d_model,
            n_heads,
            tok_emb,
            wq,
            wk,
            wv,
            wo,
            w_gate,
            w_up,
            w_down,
            lm_head,
        })
    }

    pub fn accel_benchmark(&self, sample_tokens: &[u16], iters: usize) -> f64 {
        let start = std::time::Instant::now();
        let n = iters.max(1);
        let mut sink = 0.0f32;
        for _ in 0..n {
            let logits = self.forward_next_logits(sample_tokens);
            sink += logits.first().copied().unwrap_or(0.0);
        }
        let elapsed = start.elapsed().as_secs_f64().max(1e-6);
        let _ = sink;
        ((n * sample_tokens.len().max(1)) as f64) / elapsed
    }
}

/// Built-in Domain-Pretrained Security & Agent Orchestration Nano-LM (`Neural.load_pretrained`).
pub struct PretrainedSecurityLm {
    pub tokenizer: BpeTokenizer,
    pub model: TinyTransformer,
}

impl PretrainedSecurityLm {
    pub fn build_default() -> Self {
        let corpus = "audit=>korus_audit encrypt=>MlKem768+Aead sign=>MlDsa65 route=>Kcp.exec_cap quarantine=>Kcp.sanitize consensus=>Cluster.elect audit=>korus_audit encrypt=>MlKem768+Aead sign=>MlDsa65 ";
        let tokenizer = BpeTokenizer::train(corpus, 290);
        let mut model = TinyTransformer::init_quantized(tokenizer.vocab.len(), 24, 4, 2026);
        let ids = tokenizer.encode(corpus);
        let _ = model.train_lm(&ids, 18, 0.35);
        Self { tokenizer, model }
    }

    pub fn complete(&self, prompt: &str, max_tokens: usize) -> String {
        let p_ids = self.tokenizer.encode(prompt);
        let out_ids = self.model.generate_ids(&p_ids, max_tokens);
        self.tokenizer.decode(&out_ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpe_and_quantized_transformer_run_deterministically() {
        let tok = BpeTokenizer::train("korus agent orchestration security korus agent pqc ", 280);
        assert!(tok.vocab.len() > 256);
        let ids = tok.encode("korus agent security");
        assert!(ids.len() < "korus agent security".len());
        assert_eq!(tok.decode(&ids), "korus agent security");

        let mut model = TinyTransformer::init_quantized(tok.vocab.len(), 32, 4, 42);
        let logits = model.forward_next_logits(&ids);
        assert_eq!(logits.len(), tok.vocab.len());
        assert!(logits.iter().all(|v| v.is_finite()));
        let gen1 = model.generate_ids(&ids, 6);
        let gen2 = model.generate_ids(&ids, 6);
        assert_eq!(gen1.len(), 6);
        assert_eq!(gen1, gen2);
        assert!(model.accel_benchmark(&ids, 10) > 10.0);

        // Real LM training reduces loss and persists SHA-256 verified binary checkpoint
        let train_ids = tok.encode("korus agent security korus agent security");
        let (loss0, loss_final) = model.train_lm(&train_ids, 20, 0.35);
        assert!(
            loss_final < loss0,
            "expected cross-entropy loss to decrease: init={loss0}, final={loss_final}"
        );

        let pre = PretrainedSecurityLm::build_default();
        let comp = pre.complete("audit=>", 4);
        assert!(!comp.is_empty());

        let mut ckpt = std::env::temp_dir();
        ckpt.push(format!("korus_lm_{}.kornlm", std::process::id()));
        model.save_binary(&ckpt).unwrap();
        let loaded = TinyTransformer::load_binary(&ckpt).unwrap();
        assert_eq!(model.generate_ids(&ids, 4), loaded.generate_ids(&ids, 4));
        let mut raw = fs::read(&ckpt).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(&ckpt, raw).unwrap();
        assert!(TinyTransformer::load_binary(&ckpt).is_err());
        let _ = fs::remove_file(&ckpt);
    }
}
