//! Pure-Rust Byte-Pair Encoding (BPE) Tokenizer & Quantized Int8 Causal Transformer Block
//! Zero external dependencies (`std`-only). Implements BPE merge training/encoding, RMSNorm,
//! Rotary Position Embeddings (RoPE), Masked Multi-Head Self-Attention with KV cache, and SwiGLU FFN.

use std::collections::HashMap;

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
        for r in 0..self.rows {
            let row = &self.qdata[r * self.cols..(r + 1) * self.cols];
            let mut acc = 0.0f32;
            for (c, &w) in row.iter().enumerate() {
                acc += (w as f32) * x[c];
            }
            out[r] = acc * self.scale;
        }
        out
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

        let model = TinyTransformer::init_quantized(tok.vocab.len(), 32, 4, 42);
        let logits = model.forward_next_logits(&ids);
        assert_eq!(logits.len(), tok.vocab.len());
        assert!(logits.iter().all(|v| v.is_finite()));
        let gen1 = model.generate_ids(&ids, 6);
        let gen2 = model.generate_ids(&ids, 6);
        assert_eq!(gen1.len(), 6);
        assert_eq!(gen1, gen2);
    }
}
