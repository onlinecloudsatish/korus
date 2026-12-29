//! Pure-Rust deterministic embeddings, hybrid vector similarity, Agentic RAG scoring,
//! and LLMOps evaluation primitives (zero external crate dependencies).

use std::collections::HashSet;

fn fnv1a_u64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn tokenize_terms(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 2)
        .map(|s| s.to_string())
        .collect()
}

/// Computes a deterministic L2-normalized 64-dim vector from word unigrams + char trigrams.
pub fn embed_text_64(text: &str) -> [f64; 64] {
    let mut vec = [0.0f64; 64];
    let lower = text.to_ascii_lowercase();
    for term in tokenize_terms(&lower) {
        let h = fnv1a_u64(term.as_bytes());
        let idx = (h % 64) as usize;
        let sign = if ((h >> 8) & 1) == 0 { 1.0 } else { -1.0 };
        vec[idx] += sign * 2.0;

        let b = term.as_bytes();
        if b.len() >= 3 {
            for win in b.windows(3) {
                let th = fnv1a_u64(win);
                let tidx = (th % 64) as usize;
                let tsign = if ((th >> 8) & 1) == 0 { 1.0 } else { -1.0 };
                vec[tidx] += tsign;
            }
        }
    }
    let norm = vec.iter().map(|x| x * x).sum::<f64>().sqrt();
    if norm > 0.0 {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

/// Hybrid cosine + lexical overlap similarity scaled to `0..=100`.
pub fn cosine_similarity_pct(a: &str, b: &str) -> i64 {
    if a.trim().is_empty() || b.trim().is_empty() {
        return 0;
    }
    if a.trim().eq_ignore_ascii_case(b.trim()) {
        return 100;
    }
    let va = embed_text_64(a);
    let vb = embed_text_64(b);
    let cos: f64 = va.iter().zip(vb.iter()).map(|(x, y)| x * y).sum::<f64>().clamp(0.0, 1.0);

    let ta: HashSet<String> = tokenize_terms(a).into_iter().collect();
    let tb: HashSet<String> = tokenize_terms(b).into_iter().collect();
    let overlap = if ta.is_empty() || tb.is_empty() {
        0.0
    } else {
        let inter = ta.intersection(&tb).count() as f64;
        let min_len = ta.len().min(tb.len()) as f64;
        inter / min_len
    };

    let combined = ((0.55 * cos) + (0.45 * overlap)) * 100.0;
    combined.round().clamp(0.0, 100.0) as i64
}

pub fn rerank_docs(query: &str, docs: &[String]) -> Vec<String> {
    let mut scored: Vec<(i64, usize, &String)> = docs
        .iter()
        .enumerate()
        .map(|(i, d)| (cosine_similarity_pct(query, d), i, d))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, d)| d.clone()).collect()
}

/// Evaluates how well an LLM response's content tokens are grounded in `context` (`0..=100`).
pub fn eval_faithfulness_pct(answer: &str, context: &str) -> i64 {
    let ctx_terms: HashSet<String> = tokenize_terms(context).into_iter().collect();
    let ans_terms: Vec<String> = tokenize_terms(answer)
        .into_iter()
        .filter(|t| {
            !matches!(
                t.as_str(),
                "the" | "and" | "for" | "with" | "this" | "that" | "from" | "are" | "was" | "is"
            )
        })
        .collect();
    if ans_terms.is_empty() {
        return 0;
    }
    let grounded = ans_terms.iter().filter(|t| ctx_terms.contains(*t)).count();
    ((grounded * 100) / ans_terms.len()) as i64
}

/// Scores percentage (`0..=100`) of rubric keywords present in `response`.
pub fn eval_rubric_pct(response: &str, keywords: &[String]) -> i64 {
    if keywords.is_empty() {
        return 100;
    }
    let lower = response.to_ascii_lowercase();
    let matched = keywords
        .iter()
        .filter(|kw| !kw.is_empty() && lower.contains(&kw.to_ascii_lowercase()))
        .count();
    ((matched * 100) / keywords.len()) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_similarity_reranking_and_eval_work() {
        assert_eq!(cosine_similarity_pct("postgres sql query", "postgres sql query"), 100);
        let sim_rel = cosine_similarity_pct("postgres sql parameterization", "prevent sql injection with parameterized postgres query");
        let sim_unrel = cosine_similarity_pct("postgres sql parameterization", "chocolate cake baking recipe");
        assert!(sim_rel > sim_unrel, "expected {sim_rel} > {sim_unrel}");

        let docs = vec![
            "banana smoothie recipe".to_string(),
            "post-quantum ring-lwe lattice kem".to_string(),
        ];
        let ranked = rerank_docs("lattice ring-lwe cryptography", &docs);
        assert_eq!(ranked[0], "post-quantum ring-lwe lattice kem");

        assert_eq!(
            eval_faithfulness_pct("Korus uses Ring-LWE lattice KEM", "Korus uses Ring-LWE lattice KEM in Rust"),
            100
        );
        assert!(
            eval_faithfulness_pct("Korus uses quantum teleportation dragons", "Korus implements Ring-LWE lattice KEM")
                < 50
        );
        assert_eq!(
            eval_rubric_pct("Approved after PQC check", &["approved".into(), "pqc".into()]),
            100
        );
    }
}
