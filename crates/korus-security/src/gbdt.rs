//! Pure-Rust Gradient-Boosted Decision Trees (`Gbdt`) for Tabular Prediction & Drift Risk Scoring
//! Implements genuine second-order gradient/hessian boosting (L2 regression & binary logistic classification)
//! with exact split-gain computation, L2 regularization, shrinkage, and per-feature gain importance.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoostObjective {
    RegressionL2,
    BinaryLogistic,
}

#[derive(Debug, Clone)]
pub enum TreeNode {
    Leaf {
        weight: f64,
    },
    Split {
        feature: usize,
        threshold: f64,
        gain: f64,
        left: Box<TreeNode>,
        right: Box<TreeNode>,
    },
}

#[derive(Debug, Clone)]
pub struct GbdtModel {
    pub objective: BoostObjective,
    pub base_score: f64,
    pub learning_rate: f64,
    pub lambda_reg: f64,
    pub max_depth: usize,
    pub num_features: usize,
    pub trees: Vec<TreeNode>,
    pub feature_gains: Vec<f64>,
}

fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    }
}

fn eval_tree(node: &TreeNode, row: &[f64]) -> f64 {
    match node {
        TreeNode::Leaf { weight } => *weight,
        TreeNode::Split {
            feature,
            threshold,
            left,
            right,
            ..
        } => {
            let val = row.get(*feature).copied().unwrap_or(0.0);
            if val <= *threshold {
                eval_tree(left, row)
            } else {
                eval_tree(right, row)
            }
        }
    }
}

fn build_tree(
    x: &[Vec<f64>],
    indices: &[usize],
    grads: &[f64],
    hess: &[f64],
    depth: usize,
    max_depth: usize,
    lambda_reg: f64,
    min_child_weight: f64,
    num_features: usize,
    feature_gains: &mut [f64],
) -> TreeNode {
    let g_sum: f64 = indices.iter().map(|&i| grads[i]).sum();
    let h_sum: f64 = indices.iter().map(|&i| hess[i]).sum();
    let leaf_weight = -g_sum / (h_sum + lambda_reg);

    if depth >= max_depth || indices.len() < 2 {
        return TreeNode::Leaf { weight: leaf_weight };
    }

    let parent_score = (g_sum * g_sum) / (h_sum + lambda_reg);
    let mut best_gain = 0.0f64;
    let mut best_feat = 0usize;
    let mut best_thresh = 0.0f64;
    let mut best_split_found = false;

    for feat in 0..num_features {
        let mut sorted: Vec<(f64, usize)> = indices
            .iter()
            .map(|&i| (x[i][feat], i))
            .collect();
        sorted.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));

        let mut g_l = 0.0f64;
        let mut h_l = 0.0f64;
        for pos in 0..(sorted.len() - 1) {
            let idx = sorted[pos].1;
            g_l += grads[idx];
            h_l += hess[idx];
            if (sorted[pos].0 - sorted[pos + 1].0).abs() <= 1e-12 {
                continue;
            }
            let g_r = g_sum - g_l;
            let h_r = h_sum - h_l;
            if h_l < min_child_weight || h_r < min_child_weight {
                continue;
            }
            let gain = 0.5
                * ((g_l * g_l) / (h_l + lambda_reg)
                    + (g_r * g_r) / (h_r + lambda_reg)
                    - parent_score);
            if gain > best_gain + 1e-9 {
                best_gain = gain;
                best_feat = feat;
                best_thresh = 0.5 * (sorted[pos].0 + sorted[pos + 1].0);
                best_split_found = true;
            }
        }
    }

    if !best_split_found {
        return TreeNode::Leaf { weight: leaf_weight };
    }

    feature_gains[best_feat] += best_gain;
    let mut left_idx = Vec::new();
    let mut right_idx = Vec::new();
    for &i in indices {
        if x[i][best_feat] <= best_thresh {
            left_idx.push(i);
        } else {
            right_idx.push(i);
        }
    }
    if left_idx.is_empty() || right_idx.is_empty() {
        return TreeNode::Leaf { weight: leaf_weight };
    }

    let left = build_tree(
        x,
        &left_idx,
        grads,
        hess,
        depth + 1,
        max_depth,
        lambda_reg,
        min_child_weight,
        num_features,
        feature_gains,
    );
    let right = build_tree(
        x,
        &right_idx,
        grads,
        hess,
        depth + 1,
        max_depth,
        lambda_reg,
        min_child_weight,
        num_features,
        feature_gains,
    );

    TreeNode::Split {
        feature: best_feat,
        threshold: best_thresh,
        gain: best_gain,
        left: Box::new(left),
        right: Box::new(right),
    }
}

impl GbdtModel {
    pub fn train(
        x: &[Vec<f64>],
        y: &[f64],
        objective: BoostObjective,
        n_estimators: usize,
        learning_rate: f64,
        max_depth: usize,
        lambda_reg: f64,
    ) -> Result<Self, String> {
        if x.is_empty() || x.len() != y.len() {
            return Err("GbdtModel::train requires non-empty equal-length X and y".into());
        }
        let num_features = x[0].len();
        if num_features == 0 || x.iter().any(|r| r.len() != num_features) {
            return Err("GbdtModel::train requires consistent non-zero feature dimensionality".into());
        }

        let n = x.len();
        let mean_y = y.iter().sum::<f64>() / (n as f64);
        let base_score = match objective {
            BoostObjective::RegressionL2 => mean_y,
            BoostObjective::BinaryLogistic => {
                let p = mean_y.clamp(1e-4, 1.0 - 1e-4);
                (p / (1.0 - p)).ln()
            }
        };

        let mut preds = vec![base_score; n];
        let mut trees = Vec::with_capacity(n_estimators);
        let mut feature_gains = vec![0.0f64; num_features];
        let all_idx: Vec<usize> = (0..n).collect();

        for _ in 0..n_estimators {
            let mut grads = vec![0.0f64; n];
            let mut hess = vec![0.0f64; n];
            for i in 0..n {
                match objective {
                    BoostObjective::RegressionL2 => {
                        grads[i] = preds[i] - y[i];
                        hess[i] = 1.0;
                    }
                    BoostObjective::BinaryLogistic => {
                        let p = sigmoid(preds[i]);
                        grads[i] = p - y[i];
                        hess[i] = (p * (1.0 - p)).max(1e-6);
                    }
                }
            }

            let tree = build_tree(
                x,
                &all_idx,
                &grads,
                &hess,
                0,
                max_depth.clamp(1, 8),
                lambda_reg.max(1e-6),
                0.05,
                num_features,
                &mut feature_gains,
            );
            for i in 0..n {
                preds[i] += learning_rate * eval_tree(&tree, &x[i]);
            }
            trees.push(tree);
        }

        Ok(Self {
            objective,
            base_score,
            learning_rate,
            lambda_reg,
            max_depth,
            num_features,
            trees,
            feature_gains,
        })
    }

    pub fn predict_raw(&self, row: &[f64]) -> f64 {
        let mut s = self.base_score;
        for t in &self.trees {
            s += self.learning_rate * eval_tree(t, row);
        }
        s
    }

    pub fn predict(&self, row: &[f64]) -> f64 {
        let raw = self.predict_raw(row);
        match self.objective {
            BoostObjective::RegressionL2 => raw,
            BoostObjective::BinaryLogistic => sigmoid(raw),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gbdt_learns_nonlinear_risk_classification_and_regression() {
        // Binary classification: high risk when fanout > 3 AND pqc_vuln > 0
        let x = vec![
            vec![1.0, 0.0],
            vec![2.0, 0.0],
            vec![5.0, 0.0],
            vec![1.0, 2.0],
            vec![4.0, 1.0],
            vec![6.0, 2.0],
            vec![7.0, 3.0],
            vec![2.0, 1.0],
        ];
        let y = vec![0.0, 0.0, 0.0, 0.0, 1.0, 1.0, 1.0, 0.0];
        let model = GbdtModel::train(&x, &y, BoostObjective::BinaryLogistic, 25, 0.3, 3, 0.5).unwrap();
        assert!(model.predict(&[6.0, 2.0]) > 0.80);
        assert!(model.predict(&[1.0, 0.0]) < 0.20);
        assert!(model.feature_gains.iter().sum::<f64>() > 0.1);

        // Regression: y = 2*x0 + 3*x1
        let yr: Vec<f64> = x.iter().map(|r| 2.0 * r[0] + 3.0 * r[1]).collect();
        let reg = GbdtModel::train(&x, &yr, BoostObjective::RegressionL2, 30, 0.25, 3, 0.1).unwrap();
        let p = reg.predict(&[5.0, 0.0]);
        assert!((p - 10.0).abs() < 1.5, "got {p}");
    }
}
