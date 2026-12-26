use std::{collections::HashMap, str::FromStr};

use anyhow::bail;

#[derive(Debug, Clone)]
pub struct StagedFilter {
    /// Smallest word index (0..=4) referenced by the pattern.
    /// Rounds producing h[0..min_word] can be completely omitted.
    pub min_word: usize,
    /// OpenCL boolean expressions evaluated at each stage (index 0..=4),
    /// where `h` is the `uint h[5]` array with `h[stage..=4]` already populated.
    /// Stages with `None` have no early check and are folded into a later stage.
    pub stage_expr: [Option<String>; 5],
    /// If `stage_expr[4]` is purely an exact 32-bit equality `h[4] == val`,
    /// stores `Some(val)` so CHUNK == 1 can compare `e == rotl(val - H4, 2)` directly.
    pub exact_h4: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct HashPattern {
    pub pattern: String,
    pub filter: String,
    pub possibliity: f64,
    pub staged: StagedFilter,
}

impl HashPattern {
    pub fn is_match(&self, hash: &[u8]) -> bool {
        if hash.len() != 20 {
            return false;
        }

        let hash_str = hex::encode_upper(hash);

        for (i, c) in self.pattern.chars().enumerate() {
            if c.is_ascii_hexdigit() && c != hash_str.chars().nth(i).unwrap() {
                return false;
            }
        }

        let mut map = HashMap::new();
        for (pos, c) in self.pattern.chars().enumerate() {
            if ('G'..='Z').contains(&c) {
                let hash_char = hash_str.chars().nth(pos).unwrap();
                let expect = map.entry(c).or_insert(hash_char);
                if *expect != hash_char {
                    return false;
                }
            }
        }

        true
    }
}

impl FromStr for HashPattern {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let pattern = match s.trim().replace(' ', "").to_ascii_uppercase() {
            x if x.len() <= 40 => "*".repeat(40 - x.len()) + &x,
            _ => bail!("Invalid pattern: {}", s),
        };

        let mut parts: Vec<String> = vec![];
        let mut raw_parts: [Vec<String>; 5] = Default::default();
        let mut raw_nibbles = [0usize; 5];
        let mut exact_h4_candidate: Option<u32> = None;

        // Handle fixed 0-9A-F
        let mut fixed_pos_count: usize = 0;
        for i in 0..=4 {
            let mut mask = String::new();
            let mut value = String::new();
            let mut word_fixed = 0usize;
            for j in 0..8 {
                let char = *pattern.chars().nth(i * 8 + j).get_or_insert(' ');
                if char.is_ascii_hexdigit() {
                    fixed_pos_count += 1;
                    word_fixed += 1;
                    mask += "F";
                    value += &String::from(char);
                } else {
                    mask += "0";
                    value += "0";
                }
            }
            if word_fixed > 0 {
                let expr = format!("(h[{i}] & 0x{mask}u) == 0x{value}u");
                parts.push(expr.clone());
                raw_parts[i].push(expr);
                raw_nibbles[i] += word_fixed;
                if i == 4 && word_fixed == 8 {
                    exact_h4_candidate = u32::from_str_radix(&value, 16).ok();
                }
            }
        }

        // Handle wildcard G-Z
        let mut wildcard_pos_all: [Vec<usize>; (b'Z' - b'G' + 1) as usize] =
            std::default::Default::default();
        for (i, wildcard) in pattern.chars().enumerate() {
            if ('G'..='Z').contains(&wildcard) {
                wildcard_pos_all[((wildcard as u8) - b'G') as usize].push(i);
            }
        }
        let mut wildcard_pos_count = 0;

        for wildcard in 'G'..='Z' {
            let wildcard_pos = &wildcard_pos_all[((wildcard as u8) - b'G') as usize];
            if wildcard_pos.len() >= 2 {
                for i in 1..wildcard_pos.len() {
                    let left_index = wildcard_pos[i - 1] / 8;
                    let right_index = wildcard_pos[i] / 8;
                    let left_digit = 7 - wildcard_pos[i - 1] % 8;
                    let right_digit = 7 - wildcard_pos[i] % 8;
                    let expr = format!(
                        "(/* {}: h[{}][{}] == h[{}][{}] */ (h[{}] {} {}) & 0xF{}u) == (h[{}] & 0xF{}u)",
                        wildcard,
                        left_index,
                        left_digit,
                        right_index,
                        right_digit,
                        left_index,
                        if right_digit > left_digit { "<<" } else { ">>" },
                        right_digit.abs_diff(left_digit) * 4,
                        "0".repeat(right_digit),
                        right_index,
                        "0".repeat(right_digit),
                    );
                    parts.push(expr.clone());
                    let min_idx = left_index.min(right_index);
                    raw_parts[min_idx].push(expr);
                    raw_nibbles[min_idx] += 1;
                }
                wildcard_pos_count += wildcard_pos.len() - 1;
            }
        }

        let filter = if !parts.is_empty() {
            parts.join(" && ")
        } else {
            String::from("true")
        };

        let min_word = (0..=4)
            .find(|&w| !raw_parts[w].is_empty())
            .unwrap_or(4);
        let mut stage_expr: [Option<String>; 5] = Default::default();
        let mut exact_h4 = None;
        if parts.is_empty() {
            stage_expr[4] = Some(String::from("true"));
        } else {
            let mut pending: Vec<String> = Vec::new();
            let mut pending_nibbles = 0usize;
            for w in (min_word..=4).rev() {
                pending.extend(raw_parts[w].iter().cloned());
                pending_nibbles += raw_nibbles[w];
                if w == min_word || pending_nibbles >= 3 {
                    if !pending.is_empty() {
                        if w == 4 && raw_parts[4].len() == 1 && exact_h4_candidate.is_some() {
                            exact_h4 = exact_h4_candidate;
                        }
                        stage_expr[w] = Some(pending.join(" && "));
                        pending.clear();
                        pending_nibbles = 0;
                    }
                }
            }
        }

        Ok(HashPattern {
            pattern,
            filter,
            possibliity: (16f64).powi((fixed_pos_count + wildcard_pos_count) as i32),
            staged: StagedFilter {
                min_word,
                stage_expr,
                exact_h4,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_filter_partitions_words_and_exact_h4() {
        let p: HashPattern = "DEADBEEF".parse().unwrap();
        assert_eq!(p.staged.min_word, 4);
        assert_eq!(p.staged.exact_h4, Some(0xDEADBEEF));
        assert!(p.staged.stage_expr[4].is_some());

        let p: HashPattern = "FFFFFFFFFFFF".parse().unwrap();
        assert_eq!(p.staged.min_word, 3);
        assert_eq!(p.staged.exact_h4, Some(0xFFFFFFFF));
        assert!(p.staged.stage_expr[4].is_some());
        assert!(p.staged.stage_expr[3].is_some());

        let p: HashPattern = "ABCD************************************".parse().unwrap();
        assert_eq!(p.staged.min_word, 0);
        assert_eq!(p.staged.exact_h4, None);
        assert!(p.staged.stage_expr[4].is_none());
        assert!(p.staged.stage_expr[0].is_some());

        // Weak h[4] (only 1 nibble) should defer into stage 3 rather than branching early
        let p: HashPattern = "1234*******A".parse().unwrap();
        assert_eq!(p.staged.min_word, 3);
        assert_eq!(p.staged.exact_h4, None);
        assert!(p.staged.stage_expr[4].is_none());
        let s3 = p.staged.stage_expr[3].as_ref().unwrap();
        assert!(s3.contains("h[4]") && s3.contains("h[3]"));
    }
}
