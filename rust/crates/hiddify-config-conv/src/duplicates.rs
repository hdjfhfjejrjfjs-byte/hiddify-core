//! Duplicate proxy/group tag numbering matching `v2/config/duplicate_names.go`.

use std::collections::HashMap;

pub struct DuplicateNames {
    renamed: HashMap<String, Vec<String>>,
    ordinal: Vec<usize>,
    names: Vec<String>,
}

impl DuplicateNames {
    pub fn has(&self) -> bool {
        !self.renamed.is_empty()
    }

    pub fn detour(&self, i: usize, reference: &str) -> String {
        let Some(items) = self.renamed.get(reference) else {
            return reference.to_string();
        };
        if reference == self.names[i] {
            if self.ordinal[i] > 0 {
                return items[self.ordinal[i] - 1].clone();
            }
            return items[1].clone();
        }
        items[0].clone()
    }

    pub fn members(&self, i: usize, list: &[String]) -> Vec<String> {
        let mut mentions: HashMap<&str, usize> = HashMap::new();
        for r in list {
            *mentions.entry(r.as_str()).or_insert(0) += 1;
        }
        let mut seen: HashMap<&str, usize> = HashMap::new();
        let mut result = Vec::with_capacity(list.len());
        for r in list {
            let Some(items) = self.renamed.get(r.as_str()) else {
                result.push(r.clone());
                continue;
            };
            let n = if mentions.get(r.as_str()).copied().unwrap_or(0) > 1 {
                let s = seen.entry(r.as_str()).or_insert(0);
                let cur = *s;
                *s += 1;
                cur
            } else {
                self.ordinal[i]
            };
            result.push(items[n.min(items.len() - 1)].clone());
        }
        result
    }
}

pub fn free_name<F>(name: &str, mut n: usize, mut taken: F) -> String
where
    F: FnMut(&str) -> bool,
{
    let trimmed = name.trim();
    loop {
        let candidate = format!("{trimmed} § {n}");
        if !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

pub fn number_duplicates(names: &[String]) -> (Vec<String>, DuplicateNames) {
    let mut count: HashMap<String, usize> = HashMap::new();
    for name in names {
        *count.entry(name.clone()).or_insert(0) += 1;
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut ordinal = vec![0usize; names.len()];
    let mut renamed: HashMap<String, Vec<String>> = HashMap::new();
    let mut result = Vec::with_capacity(names.len());

    for (i, name) in names.iter().enumerate() {
        let n = *seen.get(name).unwrap_or(&0);
        seen.insert(name.clone(), n + 1);
        ordinal[i] = n;
        let mut out_name = name.clone();
        if !name.is_empty() && count.get(name).copied().unwrap_or(0) >= 2 {
            if n > 0 {
                out_name = free_name(name, n + 1, |cand| count.get(cand).copied().unwrap_or(0) != 0);
                count.insert(out_name.clone(), 1);
            }
            renamed.entry(name.clone()).or_default().push(out_name.clone());
        }
        result.push(out_name);
    }

    (
        result,
        DuplicateNames {
            renamed,
            ordinal,
            names: names.to_vec(),
        },
    )
}
