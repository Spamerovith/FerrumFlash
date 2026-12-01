//! Компактный индекс SHA-256: отсортированный массив и таблица по первым 16 битам.
//! Поиск сводится к одному обращению к таблице и проверке нескольких соседних записей.

use std::collections::HashMap;

pub type Hash = [u8; 32];

/// SHA-256 пустого файла. Встречается в публичных фидах как мусор.
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// SHA-256 стандартного тестового файла EICAR. Храним хеш, а не саму строку.
const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub struct HashDb {
    hashes: Vec<(Hash, u8)>,
    index: Vec<u32>,
    labels: HashMap<Hash, String>,
    sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub source: String,
    pub label: Option<String>,
}

pub struct Entry {
    pub hash: Hash,
    pub label: Option<String>,
}

impl HashDb {
    /// Первый источник в списке имеет приоритет при повторах.
    pub fn build(feeds: Vec<(String, Vec<Entry>)>) -> Self {
        let empty = parse_hash(EMPTY).unwrap();
        let eicar = parse_hash(EICAR).unwrap();
        let mut sources = vec!["FerrumFlash".to_string()];
        let mut labels = HashMap::from([(eicar, "EICAR-Test-File (безопасный тест)".to_string())]);
        let mut hashes = vec![(eicar, 0u8)];
        for (name, entries) in feeds {
            let id = sources.len() as u8;
            sources.push(name);
            for e in entries {
                if e.hash == empty {
                    continue;
                }
                if let Some(l) = e.label {
                    labels.entry(e.hash).or_insert(l);
                }
                hashes.push((e.hash, id));
            }
        }
        hashes.sort_unstable();
        hashes.dedup_by_key(|e| e.0);

        let mut index = vec![0u32; 65537];
        for (h, _) in &hashes {
            index[prefix(h) + 1] += 1;
        }
        for i in 1..index.len() {
            index[i] += index[i - 1];
        }
        Self { hashes, index, labels, sources }
    }

    pub fn lookup(&self, h: &Hash) -> Option<Hit> {
        let p = prefix(h);
        let bucket = &self.hashes[self.index[p] as usize..self.index[p + 1] as usize];
        let (_, src) = bucket.iter().find(|(x, _)| x == h)?;
        Some(Hit { source: self.sources[*src as usize].clone(), label: self.labels.get(h).cloned() })
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

#[inline]
fn prefix(h: &Hash) -> usize {
    u16::from_be_bytes([h[0], h[1]]) as usize
}

pub fn parse_hash(s: &str) -> Option<Hash> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_finds_every_hash_and_nothing_else() {
        let mk = |i: u32| {
            let mut h = [0u8; 32];
            // Половина записей в одной корзине, половина размазана по индексу.
            if i & 1 == 0 {
                h[0] = 0xff;
                h[1] = 0xff;
            } else {
                h[..2].copy_from_slice(&(i as u16).to_be_bytes());
            }
            h[8..12].copy_from_slice(&i.to_be_bytes());
            h
        };
        let entries = (0..2000).map(|i| Entry { hash: mk(i), label: None }).collect();
        let db = HashDb::build(vec![("t".into(), entries)]);
        assert_eq!(db.len(), 2001);
        for i in 0..2000 {
            assert_eq!(db.lookup(&mk(i)).unwrap().source, "t");
        }
        assert!(db.lookup(&mk(2001)).is_none());
        assert!(db.lookup(&[0; 32]).is_none());
        assert!(db.lookup(&[0xff; 32]).is_none());
    }

    #[test]
    fn empty_file_hash_is_never_malware() {
        let e = parse_hash(EMPTY).unwrap();
        let db = HashDb::build(vec![("t".into(), vec![Entry { hash: e, label: None }])]);
        assert!(db.lookup(&e).is_none());
    }
}
