//! Минимальный разбор PE. Входные данные враждебны, поэтому каждое чтение проверяет границы.

pub struct Section {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub raw: u32,
    pub raw_size: u32,
    pub flags: u32,
}

impl Section {
    pub fn exec(&self) -> bool {
        self.flags & 0x2000_0000 != 0
    }
    pub fn write(&self) -> bool {
        self.flags & 0x8000_0000 != 0
    }
    fn contains(&self, rva: u32) -> bool {
        rva >= self.va && (rva - self.va) < self.vsize.max(self.raw_size)
    }
}

pub struct Pe {
    pub dll: bool,
    pub dotnet: bool,
    pub entry: u32,
    pub sections: Vec<Section>,
    /// Имена импортированных функций. Импорт по номеру считается, но имени не имеет.
    pub imports: Vec<String>,
    pub import_count: usize,
    /// Таблица импорта лежит в прочитанной части файла и разобрана до конца.
    pub imports_known: bool,
}

fn bytes_at<const N: usize>(d: &[u8], o: usize) -> Option<[u8; N]> {
    d.get(o..o.checked_add(N)?)?.try_into().ok()
}
fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    bytes_at(d, o).map(u16::from_le_bytes)
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    bytes_at(d, o).map(u32::from_le_bytes)
}

const MAX_SECTIONS: usize = 96;
const MAX_DLLS: usize = 256;
const MAX_IMPORTS: usize = 8192;

impl Pe {
    pub fn parse(d: &[u8]) -> Option<Pe> {
        if !d.starts_with(b"MZ") {
            return None;
        }
        let nt = u32_at(d, 0x3c)? as usize;
        if &bytes_at::<4>(d, nt)? != b"PE\0\0" {
            return None;
        }
        let coff = nt + 4;
        let count = (u16_at(d, coff + 2)? as usize).min(MAX_SECTIONS);
        let opt_size = u16_at(d, coff + 16)? as usize;
        let dll = u16_at(d, coff + 18)? & 0x2000 != 0;
        let opt = coff + 20;
        let pe64 = match u16_at(d, opt)? {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let entry = u32_at(d, opt + 16)?;
        let dirs = opt + if pe64 { 112 } else { 96 };
        let dir_count = u32_at(d, dirs - 4)?;
        let dir = |i: u32| if i < dir_count { u32_at(d, dirs + i as usize * 8).unwrap_or(0) } else { 0 };

        let sections = (0..count).map_while(|i| read_section(d, opt + opt_size + i * 40)).collect();
        let mut pe = Pe {
            dll,
            dotnet: dir(14) != 0,
            entry,
            sections,
            imports: Vec::new(),
            import_count: 0,
            imports_known: false,
        };
        let import_rva = dir(1);
        pe.imports_known = import_rva == 0 || pe.read_imports(d, import_rva, pe64).is_some();
        Some(pe)
    }

    fn offset(&self, rva: u32) -> Option<usize> {
        let s = self.sections.iter().find(|s| s.contains(rva))?;
        let delta = rva - s.va;
        (delta < s.raw_size).then(|| s.raw as usize + delta as usize)
    }

    fn read_imports(&mut self, d: &[u8], rva: u32, pe64: bool) -> Option<()> {
        let base = self.offset(rva)?;
        let step = if pe64 { 8 } else { 4 };
        for i in 0..MAX_DLLS {
            let desc = base + i * 20;
            let (int, name, iat) = (u32_at(d, desc)?, u32_at(d, desc + 12)?, u32_at(d, desc + 16)?);
            if name == 0 {
                return Some(());
            }
            let mut t = self.offset(if int != 0 { int } else { iat })?;
            while self.import_count < MAX_IMPORTS {
                let lo = u32_at(d, t)?;
                let hi = if pe64 { u32_at(d, t + 4)? } else { 0 };
                if lo == 0 && hi == 0 {
                    break;
                }
                self.import_count += 1;
                let ordinal = if pe64 { hi >> 31 == 1 } else { lo >> 31 == 1 };
                if !ordinal {
                    self.imports.extend(self.offset(lo).and_then(|o| cstr(d, o + 2)));
                }
                t += step;
            }
        }
        Some(())
    }

    /// Номер секции, в которую указывает точка входа.
    pub fn entry_section(&self) -> Option<usize> {
        self.sections.iter().position(|s| s.contains(self.entry))
    }
}

fn read_section(d: &[u8], o: usize) -> Option<Section> {
    let name = bytes_at::<8>(d, o)?;
    Some(Section {
        name: String::from_utf8_lossy(&name).trim_end_matches('\0').to_string(),
        vsize: u32_at(d, o + 8)?,
        va: u32_at(d, o + 12)?,
        raw_size: u32_at(d, o + 16)?,
        raw: u32_at(d, o + 20)?,
        flags: u32_at(d, o + 36)?,
    })
}

/// Байты секции, попавшие в прочитанную часть файла.
pub fn section_data<'a>(d: &'a [u8], s: &Section) -> &'a [u8] {
    let start = (s.raw as usize).min(d.len());
    let end = (s.raw as usize).saturating_add(s.raw_size as usize).min(d.len());
    &d[start..end]
}

fn cstr(d: &[u8], o: usize) -> Option<String> {
    let s = d.get(o..)?;
    let s = &s[..s.len().min(128)];
    let end = s.iter().position(|b| *b == 0)?;
    std::str::from_utf8(&s[..end]).ok().map(str::to_string)
}

/// Энтропия Шеннона в битах на байт. Сжатые и зашифрованные данные дают почти 8.
pub fn entropy(data: &[u8]) -> f64 {
    let mut hist = [0u32; 256];
    for b in data {
        hist[*b as usize] += 1;
    }
    let n = data.len().max(1) as f64;
    hist.iter().filter(|c| **c > 0).map(|c| *c as f64 / n).map(|p| -p * p.log2()).sum()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Собирает маленький корректный PE32+ с одной секцией.
    pub fn build_pe(funcs: &[&str], flags: u32, body: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        let put32 = |d: &mut [u8], o: usize, v: u32| d[o..o + 4].copy_from_slice(&v.to_le_bytes());
        d[..2].copy_from_slice(b"MZ");
        put32(&mut d, 0x3c, 0x80);
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        d[coff + 2] = 1;
        d[coff + 16] = 240;
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        put32(&mut d, opt + 16, 0x1000);
        put32(&mut d, opt + 108, 16);

        let mut sec = body.to_vec();
        sec.resize(sec.len().next_multiple_of(16), 0);
        let desc = sec.len();
        sec.resize(desc + 40, 0);
        let thunks = sec.len();
        sec.resize(thunks + (funcs.len() + 1) * 8, 0);
        let dll = sec.len();
        sec.extend_from_slice(b"k32.dll\0");
        for (i, f) in funcs.iter().enumerate() {
            let at = sec.len() as u32 + 0x1000;
            put32(&mut sec, thunks + i * 8, at);
            sec.extend_from_slice(&[0, 0]);
            sec.extend_from_slice(f.as_bytes());
            sec.push(0);
        }
        put32(&mut sec, desc, 0x1000 + thunks as u32);
        put32(&mut sec, desc + 12, 0x1000 + dll as u32);
        put32(&mut d, opt + 112 + 8, 0x1000 + desc as u32);

        let s = opt + 240;
        d[s..s + 5].copy_from_slice(b".text");
        put32(&mut d, s + 8, sec.len() as u32);
        put32(&mut d, s + 12, 0x1000);
        put32(&mut d, s + 16, sec.len() as u32);
        put32(&mut d, s + 20, 0x400);
        put32(&mut d, s + 36, flags);
        d.extend(sec);
        d
    }

    #[test]
    fn reads_imports() {
        let d = build_pe(&["CreateFileW", "ReadFile"], 0x6000_0020, &[0x90; 64]);
        let pe = Pe::parse(&d).unwrap();
        assert_eq!(pe.imports, ["CreateFileW", "ReadFile"]);
        assert!(pe.imports_known);
        assert_eq!(pe.entry_section(), Some(0));
    }

    #[test]
    fn survives_truncation_and_corruption() {
        let d = build_pe(&["CreateFileW", "ReadFile"], 0x6000_0020, &[0x90; 64]);
        for n in 0..d.len() {
            let _ = Pe::parse(&d[..n]);
        }
        let mut seed = 0x9e37_79b9u32;
        for _ in 0..20_000 {
            let mut m = d.clone();
            for _ in 0..4 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let at = seed as usize % m.len();
                m[at] = if seed & 0x100 != 0 { 0xff } else { (seed >> 24) as u8 };
            }
            if let Some(pe) = Pe::parse(&m) {
                for s in &pe.sections {
                    section_data(&m, s);
                }
            }
        }
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 1000]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
