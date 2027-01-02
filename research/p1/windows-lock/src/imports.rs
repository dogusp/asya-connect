//! The import table of a program: the libraries Windows loads before its first instruction.

use std::path::Path;

/// The names of the libraries, or what was wrong with the file. Delay-loaded ones are not in this table.
pub fn of(program: &Path) -> Result<Vec<String>, String> {
    let file = std::fs::read(program).map_err(|error| error.to_string())?;
    table(&file).ok_or_else(|| "this is no 64-bit program that can be read".to_owned())
}

fn u16_at(file: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(file.get(at..at.checked_add(2)?)?.try_into().ok()?).into())
}

fn u32_at(file: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_le_bytes(
        file.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
    .ok()
}

fn table(file: &[u8]) -> Option<Vec<String>> {
    let header = u32_at(file, 0x3C)?;
    if file.get(header..header + 4)? != b"PE\0\0" {
        return None;
    }
    let (sections, optional_size) = (u16_at(file, header + 6)?, u16_at(file, header + 20)?);
    let optional = header + 24;
    if u16_at(file, optional)? != 0x20B {
        return None;
    }
    // The second data directory is the import table.
    let imports = u32_at(file, optional + 112 + 8)?;
    let first_section = optional + optional_size;
    // From an address in memory to a place in the file.
    let place = |address: usize| {
        (0..sections).find_map(|at| {
            let section = first_section + at * 40;
            let (start, size) = (u32_at(file, section + 12)?, u32_at(file, section + 16)?);
            let inside = address.checked_sub(start).filter(|inside| *inside < size)?;
            Some(u32_at(file, section + 20)? + inside)
        })
    };
    let (mut names, mut entry) = (Vec::new(), place(imports)?);
    loop {
        let name = u32_at(file, entry + 12)?;
        if name == 0 {
            names.sort();
            return Some(names);
        }
        let start = place(name)?;
        let length = file.get(start..)?.iter().position(|byte| *byte == 0)?;
        names.push(String::from_utf8_lossy(&file[start..start + length]).to_lowercase());
        entry += 20;
    }
}
