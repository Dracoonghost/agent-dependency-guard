//! Read the metadata file that PyPI serves beside a wheel. pip reads it
//! with Python's reader of mail headers, and this follows that reader.
use super::spec;
use crate::{
    canonical,
    malware::version::{Key, key},
};
use anyhow::{Context, Result, ensure};
use std::io::Read;

/// What a wheel says about itself.
#[derive(Debug)]
pub struct Meta {
    name: String,
    version: String,
    /// The Python releases it accepts. Empty when it does not say.
    python: String,
    /// What it needs: its `Requires-Dist` lines.
    pub needs: Vec<String>,
}

const MOST: usize = 1 << 20;
const BLANK: [char; 2] = [' ', '\t'];

/// The fields before the description. They end at the first empty line. A
/// line that starts with a space goes on with the field before it, also
/// when nothing else is on it.
pub fn read(body: impl Read) -> Result<Meta> {
    let mut bytes = Vec::new();
    body.take(MOST as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MOST {
        // Cut off. The line put in its place is an error, unless the fields
        // ended before it.
        let end = bytes.iter().rposition(|b| *b == b'\n').context("long")?;
        bytes.truncate(end + 1);
        bytes.extend(b"cut off");
    }
    let text = String::from_utf8(bytes)?
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let (mut name, mut version, mut python) = (None, None, None);
    let mut needs: Vec<String> = Vec::new();
    // Whether the field before is one that counts here.
    let mut counts = false;
    for line in text.split('\n') {
        if line.is_empty() {
            break;
        }
        if line.starts_with(BLANK) {
            // pip does not read a field of these that goes on in a second
            // line the way it reads the rest.
            ensure!(!counts, "folded");
            continue;
        }
        let (field, value) = line.split_once(':').context("field")?;
        // Any other line ends the fields for Python.
        ensure!(
            field.bytes().all(|b| b.is_ascii_graphic()) && !line.starts_with("From "),
            "field"
        );
        let value = value.trim_start_matches(BLANK);
        let once = |held: &mut Option<String>| {
            // Python keeps a space at the end, and then the value is another.
            ensure!(held.is_none() && !value.ends_with(BLANK), "twice");
            *held = Some(value.to_owned());
            Ok(())
        };
        counts = true;
        match field.to_ascii_lowercase().as_str() {
            "name" => once(&mut name)?,
            "version" => once(&mut version)?,
            "requires-python" => once(&mut python)?,
            "requires-dist" => needs.push(value.trim_end_matches(BLANK).to_owned()),
            _ => counts = false,
        }
    }
    ensure!(
        needs.len() <= 2000 && needs.iter().all(|line| line.len() <= 2048),
        "many"
    );
    needs.sort();
    needs.dedup();
    Ok(Meta {
        name: name.context("name")?,
        version: version.context("version")?,
        python: python.unwrap_or_default(),
        needs,
    })
}

impl Meta {
    /// Whether the wheel is the release that its file name says. pip drops
    /// a wheel that is not, and takes another release. `python` is what the
    /// list of files says about the Python that the release accepts.
    pub fn suits(&self, name: &str, version: &Key, python: &str) -> bool {
        let same = |a: &str, b: &str| {
            a == b
                || matches!((spec::python(a), spec::python(b)), (Some(a), Some(b)) if a.text == b.text)
        };
        canonical(&self.name).is_ok_and(|n| n == name)
            // A label after `+` does not change the order of versions, and pip
            // still drops a wheel that says one its file does not.
            && !self.version.contains('+')
            && key(false, &self.version).is_some_and(|k| k == *version)
            && (python == "?" || same(&self.python, python))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fields_before_the_description_are_read() {
        let text = "Metadata-Version: 2.4\nName: Demo.Pkg\nVersion: 1.0\nSummary: x\n  Requires-Dist: not-this\n \nRequires-Python: >=3.9\nRequires-Dist: a>=1\r\nrequires-dist: b ; extra == 'x' \rRequires-Dist: a>=1\nProvides-Extra: x\n\nRequires-Dist: nor-this\n";
        let meta = read(text.as_bytes()).unwrap();
        assert_eq!(meta.needs, ["a>=1", "b ; extra == 'x'"]);
        let version = |text: &str| key(false, text).unwrap();
        assert!(meta.suits("demo-pkg", &version("1.0.0"), ">= 3.9"));
        assert!(meta.suits("demo-pkg", &version("1"), "?"));
        assert!(!meta.suits("demo", &version("1.0"), ">=3.9"));
        assert!(!meta.suits("demo-pkg", &version("1.0.1"), ">=3.9"));
        let local = read("Name: a\nVersion: 2.0+x\n".as_bytes()).unwrap();
        assert!(!local.suits("a", &version("2.0"), ""));
        assert!(!meta.suits("demo-pkg", &version("1.0"), ""));
        assert!(!meta.suits("demo-pkg", &version("1.0"), ">=3.8"));
        let plain = read("Name: a\nVersion: 2\n".as_bytes()).unwrap();
        assert!(plain.needs.is_empty() && plain.suits("a", &version("2"), ""));
        for bad in [
            "",
            "Name: a\n\n",
            "Version: 1\n\n",
            "Name: a\nName: a\nVersion: 1\n\n",
            "Name: a \nVersion: 1\n\n",
            "Name: a\nVersion: 1\nno colon here\n\n",
            "Name: a\nVersion: 1\nFrom me: x\n\n",
            "Name: a\nVersion: 1\nRequires Dist: b\n\n",
            "Name: a\nVersion: 1\nRequires-Dist: b\n  >=2\n\n",
            "Name: a\nVersion: 1\nRequires-Dist:\n  b\n\n",
            "Name: a\nVersion: 1\nRequires-Dist: b\n \n\n",
            "Name: a\n 2\nVersion: 1\n\n",
        ] {
            assert!(read(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(read(&b"Name: a\nVersion: 1\nSummary: \xff\n\n"[..]).is_err());
        // Cut off before the fields end, and after.
        let long = format!("Name: a\nVersion: 1\nSummary: {}\n", "x".repeat(MOST));
        assert!(read(long.as_bytes()).is_err());
        let long = format!(
            "Name: a\nVersion: 1\n\n{}\nRequires-Dist: b\n",
            "x".repeat(MOST)
        );
        assert!(read(long.as_bytes()).unwrap().needs.is_empty());
    }
}
