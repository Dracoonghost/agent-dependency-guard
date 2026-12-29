//! Split a shell command into simple commands without running or expanding it.
//! Return an error for any syntax this subset does not model. The caller must
//! treat an error as "not understood", never as "contains no install".
use anyhow::{Result, bail, ensure};

/// How a command is joined to the one before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Join {
    Start,
    Then,
    And,
    Or,
    Pipe,
    Background,
}

#[derive(Clone, Debug, Default)]
pub struct Word {
    /// Text with quotes removed. Substitutions stay as written.
    pub text: String,
    /// The shell would expand this word, so its final value is unknown.
    pub dynamic: bool,
    pub quoted: bool,
}

#[derive(Debug)]
pub struct Command {
    pub words: Vec<Word>,
    /// The command as written, including nested substitutions.
    pub source: String,
    /// Here-document and here-string input.
    pub input: String,
    pub before: Join,
    pub after: Join,
    /// Redirects output to something other than a device or a plain log.
    pub writes: bool,
    id: usize,
}

#[derive(Debug, Default)]
pub struct Script {
    pub commands: Vec<Command>,
    /// Contains a subshell or command substitution.
    pub nested: bool,
}

struct Heredoc {
    owner: usize,
    end: String,
    tabs: bool,
    expands: bool,
}

struct Parser {
    c: Vec<char>,
    i: usize,
    next: usize,
    depth: usize,
    out: Script,
}

const LIMIT: usize = 256;

/// Output targets that cannot change what a later command installs.
pub fn harmless_target(word: &Word) -> bool {
    let t = word.text.as_str();
    !word.dynamic
        && (matches!(t, "/dev/null" | "/dev/stdout" | "/dev/stderr")
            || t.ends_with(".log")
            || t.ends_with(".txt") && !t.contains("requirements") && !t.contains("constraints"))
}

pub fn parse(raw: &str) -> Result<Script> {
    ensure!(!raw.contains('\r'), "carriage return");
    let mut p = Parser {
        c: raw.chars().collect(),
        i: 0,
        next: 0,
        depth: 0,
        out: Script::default(),
    };
    p.list(false)?;
    Ok(p.out)
}

impl Parser {
    fn peek(&self, n: usize) -> Option<char> {
        self.c.get(self.i + n).copied()
    }
    fn blank(&mut self) {
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(' ' | '\t'), _) => self.i += 1,
                (Some('\\'), Some('\n')) => self.i += 2,
                _ => return,
            }
        }
    }

    /// Read commands up to the end of input, or up to the closing parenthesis.
    fn list(&mut self, inner: bool) -> Result<()> {
        self.depth += 1;
        ensure!(self.depth <= 8, "nesting");
        let mut before = Join::Start;
        let mut docs = Vec::new();
        loop {
            self.blank();
            let id = self.next;
            self.next += 1;
            ensure!(id < LIMIT, "command limit");
            let start = self.i;
            let mut cmd = Command {
                words: Vec::new(),
                source: String::new(),
                input: String::new(),
                before,
                after: Join::Start,
                writes: false,
                id,
            };
            let group = self.peek(0) == Some('(');
            if group {
                ensure!(self.peek(1) != Some('('), "arithmetic");
                self.i += 1;
                self.out.nested = true;
                self.list(true)?;
                self.blank();
            } else {
                self.simple(&mut cmd, &mut docs)?;
            }
            let end = self.i;
            let (join, stop) = match (self.peek(0), self.peek(1)) {
                (None, _) => {
                    ensure!(!inner, "unclosed group");
                    (Join::Start, true)
                }
                (Some(')'), _) => {
                    ensure!(inner, "unexpected parenthesis");
                    self.i += 1;
                    (Join::Start, true)
                }
                (Some(';'), next) => {
                    ensure!(!matches!(next, Some(';' | '&')), "case");
                    self.i += 1;
                    (Join::Then, false)
                }
                (Some('\n'), _) => {
                    self.i += 1;
                    (Join::Then, false)
                }
                (Some('&'), Some('&')) => {
                    self.i += 2;
                    (Join::And, false)
                }
                (Some('|'), Some('|')) => {
                    self.i += 2;
                    (Join::Or, false)
                }
                (Some('|'), next) => {
                    self.i += if next == Some('&') { 2 } else { 1 };
                    (Join::Pipe, false)
                }
                (Some('&'), _) => {
                    self.i += 1;
                    (Join::Background, false)
                }
                _ => bail!("syntax"),
            };
            // A pipe or redirect after a group applies to every command in it.
            ensure!(!group || join != Join::Pipe, "piped group");
            let empty = cmd.words.is_empty() && !cmd.writes && cmd.input.is_empty();
            if !empty {
                cmd.after = join;
                cmd.source = self.c[start..end].iter().collect();
                self.out.commands.push(cmd);
            }
            if end < self.c.len() && self.c[end] == '\n' {
                for doc in docs.drain(..) {
                    self.body(doc)?;
                }
            }
            if stop {
                ensure!(docs.is_empty(), "unfinished here-document");
                self.depth -= 1;
                return Ok(());
            }
            // Blank lines and comments keep the join that came before them.
            if !empty || group || join != Join::Then {
                before = join;
            }
        }
    }

    fn body(&mut self, doc: Heredoc) -> Result<()> {
        let mut text = String::new();
        loop {
            ensure!(self.i < self.c.len(), "unfinished here-document");
            let end = self.c[self.i..]
                .iter()
                .position(|c| *c == '\n')
                .map_or(self.c.len(), |n| self.i + n);
            let line: String = self.c[self.i..end].iter().collect();
            let line = if doc.tabs {
                line.trim_start_matches('\t').to_owned()
            } else {
                line
            };
            self.i = (end + 1).min(self.c.len());
            if line == doc.end {
                break;
            }
            text.push_str(&line);
            text.push('\n');
        }
        ensure!(
            !doc.expands || !text.contains(['`', '$']),
            "expanded here-document"
        );
        let owner = self.out.commands.iter_mut().find(|c| c.id == doc.owner);
        let Some(owner) = owner else {
            bail!("here-document")
        };
        owner.input.push_str(&text);
        Ok(())
    }

    fn simple(&mut self, cmd: &mut Command, docs: &mut Vec<Heredoc>) -> Result<()> {
        loop {
            self.blank();
            let descriptor = self.c[self.i..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if matches!(self.peek(descriptor), Some('<' | '>')) {
                self.i += descriptor;
                self.redirect(cmd, docs)?;
                continue;
            }
            match self.peek(0) {
                None | Some(')' | ';' | '\n' | '|') => return Ok(()),
                Some('&') if self.peek(1) == Some('>') => {
                    self.i += 1;
                    self.redirect(cmd, docs)?;
                }
                Some('&') => return Ok(()),
                // A function definition or array.
                Some('(') => bail!("parenthesis"),
                Some('#') => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                Some(_) => {
                    let word = self.word()?;
                    cmd.words.push(word);
                    ensure!(cmd.words.len() <= 1024, "word limit");
                }
            }
        }
    }

    fn redirect(&mut self, cmd: &mut Command, docs: &mut Vec<Heredoc>) -> Result<()> {
        let rest: String = self.c[self.i..].iter().take(3).collect();
        let op = ["<<<", "<<-", "<<", "<>", "<&", ">>", ">&", ">|", "<", ">"]
            .into_iter()
            .find(|op| rest.starts_with(op))
            .unwrap_or_default();
        self.i += op.len();
        // Process substitution.
        ensure!(self.peek(0) != Some('('), "process substitution");
        self.blank();
        let word = self.word()?;
        ensure!(!word.text.is_empty() || word.quoted, "redirect");
        match op {
            "<<" | "<<-" => {
                ensure!(!word.dynamic, "here-document marker");
                docs.push(Heredoc {
                    owner: cmd.id,
                    end: word.text,
                    tabs: op == "<<-",
                    expands: !word.quoted,
                });
            }
            "<<<" => {
                cmd.input.push_str(&word.text);
                cmd.input.push('\n');
            }
            "<" => (),
            ">&" | "<&" if word.text.chars().all(|c| c.is_ascii_digit() || c == '-') => (),
            _ => cmd.writes |= !harmless_target(&word),
        }
        Ok(())
    }

    fn word(&mut self) -> Result<Word> {
        let mut w = Word::default();
        while let Some(c) = self.peek(0) {
            match c {
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
                '\\' => {
                    let next = self.peek(1);
                    ensure!(next.is_some(), "trailing escape");
                    self.i += 2;
                    if let Some(next) = next.filter(|c| *c != '\n') {
                        w.text.push(next);
                        w.quoted = true;
                    }
                }
                '\'' => {
                    w.quoted = true;
                    self.i += 1;
                    loop {
                        match self.peek(0) {
                            None => bail!("unclosed quote"),
                            Some('\'') => break,
                            Some(c) => w.text.push(c),
                        }
                        self.i += 1;
                    }
                    self.i += 1;
                }
                '"' => {
                    w.quoted = true;
                    self.i += 1;
                    loop {
                        match self.peek(0) {
                            None => bail!("unclosed quote"),
                            Some('"') => break,
                            Some('\\') => {
                                match self.peek(1) {
                                    None => bail!("trailing escape"),
                                    Some('\n') => (),
                                    Some(c @ ('"' | '\\' | '$' | '`')) => w.text.push(c),
                                    Some(c) => w.text.extend(['\\', c]),
                                }
                                self.i += 2;
                            }
                            Some('$') => self.dollar(&mut w)?,
                            Some('`') => bail!("backtick"),
                            Some(c) => {
                                w.text.push(c);
                                self.i += 1;
                            }
                        }
                    }
                    self.i += 1;
                }
                '`' => bail!("backtick"),
                '$' => {
                    ensure!(!matches!(self.peek(1), Some('\'' | '"')), "quoting form");
                    self.dollar(&mut w)?;
                }
                _ => {
                    w.dynamic |= matches!(c, '{' | '}' | '*' | '?' | '[' | ']' | '~');
                    w.text.push(c);
                    self.i += 1;
                }
            }
        }
        // A lone brace or bracket is a word, not an expansion.
        if !w.quoted && matches!(w.text.as_str(), "{" | "}" | "[" | "]") {
            w.dynamic = false;
        }
        Ok(w)
    }

    fn dollar(&mut self, w: &mut Word) -> Result<()> {
        let start = self.i;
        self.i += 1;
        match self.peek(0) {
            Some('(') => {
                ensure!(self.peek(1) != Some('('), "arithmetic");
                self.i += 1;
                self.out.nested = true;
                self.list(true)?;
            }
            Some('{') => loop {
                self.i += 1;
                match self.peek(0) {
                    None | Some('\'' | '"' | '`' | '$' | '\\' | '\n') => bail!("expansion"),
                    Some('}') => {
                        self.i += 1;
                        break;
                    }
                    _ => (),
                }
            },
            Some(c) if c.is_ascii_alphanumeric() || "_?@*#$!-".contains(c) => {
                self.i += 1;
                if c.is_ascii_alphabetic() || c == '_' {
                    while self
                        .peek(0)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        self.i += 1;
                    }
                }
            }
            _ => {
                w.text.push('$');
                return Ok(());
            }
        }
        w.dynamic = true;
        w.text.extend(&self.c[start..self.i]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(raw: &str) -> Vec<Vec<String>> {
        parse(raw)
            .unwrap()
            .commands
            .into_iter()
            .map(|c| c.words.into_iter().map(|w| w.text).collect())
            .collect()
    }

    #[test]
    fn quotes_joins_and_continuations() {
        assert_eq!(
            words("a 'b c' \"d;e\" f\\ g \\\n h && i | j; k # l"),
            [
                vec!["a", "b c", "d;e", "f g", "h"],
                vec!["i"],
                vec!["j"],
                vec!["k"]
            ]
        );
        let s = parse("a && b || c | d & e").unwrap();
        use Join::*;
        let joins: Vec<_> = s.commands.iter().map(|c| (c.before, c.after)).collect();
        assert_eq!(
            joins,
            [
                (Start, And),
                (And, Or),
                (Or, Pipe),
                (Pipe, Background),
                (Background, Start)
            ]
        );
    }

    #[test]
    fn substitutions_and_here_documents_are_listed() {
        let s = parse("git commit -m \"$(cat <<'EOF'\nfix (it) `x`\nEOF\n)\" && ls").unwrap();
        assert!(s.nested);
        assert_eq!(s.commands[0].words[0].text, "cat");
        assert_eq!(s.commands[0].input, "fix (it) `x`\n");
        assert!(s.commands[1].words[3].dynamic);
        assert_eq!(s.commands[2].words[0].text, "ls");
    }

    #[test]
    fn redirects() {
        let write = |raw| parse(raw).unwrap().commands[0].writes;
        for raw in ["a > /dev/null 2>&1", "a &> x.log", "a < b", "a 2>out.txt"] {
            assert!(!write(raw), "{raw}");
        }
        for raw in ["a > b", "a >> uv.lock", "a &> $X", "a > requirements.txt"] {
            assert!(write(raw), "{raw}");
        }
    }

    #[test]
    fn unsupported_syntax_is_an_error() {
        for raw in [
            "a 'b",
            "a \"b",
            "a `b`",
            "a $(b",
            "(a",
            "a)",
            "f() { a; }",
            "a <(b)",
            "a $'b'",
            "a <<E\nb",
            "a <<E\n$(b)\nE\n",
            "x=(a b)",
            "case a in b) c;; esac",
            "a \\",
            "$((1))",
            "(a) | b",
        ] {
            assert!(parse(raw).is_err(), "{raw}");
        }
    }
}
