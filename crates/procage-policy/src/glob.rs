//! Globs: patterns that exist only because the author built one.
//!
//! A [`Glob`] is never inferred from a path. A directory whose name contains
//! `*` is a path, and stays one. The supported syntax is deliberately small:
//!
//! | Token | Matches |
//! |---|---|
//! | `*` | any characters within one path component |
//! | `?` | one byte within a component (a character outside ASCII takes several) |
//! | `**` | any number of whole components; only as a whole component |
//! | `\x` | the character `x` literally |
//!
//! `[`, `]`, `{` and `}` are refused rather than guessed. For Seatbelt a glob
//! becomes one regular expression anchored at both ends in which every
//! literal character is escaped ([`Glob::to_sbpl_regex`]).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::path::AbsPath;

/// Why text is not a [`Glob`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum GlobError {
    /// The glob is empty.
    Empty,
    /// The glob does not start with `/`.
    Relative,
    /// A control character (U+0000–U+001F, U+007F) at this byte offset.
    ControlCharacter {
        /// Byte offset.
        at: usize,
    },
    /// Wildcard syntax this glob dialect does not support.
    UnsupportedSyntax {
        /// Byte offset.
        at: usize,
        /// The character.
        ch: char,
    },
    /// `**` that is not a whole path component.
    MisplacedDoubleStar {
        /// Byte offset of the first `*`.
        at: usize,
    },
    /// The glob ends with a lone `\`.
    TrailingEscape,
}

impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GlobError::Empty => f.write_str("glob is empty"),
            GlobError::Relative => f.write_str("glob is not absolute (it must start with '/')"),
            GlobError::ControlCharacter { at } => {
                write!(f, "glob contains a control character at offset {at}")
            }
            GlobError::UnsupportedSyntax { at, ch } => {
                write!(
                    f,
                    "glob uses unsupported syntax {ch:?} at offset {at} (escape it with '\\')"
                )
            }
            GlobError::MisplacedDoubleStar { at } => {
                write!(f, "'**' at offset {at} is not a whole path component")
            }
            GlobError::TrailingEscape => f.write_str("glob ends with a lone '\\'"),
        }
    }
}

impl core::error::Error for GlobError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Token {
    Literal(char),
    Star,
    Question,
    /// `**/`: zero or more whole directories.
    AnyDirs,
    /// A trailing `/**`: the directory itself and everything below it.
    AnyBelow,
}

/// One component of a glob.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Part {
    /// A name, by its bytes and wildcards.
    Name(Vec<Step>),
    /// `**` before another component: zero or more whole directories.
    Dirs,
    /// A trailing `**`: the directory before it and everything below.
    Below,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Step {
    Byte(u8),
    Star,
    Question,
}

fn parts(tokens: &[Token]) -> Vec<Part> {
    let mut out = Vec::new();
    // The component being read; the text starts with a slash.
    let mut name: Option<Vec<Step>> = None;
    let mut buf = [0; 4];
    for token in tokens {
        match token {
            Token::Literal('/') => out.extend(name.replace(Vec::new()).map(Part::Name)),
            Token::AnyDirs => {
                out.push(Part::Dirs);
                name = Some(Vec::new());
            }
            Token::AnyBelow => {
                out.extend(name.take().map(Part::Name));
                out.push(Part::Below);
            }
            Token::Literal(c) => name
                .get_or_insert_default()
                .extend(c.encode_utf8(&mut buf).bytes().map(Step::Byte)),
            Token::Star => name.get_or_insert_default().push(Step::Star),
            Token::Question => name.get_or_insert_default().push(Step::Question),
        }
    }
    // `/` alone names the root, which no component leads to.
    name.filter(|n| !(out.is_empty() && n.is_empty()))
        .into_iter()
        .for_each(|n| out.push(Part::Name(n)));
    out
}

/// Whether `name` is one of `steps`: the last star takes more when the rest
/// does not fit.
fn name_matches(steps: &[Step], name: &[u8], same: impl Fn(u8, u8) -> bool) -> bool {
    let (mut i, mut j) = (0, 0);
    let mut star = None;
    while j < name.len() {
        match steps.get(i) {
            Some(Step::Star) => {
                star = Some((i, j));
                i += 1;
            }
            Some(Step::Question) => (i, j) = (i + 1, j + 1),
            Some(&Step::Byte(b)) if same(b, name[j]) => (i, j) = (i + 1, j + 1),
            _ => {
                let Some((at, taken)) = star else {
                    return false;
                };
                star = Some((at, taken + 1));
                (i, j) = (at + 1, taken + 1);
            }
        }
    }
    steps[i..].iter().all(|s| *s == Step::Star)
}

/// Whether some name matches both.
fn names_meet(a: &[Step], b: &[Step]) -> bool {
    reach(a.len(), b.len(), |i, j, go| {
        let (x, y) = (a.get(i), b.get(j));
        if x == Some(&Step::Star) {
            go(i + 1, j);
        }
        if y == Some(&Step::Star) {
            go(i, j + 1);
        }
        let (Some(x), Some(y)) = (x, y) else { return };
        if matches!((x, y), (Step::Byte(x), Step::Byte(y)) if x != y) {
            return;
        }
        // One byte that both take; a star stays where it is.
        go(
            i + usize::from(*x != Step::Star),
            j + usize::from(*y != Step::Star),
        );
    })
}

/// Whether `(a, b)` is reached from `(0, 0)` by the moves `next` names.
fn reach(a: usize, b: usize, next: impl Fn(usize, usize, &mut dyn FnMut(usize, usize))) -> bool {
    let mut seen = alloc::vec![false; (a + 1) * (b + 1)];
    let mut open = alloc::vec![(0, 0)];
    while let Some((i, j)) = open.pop() {
        if core::mem::replace(&mut seen[i * (b + 1) + j], true) {
            continue;
        }
        next(i, j, &mut |i, j| open.push((i, j)));
    }
    seen[(a + 1) * (b + 1) - 1]
}

/// How far the path of a directory entry got into a [`Glob`]: what a walk
/// keeps per directory, so each entry costs one look at its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobAt(Vec<usize>);

impl GlobAt {
    /// Whether no path at or below this one matches.
    pub fn is_dead(&self) -> bool {
        self.0.is_empty()
    }
}

/// Characters that have a meaning in SBPL (POSIX extended) regular
/// expressions and are escaped when they occur literally.
pub const REGEX_META: &[char] = &[
    '\\', '.', '^', '$', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}',
];

/// An absolute glob pattern.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "String", into = "String")
)]
pub struct Glob {
    source: String,
    tokens: Vec<Token>,
    parts: Vec<Part>,
}

fn parse(source: &str) -> Result<Vec<Token>, GlobError> {
    if source.is_empty() {
        return Err(GlobError::Empty);
    }
    if !source.starts_with('/') {
        return Err(GlobError::Relative);
    }
    let chars: Vec<(usize, char)> = source.char_indices().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let (at, ch) = chars[i];
        if ch.is_control() && (ch as u32) < 0x80 {
            return Err(GlobError::ControlCharacter { at });
        }
        match ch {
            '\\' => {
                let Some(&(at, next)) = chars.get(i + 1) else {
                    return Err(GlobError::TrailingEscape);
                };
                if next.is_control() && (next as u32) < 0x80 {
                    return Err(GlobError::ControlCharacter { at });
                }
                tokens.push(Token::Literal(next));
                i += 2;
            }
            '[' | ']' | '{' | '}' => return Err(GlobError::UnsupportedSyntax { at, ch }),
            '?' => {
                tokens.push(Token::Question);
                i += 1;
            }
            '*' => {
                if chars.get(i + 1).map(|c| c.1) != Some('*') {
                    tokens.push(Token::Star);
                    i += 1;
                    continue;
                }
                let starts_component = matches!(tokens.last(), Some(Token::Literal('/')));
                match chars.get(i + 2).map(|c| c.1) {
                    Some('/') if starts_component => {
                        tokens.push(Token::AnyDirs);
                        i += 3;
                    }
                    None if starts_component => {
                        tokens.pop();
                        tokens.push(Token::AnyBelow);
                        i += 2;
                    }
                    _ => return Err(GlobError::MisplacedDoubleStar { at }),
                }
            }
            _ => {
                tokens.push(Token::Literal(ch));
                i += 1;
            }
        }
    }
    Ok(tokens)
}

impl Glob {
    /// Parses `source`.
    pub fn new(source: &str) -> Result<Self, GlobError> {
        let tokens = parse(source)?;
        Ok(Self {
            source: source.into(),
            parts: parts(&tokens),
            tokens,
        })
    }

    /// `text` as a glob that matches it literally.
    pub fn escape(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            if matches!(c, '\\' | '*' | '?' | '[' | ']' | '{' | '}') {
                out.push('\\');
            }
            out.push(c);
        }
        out
    }

    /// The glob as written.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// The characters the glob matches literally, in order (wildcards
    /// removed, escapes resolved).
    pub fn literal_chars(&self) -> impl Iterator<Item = char> + '_ {
        self.tokens.iter().filter_map(|t| match t {
            Token::Literal(c) => Some(*c),
            _ => None,
        })
    }

    /// Whether the glob contains a wildcard at all.
    pub fn has_wildcard(&self) -> bool {
        self.tokens.iter().any(|t| !matches!(t, Token::Literal(_)))
    }

    /// Whether `path` matches, byte for byte.
    pub fn matches(&self, path: &[u8]) -> bool {
        self.matched(path, |a, b| a == b)
    }

    /// Whether `path` matches with ASCII letters in either case, as Seatbelt
    /// matches every path.
    pub fn matches_folded(&self, path: &[u8]) -> bool {
        self.matched(path, |a, b| a.eq_ignore_ascii_case(&b))
    }

    fn matched(&self, path: &[u8], same: impl Fn(u8, u8) -> bool + Copy) -> bool {
        let Some(below) = path.strip_prefix(b"/") else {
            return false;
        };
        let mut at = self.start();
        if !below.is_empty() {
            for name in below.split(|&b| b == b'/') {
                at = self.step(&at, name, same);
            }
        }
        self.matches_at(&at)
    }

    /// The state of a walk at `/`.
    pub fn start(&self) -> GlobAt {
        let mut at = GlobAt(Vec::new());
        self.arrive(&mut at, 0);
        at
    }

    /// The state at the entry `name` of the directory at `at`.
    pub fn enter(&self, at: &GlobAt, name: &[u8]) -> GlobAt {
        self.step(at, name, |a, b| a == b)
    }

    /// Whether the path at `at` matches. With [`Glob::is_tree`] everything
    /// below it matches too.
    pub fn matches_at(&self, at: &GlobAt) -> bool {
        at.0.iter()
            .any(|&i| i == self.parts.len() || self.parts[i] == Part::Below)
    }

    fn step(&self, at: &GlobAt, name: &[u8], same: impl Fn(u8, u8) -> bool + Copy) -> GlobAt {
        let mut next = GlobAt(Vec::new());
        for &i in &at.0 {
            match self.parts.get(i) {
                Some(Part::Name(steps)) if name_matches(steps, name, same) => {
                    self.arrive(&mut next, i + 1);
                }
                Some(Part::Dirs | Part::Below) => self.arrive(&mut next, i),
                Some(Part::Name(_)) | None => {}
            }
        }
        next
    }

    /// Adds position `i`, and the one after a `**` that takes nothing.
    fn arrive(&self, at: &mut GlobAt, i: usize) {
        if !at.0.contains(&i) {
            at.0.push(i);
            if self.parts.get(i) == Some(&Part::Dirs) {
                self.arrive(at, i + 1);
            }
        }
    }

    /// Whether the glob ends in `/**`: what it matches, it matches with
    /// everything below.
    pub fn is_tree(&self) -> bool {
        self.parts.last() == Some(&Part::Below)
    }

    /// The literal names the glob starts with, and how many of its parts
    /// they are; the last part is never one of them.
    fn fixed(&self) -> (Vec<u8>, usize) {
        let mut path = Vec::new();
        let mut count = 0;
        for part in &self.parts[..self.parts.len().saturating_sub(1)] {
            let Part::Name(steps) = part else { break };
            let name: Option<Vec<u8>> = steps
                .iter()
                .map(|s| match s {
                    Step::Byte(b) => Some(*b),
                    _ => None,
                })
                .collect();
            let Some(name) = name else { break };
            path.push(b'/');
            path.extend(name);
            count += 1;
        }
        if path.is_empty() {
            path.push(b'/');
        }
        (path, count)
    }

    /// The directory a search for what the glob matches starts in: its names
    /// before the first wildcard. `None` where they are no path (`/a/../*`).
    pub fn root(&self) -> Option<AbsPath> {
        AbsPath::new(self.fixed().0).ok()
    }

    /// The directory of a glob that is a literal path and `/**`: it matches
    /// what a subpath rule on that directory does.
    pub fn subpath(&self) -> Option<AbsPath> {
        (self.is_tree() && self.fixed().1 + 1 == self.parts.len())
            .then(|| self.root())
            .flatten()
    }

    /// This glob with `root` in place of [`Glob::root`]; `None` when `root`
    /// is not UTF-8, which no glob holds.
    pub fn under(&self, root: &AbsPath) -> Option<Glob> {
        let mut source = match core::str::from_utf8(root.as_bytes()).ok()? {
            "/" => String::new(),
            root => Self::escape(root),
        };
        for part in &self.parts[self.fixed().1..] {
            source.push('/');
            match part {
                Part::Dirs | Part::Below => source.push_str("**"),
                Part::Name(steps) => {
                    let mut literal = Vec::new();
                    let flush = |literal: &mut Vec<u8>, source: &mut String| {
                        let text = String::from_utf8(core::mem::take(literal)).ok()?;
                        source.push_str(&Self::escape(&text));
                        Some(())
                    };
                    for step in steps {
                        if let Step::Byte(b) = step {
                            literal.push(*b);
                            continue;
                        }
                        flush(&mut literal, &mut source)?;
                        source.push(if *step == Step::Star { '*' } else { '?' });
                    }
                    flush(&mut literal, &mut source)?;
                }
            }
        }
        Glob::new(&source).ok()
    }

    /// Whether some path matches both globs.
    pub fn overlaps(&self, other: &Glob) -> bool {
        let (a, b) = (&self.parts, &other.parts);
        reach(a.len(), b.len(), |i, j, go| {
            let (x, y) = (a.get(i), b.get(j));
            // A `**` that takes nothing (more).
            if matches!(x, Some(Part::Dirs | Part::Below)) {
                go(i + 1, j);
            }
            if matches!(y, Some(Part::Dirs | Part::Below)) {
                go(i, j + 1);
            }
            // One name that both take.
            match (x, y) {
                (Some(Part::Name(x)), Some(Part::Name(y))) => {
                    if names_meet(x, y) {
                        go(i + 1, j + 1);
                    }
                }
                (Some(Part::Name(_)), Some(_)) => go(i + 1, j),
                (Some(_), Some(Part::Name(_))) => go(i, j + 1),
                _ => {}
            }
        })
    }

    /// The SBPL regular expression for this glob, anchored with `^` and `$`.
    ///
    /// The result is regex text, not a quoted SBPL string; the profile writer
    /// passes it through the one quoting function like any other value.
    pub fn to_sbpl_regex(&self) -> String {
        self.regex(false)
    }

    /// Like [`Glob::to_sbpl_regex`], with every ASCII letter matched in
    /// either case (`.ssh` becomes `\\.[sS][sS][hH]`), for names on
    /// case-insensitive volumes.
    pub fn to_sbpl_regex_folded(&self) -> String {
        self.regex(true)
    }

    fn regex(&self, folded: bool) -> String {
        let mut out = String::from("^");
        for token in &self.tokens {
            match token {
                Token::Literal(c) if folded && c.is_ascii_alphabetic() => {
                    out.push('[');
                    out.push(c.to_ascii_lowercase());
                    out.push(c.to_ascii_uppercase());
                    out.push(']');
                }
                Token::Literal(c) => {
                    if REGEX_META.contains(c) {
                        out.push('\\');
                    }
                    out.push(*c);
                }
                Token::Star => out.push_str("[^/]*"),
                Token::Question => out.push_str("[^/]"),
                Token::AnyDirs => out.push_str("(.*/)?"),
                Token::AnyBelow => out.push_str("(/.*)?"),
            }
        }
        out.push('$');
        out
    }
}

impl core::str::FromStr for Glob {
    type Err = GlobError;

    fn from_str(text: &str) -> Result<Self, GlobError> {
        Self::new(text)
    }
}

impl TryFrom<&str> for Glob {
    type Error = GlobError;

    fn try_from(source: &str) -> Result<Self, GlobError> {
        Self::new(source)
    }
}

impl TryFrom<String> for Glob {
    type Error = GlobError;

    fn try_from(source: String) -> Result<Self, GlobError> {
        Self::new(&source)
    }
}

impl From<Glob> for String {
    fn from(glob: Glob) -> String {
        glob.source
    }
}

impl fmt::Display for Glob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

impl fmt::Debug for Glob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Glob({:?})", self.source)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    fn regex(source: &str) -> String {
        Glob::new(source).unwrap().to_sbpl_regex()
    }

    #[test]
    fn translation() {
        assert_eq!(regex("/work/**/*.rs"), r"^/work/(.*/)?[^/]*\.rs$");
        assert_eq!(regex("/work/**"), r"^/work(/.*)?$");
        assert_eq!(regex("/a?c"), r"^/a[^/]c$");
        assert_eq!(regex("/a.b+c(d)|e^f$"), r"^/a\.b\+c\(d\)\|e\^f\$$");
        assert_eq!(regex(r"/lit\*\[x\]"), r"^/lit\*\[x\]$");
        assert_eq!(regex("/work/a.txt"), r"^/work/a\.txt$");
    }

    #[test]
    fn refusals() {
        assert_eq!(Glob::new("").unwrap_err(), GlobError::Empty);
        assert_eq!(Glob::new("work/*").unwrap_err(), GlobError::Relative);
        assert_eq!(
            Glob::new("/a[b]").unwrap_err(),
            GlobError::UnsupportedSyntax { at: 2, ch: '[' }
        );
        assert_eq!(
            Glob::new("/a/{b,c}").unwrap_err(),
            GlobError::UnsupportedSyntax { at: 3, ch: '{' }
        );
        assert_eq!(
            Glob::new("/a**").unwrap_err(),
            GlobError::MisplacedDoubleStar { at: 2 }
        );
        assert_eq!(
            Glob::new("/**x").unwrap_err(),
            GlobError::MisplacedDoubleStar { at: 1 }
        );
        assert_eq!(
            Glob::new("/a/***").unwrap_err(),
            GlobError::MisplacedDoubleStar { at: 3 }
        );
        assert_eq!(Glob::new("/a\\").unwrap_err(), GlobError::TrailingEscape);
        assert_eq!(
            Glob::new("/a\nb").unwrap_err(),
            GlobError::ControlCharacter { at: 2 }
        );
    }

    /// The matcher and the expression the kernel gets name the same paths.
    #[test]
    fn the_matcher_agrees_with_the_expression() {
        use crate::explain::regex::Regex;
        let globs = [
            "/w/**/.env",
            "/**/a",
            "/w/**",
            "/w/*",
            "/w/*.b",
            "/w/a?b",
            "/w/**/a/**",
            "/**",
            "/w/*/a",
            "/w/**/*.b/**/c",
            "/",
            "/w/é?",
            "/w/**/a*b*c",
            r"/w/\*",
        ];
        let parts = [
            "w", "a", ".env", "x.b", "a-b", "aXbYc", "c", "é1", "*", "W", ".ENV", "",
        ];
        for source in globs {
            let glob = Glob::new(source).unwrap();
            let exact = Regex::new(&glob.to_sbpl_regex()).unwrap();
            let folded = Regex::new(&glob.to_sbpl_regex_folded()).unwrap();
            let mut paths = alloc::vec![String::new()];
            for _ in 0..4 {
                paths = paths
                    .iter()
                    .flat_map(|p| parts.iter().map(move |c| alloc::format!("{p}/{c}")))
                    .collect();
                for p in &paths {
                    let p = p.as_bytes();
                    assert_eq!(glob.matches(p), exact.is_match(p), "{source} {p:?}");
                    assert_eq!(glob.matches_folded(p), folded.is_match(p), "{source} {p:?}");
                }
            }
        }
    }

    /// Two globs overlap when some path matches both, checked against every
    /// short path over a small alphabet.
    #[test]
    fn overlap_is_a_common_path() {
        let globs = [
            "/", "/a", "/b", "/a/b", "/*", "/a/*", "/*/b", "/**", "/a/**", "/**/a", "/**/b/**",
            "/a?", "/*a", "/*b", "/a*", "/a*b", "/**/a/b", "/*/*", "/a/**/b", "/?",
        ]
        .map(|g| Glob::new(g).unwrap());
        let names = ["a", "b", "ab", "ba", "aa", "aab"];
        let mut paths = alloc::vec![String::from("/")];
        let mut last = alloc::vec![String::new()];
        for _ in 0..4 {
            last = last
                .iter()
                .flat_map(|p| names.iter().map(move |c| alloc::format!("{p}/{c}")))
                .collect();
            paths.extend(last.iter().cloned());
        }
        for x in &globs {
            for y in &globs {
                let common = paths
                    .iter()
                    .any(|p| x.matches(p.as_bytes()) && y.matches(p.as_bytes()));
                assert_eq!(x.overlaps(y), common, "{x} {y}");
            }
        }
    }

    #[test]
    fn roots_and_subpaths() {
        let at = |g: &str| Glob::new(g).unwrap().root().unwrap().to_string();
        assert_eq!(at("/w/x/*.rs"), "/w/x");
        assert_eq!(at("/w/x"), "/w");
        assert_eq!(at("/w/**"), "/w");
        assert_eq!(at("/*"), "/");
        assert_eq!(at(r"/a\*b/*"), "/a*b");
        let tree = |g: &str| Glob::new(g).unwrap().subpath().map(|p| p.to_string());
        assert_eq!(tree(r"/a\*b/c/**").unwrap(), "/a*b/c");
        assert_eq!(tree("/**").unwrap(), "/");
        assert_eq!(tree("/a/*/**"), None);
        assert_eq!(tree("/a/b"), None);
        let moved = |g: &str, root: &str| {
            let root = AbsPath::new(root).unwrap();
            Glob::new(g).unwrap().under(&root).unwrap().to_string()
        };
        assert_eq!(moved(r"/w/**/a\?é*.k", "/r[1]"), r"/r\[1\]/**/a\?é*.k");
        assert_eq!(moved("/w/x", "/"), "/x");
        assert_eq!(moved("/w/**", "/v"), "/v/**");
    }

    #[test]
    fn folding() {
        assert_eq!(
            Glob::new("/Users/*/.ssh/**")
                .unwrap()
                .to_sbpl_regex_folded(),
            r"^/[uU][sS][eE][rR][sS]/[^/]*/\.[sS][sS][hH](/.*)?$"
        );
        assert_eq!(
            Glob::new("/**/.git/hooks/**")
                .unwrap()
                .to_sbpl_regex_folded(),
            r"^/(.*/)?\.[gG][iI][tT]/[hH][oO][oO][kK][sS](/.*)?$"
        );
        assert_eq!(
            Glob::new("/a-1").unwrap().to_sbpl_regex_folded(),
            r"^/[aA]-1$"
        );
    }

    #[test]
    fn literal_chars_resolve_escapes() {
        let g = Glob::new(r"/a\*b/*.c").unwrap();
        assert_eq!(g.literal_chars().collect::<String>(), "/a*b/.c");
        assert!(g.has_wildcard());
        assert!(!Glob::new("/plain").unwrap().has_wildcard());
    }
}
