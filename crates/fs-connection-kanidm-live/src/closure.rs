//! The closure of a set of rpm files: what each one requires and provides, what no file of the set answers, and the order of one transaction.
//!
//! Pattern: Specification (a requirement is satisfied by a provider that holds its name and a version that fits) + Strongly connected components (a
//! cycle is NOT an error here: it is one group that has to be installed in ONE transaction, which is the finding of the people install). Pure:
//! the text of `rpm -qp --requires` and `--provides` goes in, a [`Plan`] comes out; nothing runs `rpm` here and nothing is installed.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

/// Most files one check reads (the graph is walked recursively, so the bound is the bound of the depth).
pub const MAX_PACKAGES: usize = 256;
/// Most lines of one `rpm -qp` answer that are read.
pub const MAX_LINES: usize = 4096;

/// A comparison of a versioned requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `=`
    Equal,
    /// `>=`
    AtLeast,
    /// `>`
    Greater,
    /// `<=`
    AtMost,
    /// `<`
    Less,
}

/// One requirement, as the name and an optional comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// The required name.
    pub name: String,
    /// The comparison and the version, when the line has one.
    pub constraint: Option<(Op, String)>,
}

/// One provided name with an optional version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provision {
    /// The provided name.
    pub name: String,
    /// Its version (`0.9.1-1`), when the line has one.
    pub version: Option<String>,
}

/// Why a closure cannot be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClosureError {
    /// A line is not `name`, or `name op version`.
    BadLine(String),
    /// More lines than [`MAX_LINES`].
    TooManyLines,
    /// More files than [`MAX_PACKAGES`], or two files of one name.
    BadSet(String),
}

impl fmt::Display for ClosureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLine(line) => write!(f, "not a requirement or provision line: {line}"),
            Self::TooManyLines => f.write_str("too many lines in one rpm answer"),
            Self::BadSet(why) => write!(f, "the set of files is refused: {why}"),
        }
    }
}

impl std::error::Error for ClosureError {}

fn op_of(word: &str) -> Option<Op> {
    match word {
        "=" => Some(Op::Equal),
        ">=" => Some(Op::AtLeast),
        ">" => Some(Op::Greater),
        "<=" => Some(Op::AtMost),
        "<" => Some(Op::Less),
        _ => None,
    }
}

fn split_line(line: &str) -> Result<(String, Option<(Op, String)>), ClosureError> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        [name] => Ok(((*name).to_owned(), None)),
        [name, op, version] => op_of(op)
            .map(|operator| ((*name).to_owned(), Some((operator, (*version).to_owned()))))
            .ok_or_else(|| ClosureError::BadLine(line.to_owned())),
        _ => Err(ClosureError::BadLine(line.to_owned())),
    }
}

/// A requirement the operating system answers, not another file of the set: an `rpmlib(...)` or `rtld(...)` feature, a file path, a shared object.
fn is_system(name: &str) -> bool {
    name.starts_with("rpmlib(")
        || name.starts_with("rtld(")
        || name.starts_with('/')
        || name.contains(".so")
}

/// Reads the answer of `rpm -qp --requires`; the lines the system answers are left out.
///
/// # Errors
/// [`ClosureError`] for a line of another shape or an answer over the bound.
pub fn parse_requires(text: &str) -> Result<Vec<Requirement>, ClosureError> {
    let mut out = Vec::new();
    for (count, line) in text
        .lines()
        .filter(|text| !text.trim().is_empty())
        .enumerate()
    {
        if count >= MAX_LINES {
            return Err(ClosureError::TooManyLines);
        }
        let (name, constraint) = split_line(line)?;
        if !is_system(&name) {
            out.push(Requirement { name, constraint });
        }
    }
    Ok(out)
}

/// Reads the answer of `rpm -qp --provides`.
///
/// # Errors
/// [`ClosureError`] for a line of another shape (a comparison other than `=`) or an answer over the bound.
pub fn parse_provides(text: &str) -> Result<Vec<Provision>, ClosureError> {
    let mut out = Vec::new();
    for (count, line) in text
        .lines()
        .filter(|text| !text.trim().is_empty())
        .enumerate()
    {
        if count >= MAX_LINES {
            return Err(ClosureError::TooManyLines);
        }
        let (name, constraint) = split_line(line)?;
        let version = match constraint {
            None => None,
            Some((Op::Equal, v)) => Some(v),
            Some(_) => return Err(ClosureError::BadLine(line.to_owned())),
        };
        out.push(Provision { name, version });
    }
    Ok(out)
}

/// Compares two versions by their dot parts (a release after `-` is not read): numbers as numbers, anything else as text, a missing part as 0.
#[must_use]
pub fn compare_versions(left: &str, right: &str) -> Ordering {
    let parts = |version: &str| -> Vec<String> {
        version
            .split('-')
            .next()
            .unwrap_or("")
            .split('.')
            .map(str::to_owned)
            .collect()
    };
    let (left_parts, right_parts) = (parts(left), parts(right));
    for at in 0..left_parts.len().max(right_parts.len()) {
        let left_part = left_parts.get(at).map_or("0", String::as_str);
        let right_part = right_parts.get(at).map_or("0", String::as_str);
        let order = match (left_part.parse::<u64>(), right_part.parse::<u64>()) {
            (Ok(left_number), Ok(right_number)) => left_number.cmp(&right_number),
            _ => left_part.cmp(right_part),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    Ordering::Equal
}

fn fits(provided: Option<&str>, constraint: Option<&(Op, String)>) -> bool {
    match (constraint, provided) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some((op, want)), Some(have)) => {
            let order = compare_versions(have, want);
            match op {
                Op::Equal => order == Ordering::Equal,
                Op::AtLeast => order != Ordering::Less,
                Op::Greater => order == Ordering::Greater,
                Op::AtMost => order != Ordering::Greater,
                Op::Less => order == Ordering::Less,
            }
        }
    }
}

/// What one file says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFacts {
    /// The package name.
    pub name: String,
    /// What it requires (system lines left out).
    pub requires: Vec<Requirement>,
    /// What it provides (its own name and version are among them).
    pub provides: Vec<Provision>,
}

/// A requirement no file of the set answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmet {
    /// The package that requires it.
    pub package: String,
    /// The requirement.
    pub requirement: Requirement,
}

/// The judgement of the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Requirements no file of the set answers (the operating system or a repository must).
    pub unmet: Vec<Unmet>,
    /// The groups in the order of a transaction: a package after the groups it needs; a group of more than one package is a cycle, installed together.
    pub groups: Vec<Vec<String>>,
}

/// Judges a set of files.
///
/// # Errors
/// [`ClosureError::BadSet`] for more than [`MAX_PACKAGES`] files or two files of one name.
pub fn solve(packages: &[PackageFacts]) -> Result<Plan, ClosureError> {
    if packages.len() > MAX_PACKAGES {
        return Err(ClosureError::BadSet("too many files".to_owned()));
    }
    let mut seen = BTreeMap::new();
    for (at, p) in packages.iter().enumerate() {
        if seen.insert(p.name.as_str(), at).is_some() {
            return Err(ClosureError::BadSet(format!("two files of {}", p.name)));
        }
    }
    let mut edges = vec![Vec::new(); packages.len()];
    let mut unmet = Vec::new();
    for (from, p) in packages.iter().enumerate() {
        for need in &p.requires {
            let provider = packages.iter().position(|other| {
                other.provides.iter().any(|pr| {
                    pr.name == need.name && fits(pr.version.as_deref(), need.constraint.as_ref())
                })
            });
            match provider {
                Some(to) if to != from => edges[from].push(to),
                Some(_) => {}
                None => unmet.push(Unmet {
                    package: p.name.clone(),
                    requirement: need.clone(),
                }),
            }
        }
    }
    let groups = crate::scc::components(&edges)
        .iter()
        .map(|group| group.iter().map(|&at| packages[at].name.clone()).collect())
        .collect();
    Ok(Plan { unmet, groups })
}
