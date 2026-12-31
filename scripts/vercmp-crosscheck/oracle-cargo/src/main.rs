// SPDX-License-Identifier: AGPL-3.0-or-later

use semver::Version;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::io::{self, Read};

#[derive(Deserialize)]
struct Request {
    op: String,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    lists: Vec<Vec<String>>,
    #[serde(default)]
    jobs: Vec<Job>,
}

#[derive(Deserialize)]
struct Job {
    set: VersionSet,
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct VersionSet {
    #[serde(rename = "All", default)]
    all: bool,
    #[serde(rename = "Exact", default)]
    exact: Vec<String>,
    #[serde(rename = "Ranges", default)]
    ranges: Vec<VersionRange>,
}

#[derive(Deserialize)]
struct VersionRange {
    #[serde(rename = "Introduced", default)]
    introduced: String,
    #[serde(rename = "Fixed", default)]
    fixed: String,
    #[serde(rename = "LastAffected", default)]
    last_affected: String,
}

#[derive(Serialize)]
struct Response {
    rust_semver: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    valid: Option<Vec<bool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ranks: Option<Vec<usize>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lists: Option<Vec<Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    answers: Option<Vec<String>>,
}

fn semver_crate_version() -> String {
    // Parse Cargo.lock next to Cargo.toml if present, otherwise report "1.x".
    let lock = include_str!("../Cargo.lock");
    let mut in_semver = false;
    for line in lock.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            in_semver = false;
        } else if t == r#"name = "semver""# {
            in_semver = true;
        } else if in_semver && t.starts_with("version = \"") && t.ends_with('"') {
            return t[11..t.len() - 1].to_string();
        }
    }
    "1".to_string()
}

fn eval_contains(set: &VersionSet, raw: &str) -> char {
    if set.all {
        return 'T';
    }
    let Ok(v) = Version::parse(raw) else {
        return 'E';
    };
    let mut had_err = false;
    for ex in &set.exact {
        match Version::parse(ex) {
            Ok(ev) => {
                if v.cmp_precedence(&ev) == Ordering::Equal {
                    return 'T';
                }
            }
            Err(_) => had_err = true,
        }
    }
    for rg in &set.ranges {
        if !rg.fixed.is_empty() && !rg.last_affected.is_empty() {
            had_err = true;
            continue;
        }
        let mut unknown = false;
        let mut outside = false;
        if !rg.introduced.is_empty() {
            match Version::parse(&rg.introduced) {
                Ok(lo) => {
                    if v.cmp_precedence(&lo) == Ordering::Less {
                        outside = true;
                    }
                }
                Err(_) => unknown = true,
            }
        }
        if !outside && !rg.fixed.is_empty() {
            match Version::parse(&rg.fixed) {
                Ok(hi) => {
                    if v.cmp_precedence(&hi) != Ordering::Less {
                        outside = true;
                    }
                }
                Err(_) => unknown = true,
            }
        }
        if !outside && !rg.last_affected.is_empty() {
            match Version::parse(&rg.last_affected) {
                Ok(hi) => {
                    if v.cmp_precedence(&hi) == Ordering::Greater {
                        outside = true;
                    }
                }
                Err(_) => unknown = true,
            }
        }
        if outside {
            continue;
        }
        if unknown {
            had_err = true;
            continue;
        }
        return 'T';
    }
    if had_err {
        'E'
    } else {
        'F'
    }
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("read stdin");
    let req: Request = serde_json::from_str(&input).expect("parse request");

    let mut res = Response {
        rust_semver: semver_crate_version(),
        valid: None,
        ranks: None,
        lists: None,
        answers: None,
    };

    match req.op.as_str() {
        "valid" => {
            res.valid = Some(
                req.versions
                    .iter()
                    .map(|s| Version::parse(s).is_ok())
                    .collect(),
            );
        }
        "order" => {
            let mut items: Vec<(usize, Version)> = req
                .versions
                .iter()
                .enumerate()
                .map(|(i, s)| (i, Version::parse(s).expect("valid version")))
                .collect();
            items.sort_by(|a, b| a.1.cmp_precedence(&b.1));
            let mut ranks = vec![0usize; req.versions.len()];
            let mut rank = 0usize;
            for i in 0..items.len() {
                if i > 0 && items[i - 1].1.cmp_precedence(&items[i].1) != Ordering::Equal {
                    rank += 1;
                }
                ranks[items[i].0] = rank;
            }
            res.ranks = Some(ranks);
        }
        "sort" => {
            let mut lists = Vec::with_capacity(req.lists.len());
            for list in req.lists {
                let mut pairs: Vec<(String, Version)> = list
                    .into_iter()
                    .map(|s| {
                        let v = Version::parse(&s).expect("valid version");
                        (s, v)
                    })
                    .collect();
                pairs.sort_by(|a, b| a.1.cmp_precedence(&b.1));
                lists.push(pairs.into_iter().map(|(s, _)| s).collect());
            }
            res.lists = Some(lists);
        }
        "contains" => {
            let answers = req
                .jobs
                .iter()
                .map(|j| j.versions.iter().map(|v| eval_contains(&j.set, v)).collect())
                .collect();
            res.answers = Some(answers);
        }
        other => {
            eprintln!("unknown op {other:?}");
            std::process::exit(1);
        }
    }

    println!("{}", serde_json::to_string(&res).expect("encode response"));
}
