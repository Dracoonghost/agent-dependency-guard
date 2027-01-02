//! Ask PyPI what a walk does not know yet: the list of a project's files,
//! and the metadata of each release that pip could settle on.
use super::{
    super::{
        Answer, Fetched, Gap, PACKAGES, Pick, TTL, each,
        index::{self, Asked, Release},
        marker::{Mark, Python},
        metadata, worse,
    },
    Ask, Walk,
};
use crate::registry;
use anyhow::Context;
use sha2::{Digest, Sha256};
use std::time::Instant;

const KIND: &str = "application/vnd.pypi.simple.v1+json";
/// The metadata of a published file never changes.
const NEEDS_TTL: u64 = 30 * 86400;

/// Where the needs of one published version are kept. The addresses name its
/// wheels, so a version that gets one more wheel is read again.
fn needs_key(name: &str, version: &str, addresses: &[String]) -> String {
    let mut hash = Sha256::new();
    for address in addresses {
        hash.update(address.as_bytes());
        hash.update(b"\n");
    }
    let wheels = format!("{:x}", hash.finalize());
    format!("needs:PyPI:{name}=={version}:{}", &wheels[..16])
}

/// The releases that answer one question, each with what is kept about its needs.
struct Found<'a> {
    ask: &'a Ask,
    first: u64,
    marks: Vec<Mark>,
    releases: Vec<(&'a Release, Option<Vec<String>>)>,
}

fn both<T>(all: Result<Vec<T>, Gap>, more: Result<Vec<T>, Gap>) -> Result<Vec<T>, Gap> {
    let (mut all, more) = (all?, more?);
    all.extend(more);
    Ok(all)
}

impl Walk<'_, '_> {
    /// Answer every question about an install under `python`, asking PyPI
    /// for what is not known.
    pub(super) fn answer(&mut self, asks: &[Ask], python: &Python) -> Option<Gap> {
        let pre = self.pre;
        let Walk {
            ctx,
            indexes,
            answers,
            ..
        } = self;
        let mut gap = None;
        for ask in asks {
            if !answers.contains_key(&ask.question)
                && let Some(kept) = ctx.load(false, &ask.question, TTL)
                // A missing name leads to a refusal that nobody can approve,
                // and it may have been published since. Ask again when that
                // is possible.
                && !(kept == Answer::Missing && ask.root.is_some() && ctx.client.is_some())
            {
                answers.insert(ask.question.clone(), Ok(kept));
            }
        }
        let open: Vec<&Ask> = asks
            .iter()
            .filter(|ask| !answers.contains_key(&ask.question))
            .collect();
        let mut names: Vec<&str> = open
            .iter()
            .filter(|ask| !indexes.contains_key(&ask.name))
            .map(|ask| ask.name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        if indexes.len() + names.len() > PACKAGES {
            worse(&mut gap, Gap::Limit);
            names.truncate(PACKAGES.saturating_sub(indexes.len()));
        }
        let (client, end) = (ctx.client, ctx.end);
        let get = |url: &str, kinds: &[&str]| {
            let left = end.saturating_duration_since(Instant::now());
            let client = client.filter(|_| !left.is_zero()).context("no time")?;
            registry::open(client, url, kinds[0], kinds, left)
        };
        let fetched = each(&names, |name| {
            let url = format!("https://pypi.org/simple/{name}/");
            match get(&url, &[KIND]) {
                Ok(Some(body)) => index::read(name, body).map_or(Fetched::Failed, Fetched::Doc),
                Ok(None) => Fetched::Missing,
                Err(_) => Fetched::Failed,
            }
        });
        for (name, index) in names.into_iter().zip(fetched) {
            indexes.insert(name.to_owned(), index.unwrap_or(Fetched::Failed));
        }
        // Pick, then read the metadata of each pick that is not kept already.
        let mut found: Vec<Found> = Vec::new();
        for ask in open {
            let asked = Asked {
                root: ask.root.as_ref(),
                groups: &ask.groups,
                pre,
            };
            let answer = match indexes.get(&ask.name) {
                Some(Fetched::Doc(index)) => match index::span(index, &asked, python) {
                    Ok(releases) if releases.is_empty() => Ok(Answer::NoFit { first: index.first }),
                    Ok(releases) => {
                        let kept = |release: &Release| {
                            let key =
                                needs_key(&ask.name, &release.version, release.metadata.as_ref()?);
                            match ctx.load::<String>(false, &key, NEEDS_TTL)? {
                                Answer::Fit { mut picks, .. } => Some(picks.pop()?.needs),
                                _ => None,
                            }
                        };
                        found.push(Found {
                            ask,
                            first: index.first,
                            marks: index.marks.iter().copied().collect(),
                            releases: releases.into_iter().map(|r| (r, kept(r))).collect(),
                        });
                        continue;
                    }
                    Err(gap) => Err(gap),
                },
                Some(Fetched::Missing) => Ok(Answer::Missing),
                Some(Fetched::Failed) | None => Err(Gap::Unanswered),
            };
            if let Ok(answer) = &answer {
                ctx.keep(&ask.question, answer);
            }
            answers.insert(ask.question.clone(), answer);
        }
        let mut jobs: Vec<(&str, &str, &Release)> = Vec::new();
        for found in &found {
            for (release, _) in found.releases.iter().filter(|(_, kept)| kept.is_none()) {
                let addresses = release.metadata.iter().flatten();
                jobs.extend(addresses.map(|url| (url.as_str(), found.ask.name.as_str(), *release)));
            }
        }
        const FILE: [&str; 2] = ["binary/octet-stream", "application/octet-stream"];
        let mut read = each(&jobs, |(url, name, release)| match get(url, &FILE) {
            // pip drops a wheel that is not what its name says, and the
            // release with it.
            Ok(Some(body)) => metadata::read(body)
                .ok()
                .filter(|meta| release.suits(name, meta))
                .map(|meta| meta.needs)
                .ok_or(Gap::Unresolved),
            Ok(None) => Err(Gap::Unresolved),
            Err(_) => Err(Gap::Unanswered),
        })
        .into_iter();
        for Found {
            ask,
            first,
            marks,
            releases,
        } in found
        {
            let mut picks = Ok(Vec::new());
            for (release, kept) in releases {
                let fresh = kept.is_none();
                let needs = match (kept, &release.metadata) {
                    (Some(needs), _) => Ok(needs),
                    // Without a wheel pip builds the package to learn what it needs.
                    (None, None) => Err(Gap::Unresolved),
                    // What any of its wheels asks for.
                    (None, Some(addresses)) => {
                        let mut all = Ok(Vec::new());
                        for _ in addresses {
                            let one = read.next().flatten().unwrap_or(Err(Gap::Unanswered));
                            all = both(all, one);
                        }
                        all
                    }
                };
                let pick = needs.map(|mut needs| {
                    needs.sort();
                    needs.dedup();
                    Pick {
                        version: release.version.clone(),
                        python: release.python.clone(),
                        unsure: release.unsure,
                        needs,
                    }
                });
                if let (Ok(pick), Some(addresses), true) = (&pick, &release.metadata, fresh) {
                    let alone = Answer::Fit {
                        first,
                        picks: vec![pick.clone()],
                        marks: Vec::new(),
                    };
                    ctx.keep(&needs_key(&ask.name, &pick.version, addresses), &alone);
                }
                picks = both(picks, pick.map(|pick| vec![pick]));
            }
            let answer = picks.map(|picks| Answer::Fit {
                first,
                picks,
                marks,
            });
            if let Ok(answer) = &answer {
                ctx.keep(&ask.question, answer);
            }
            answers.insert(ask.question.clone(), answer);
        }
        gap
    }
}
