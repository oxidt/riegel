//! Markdown docs and blog posts, embedded at compile time and rendered once at
//! startup. Framework-independent: nothing here knows about Topcoat.

use anyhow::{Context, Result, bail, ensure};
use chrono::NaiveDate;
use include_dir::{Dir, include_dir};
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd, html};
use serde::Deserialize;
use std::collections::BTreeMap;
use syntect::{highlighting::ThemeSet, html::highlighted_html_for_string, parsing::SyntaxSet};

static CONTENT: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/content");

#[derive(Clone, Debug, PartialEq)]
pub struct Heading {
    pub id: String,
    pub title: String,
    pub level: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Article {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub date: Option<NaiveDate>,
    pub author: Option<String>,
    pub tags: Vec<String>,
    pub minutes: usize,
    /// Rendered from repository content, which is author-controlled.
    pub html: String,
    pub toc: Vec<Heading>,
    text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DocGroup {
    pub name: String,
    pub slugs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub kind: &'static str,
    pub title: String,
    pub description: String,
    pub href: String,
}

pub struct Content {
    pub groups: Vec<DocGroup>,
    pub docs: Vec<Article>,
    /// Published posts, newest first.
    pub posts: Vec<Article>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nav {
    groups: Vec<NavGroup>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NavGroup {
    group: String,
    pages: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlogManifest {
    authors: BTreeMap<String, Author>,
    posts: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Author {
    name: String,
    #[allow(dead_code)]
    bio: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Frontmatter {
    title: String,
    description: Option<String>,
    date: Option<String>,
    author: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    #[allow(dead_code)]
    featured: bool,
    #[allow(dead_code)]
    cover_image: Option<String>,
}

impl Content {
    pub fn load(today: NaiveDate) -> Result<Self> {
        Self::load_from(&CONTENT, today)
    }

    fn load_from(dir: &Dir<'_>, today: NaiveDate) -> Result<Self> {
        let renderer = Renderer::new();
        let nav: Nav = serde_json::from_str(read(dir, "docs/_nav.json")?)?;
        let mut docs = Vec::new();
        for slug in nav.groups.iter().flat_map(|g| &g.pages) {
            ensure!(valid_slug(slug), "Invalid documentation path: {slug}");
            let (front, body) = split(read(dir, &format!("docs/{slug}.mdx"))?, slug)?;
            ensure!(
                !front.title.trim().is_empty(),
                "Documentation title is required: {slug}"
            );
            docs.push(renderer.article(slug, front, body, None, None)?);
        }
        ensure!(!docs.is_empty(), "Publish at least one documentation page");

        let blog: BlogManifest = serde_json::from_str(read(dir, "blog/_blog.json")?)?;
        let mut posts = Vec::new();
        for slug in &blog.posts {
            ensure!(valid_slug(slug), "Invalid post slug: {slug}");
            let (front, body) = split(read(dir, &format!("blog/{slug}.mdx"))?, slug)?;
            let date =
                NaiveDate::parse_from_str(front.date.as_deref().unwrap_or_default(), "%Y-%m-%d")
                    .with_context(|| format!("Invalid date for {slug}"))?;
            let author = front.author.clone().unwrap_or_default();
            ensure!(
                !front.title.trim().is_empty() && !author.trim().is_empty(),
                "Post {slug} needs a title and author"
            );
            let author = blog.authors.get(&author).map_or(author, |a| a.name.clone());
            // Drafts and future posts are absent from every route, list, feed and search.
            if !front.draft && date <= today {
                posts.push(renderer.article(slug, front, body, Some(date), Some(author))?);
            }
        }
        posts.sort_by_key(|a| std::cmp::Reverse(a.date));

        let groups = nav
            .groups
            .into_iter()
            .map(|g| DocGroup {
                name: g.group,
                slugs: g.pages,
            })
            .collect();
        Ok(Self {
            groups,
            docs,
            posts,
        })
    }

    pub fn doc(&self, slug: &str) -> Option<&Article> {
        self.docs.iter().find(|a| a.slug == slug)
    }

    pub fn post(&self, slug: &str) -> Option<&Article> {
        self.posts.iter().find(|a| a.slug == slug)
    }

    pub fn tags(&self) -> Vec<&str> {
        let mut tags: Vec<_> = self
            .posts
            .iter()
            .flat_map(|p| &p.tags)
            .map(String::as_str)
            .collect();
        tags.sort_unstable();
        tags.dedup();
        tags
    }

    pub fn search(&self, query: &str) -> Vec<Hit> {
        let needle = query.trim().to_lowercase();
        if needle.chars().count() < 2 {
            return vec![];
        }
        let docs = self.docs.iter().map(|a| ("Docs", "/docs", a));
        let posts = self.posts.iter().map(|a| ("Changelog", "/blog", a));
        docs.chain(posts)
            .filter(|(_, _, a)| {
                [&a.title, &a.description, &a.text]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&needle))
            })
            .take(8)
            .map(|(kind, base, a)| Hit {
                kind,
                title: a.title.clone(),
                description: a.description.clone(),
                href: format!("{base}/{}", a.slug),
            })
            .collect()
    }

    pub fn llms_txt(&self, name: &str, description: &str, origin: &str) -> String {
        let mut out = format!("# {name}\n\n> {description}\n");
        for group in &self.groups {
            out.push_str(&format!("\n## {}\n\n", group.name));
            for doc in group.slugs.iter().filter_map(|s| self.doc(s)) {
                out.push_str(&format!(
                    "- [{}]({origin}/docs/{}): {}\n",
                    doc.title, doc.slug, doc.description
                ));
            }
        }
        out
    }
}

fn read<'a>(dir: &'a Dir<'_>, path: &str) -> Result<&'a str> {
    dir.get_file(path)
        .and_then(|f| f.contents_utf8())
        .with_context(|| format!("Missing content file: content/{path}"))
}

fn valid_slug(slug: &str) -> bool {
    slug.split('/').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

fn split<'a>(source: &'a str, slug: &str) -> Result<(Frontmatter, &'a str)> {
    let rest = source
        .strip_prefix("---\n")
        .with_context(|| format!("{slug}: missing frontmatter"))?;
    let (yaml, body) = rest
        .split_once("\n---")
        .with_context(|| format!("{slug}: unclosed frontmatter"))?;
    let front =
        serde_yaml::from_str(yaml).with_context(|| format!("{slug}: invalid frontmatter"))?;
    Ok((front, body.trim_start_matches('-').trim_start()))
}

/// Rewrites the MDX components the starter content uses into plain HTML, with
/// blank lines around each tag so Markdown inside them still renders.
fn components(body: &str) -> Result<String> {
    let mut out = String::new();
    for line in body.lines() {
        let tag = line.trim();
        let html = match tag {
            "<Note>" => "<aside class=\"callout\">".to_owned(),
            "</Note>" => "</aside>".to_owned(),
            "<Tabs>" => "<div class=\"tabs\">".to_owned(),
            "</Tabs>" => "</div>".to_owned(),
            "</Tab>" => "</details>".to_owned(),
            _ if tag.starts_with("<Tab title=\"") && tag.ends_with("\">") => {
                let title = &tag[12..tag.len() - 2];
                ensure!(
                    !title.contains(['<', '>', '"', '&']),
                    "Invalid tab title: {title}"
                );
                format!("<details class=\"tab\" open><summary>{title}</summary>")
            }
            _ if tag.starts_with('<') && tag[1..].starts_with(|c: char| c.is_ascii_uppercase()) => {
                bail!("Unsupported MDX component: {tag}")
            }
            _ => {
                out.push_str(line);
                out.push('\n');
                continue;
            }
        };
        out.push_str(&format!("\n{html}\n\n"));
    }
    Ok(out)
}

struct Renderer {
    syntaxes: SyntaxSet,
    themes: ThemeSet,
}

impl Renderer {
    fn new() -> Self {
        Self {
            syntaxes: SyntaxSet::load_defaults_newlines(),
            themes: ThemeSet::load_defaults(),
        }
    }

    fn article(
        &self,
        slug: &str,
        front: Frontmatter,
        body: &str,
        date: Option<NaiveDate>,
        author: Option<String>,
    ) -> Result<Article> {
        let (html, toc, text) = self
            .markdown(body)
            .with_context(|| format!("Invalid content: {slug}"))?;
        Ok(Article {
            slug: slug.to_owned(),
            title: front.title,
            description: front.description.unwrap_or_default(),
            date,
            author,
            tags: front.tags,
            minutes: text.split_whitespace().count().div_ceil(200).max(1),
            html,
            toc,
            text,
        })
    }

    fn markdown(&self, body: &str) -> Result<(String, Vec<Heading>, String)> {
        let body = components(body)?;
        let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH;
        let mut events = Vec::new();
        let mut toc = Vec::new();
        let mut text = String::new();
        let mut heading: Option<(HeadingLevel, Vec<Event>)> = None;
        let mut code: Option<(String, String)> = None;
        for event in Parser::new_ext(&body, options) {
            match event {
                Event::Start(Tag::Heading { level, .. }) => heading = Some((level, vec![])),
                Event::End(TagEnd::Heading(_)) => {
                    let (level, inner) = heading.take().expect("heading start");
                    let title: String = inner
                        .iter()
                        .filter_map(|e| match e {
                            Event::Text(t) | Event::Code(t) => Some(t.as_ref()),
                            _ => None,
                        })
                        .collect();
                    let id = anchor(&title, &toc);
                    text.push_str(&title);
                    text.push(' ');
                    if matches!(level, HeadingLevel::H2 | HeadingLevel::H3) {
                        toc.push(Heading {
                            id: id.clone(),
                            title: title.clone(),
                            level: level as u8,
                        });
                    }
                    events.push(Event::Start(Tag::Heading {
                        level,
                        id: Some(id.into()),
                        classes: vec![],
                        attrs: vec![],
                    }));
                    events.extend(inner);
                    events.push(Event::End(TagEnd::Heading(level)));
                }
                Event::Start(Tag::CodeBlock(kind)) => {
                    let lang = match kind {
                        CodeBlockKind::Fenced(lang) => {
                            lang.split_whitespace().next().unwrap_or("").to_owned()
                        }
                        CodeBlockKind::Indented => String::new(),
                    };
                    code = Some((lang, String::new()));
                }
                Event::Text(t) if code.is_some() => {
                    code.as_mut().expect("code block").1.push_str(&t)
                }
                Event::End(TagEnd::CodeBlock) => {
                    let (lang, source) = code.take().expect("code block start");
                    text.push_str(&source);
                    events.push(Event::Html(self.highlight(&lang, &source).into()));
                }
                event if heading.is_some() => heading.as_mut().expect("heading").1.push(event),
                event => {
                    if let Event::Text(t) | Event::Code(t) = &event {
                        text.push_str(t);
                        text.push(' ');
                    }
                    events.push(event);
                }
            }
        }
        let mut out = String::new();
        html::push_html(&mut out, events.into_iter());
        Ok((out, toc, text))
    }

    fn highlight(&self, lang: &str, source: &str) -> String {
        let syntax = self
            .syntaxes
            .find_syntax_by_token(lang)
            .unwrap_or_else(|| self.syntaxes.find_syntax_plain_text());
        let theme = &self.themes.themes["InspiredGitHub"];
        let pre = highlighted_html_for_string(source, &self.syntaxes, syntax, theme)
            .expect("highlighting a code block");
        format!(
            "<div class=\"code\"><button class=\"copy\" type=\"button\">Copy</button>{pre}</div>"
        )
    }
}

fn anchor(title: &str, existing: &[Heading]) -> String {
    let base: String = title
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let taken = |id: &str| existing.iter().any(|h| h.id == id);
    let mut id = base.clone();
    let mut n = 1;
    while taken(&id) {
        n += 1;
        id = format!("{base}-{n}");
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    #[test]
    fn content_loads_docs_and_posts() {
        let content = Content::load(date(2026, 11, 22)).unwrap();
        assert!(content.docs.len() >= 9);
        assert!(!content.posts.is_empty());
        assert!(content.doc("getting-started").is_some());
        assert!(content.doc("agents").is_some());
        assert!(content.post("all-vaults-and-agent-runs").is_some());
    }

    #[test]
    fn markdown_gets_anchors_highlighting_and_components() {
        let content = Content::load(date(2026, 11, 22)).unwrap();
        let agents = content.doc("agents").unwrap();
        assert!(agents.html.contains("<aside class=\"callout\">"));
        let start = content.doc("getting-started").unwrap();
        assert!(start.html.contains("class=\"copy\""));
        assert!(!start.toc.is_empty());
        assert!(!content.search("Touch ID").is_empty());
    }

    #[test]
    fn invalid_content_fails_at_startup() {
        assert!(components("<Accordion>\n").is_err());
        assert!(split("no frontmatter", "bad").is_err());
    }
}
