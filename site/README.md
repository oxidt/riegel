# Riegel Website

Website, Markdown documentation, and changelog for [Riegel](https://github.com/oxidt/riegel), built on [Topcoat](https://github.com/tokio-rs/topcoat) 0.12.1 (generated from the Oxidt Site template). No database and no WASM client.

This directory is an independent Rust workspace with its own `Cargo.lock` and `rust-toolchain.toml` (1.99.0), kept separate from the main `riegel` workspace.

## Run locally

Install `just` and Topcoat CLI 0.12.1 (`cargo install topcoat-cli --version 0.12.1 --locked`), then run:

```sh
just serve        # http://localhost:8082
just check        # topcoat fmt --check, clippy -D warnings, unit & route tests
just build        # release binary + hashed asset bundle
```

## Layout

- `app-core/` (`riegel-site-core`): `site.toml` parsing and URL validation, no rendering dependencies.
- `app/site.toml`: branding, hero copy, links, and homepage feature cards.
- `app/content/docs/`: Markdown docs (`_nav.json` + `.mdx` pages covering setup, CLI, `riegel run`, Mac/browser, iPhone, S3 sync, history, security, Riegel & Enveil, and the upcoming `feat/relay` preview).
- `app/content/blog/`: Changelog posts (`_blog.json` + `.mdx` entries) and RSS feed (`/rss.xml`).
- `app/src/`: Topcoat router, homepage, docs, changelog, and machine-readable routes (`/health`, `/sitemap.xml`, `/robots.txt`, `/llms.txt`, `/rss.xml`).
- `app/assets/`: Stylesheet, fonts, brand icons, and desktop/iPhone screenshots.

## Deploy

Build and run with the included `Dockerfile` from `site/`:

```sh
docker build -f app/Dockerfile -t riegel-site .
docker run --rm -p 8082:8082 -e SITE_URL=https://riegel.example.com riegel-site
```

The source preview omits legal pages. Before deploying a public website, add the actual operator and hosting details.
