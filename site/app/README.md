# Riegel

Website, Markdown docs and blog on [Topcoat](https://github.com/tokio-rs/topcoat) 0.12.1. No database and no WASM client.

## Run

Needs the workspace Rust toolchain (1.99) and the Topcoat CLI:

```sh
cargo install topcoat-cli --version 0.12.1 --locked
just serve        # http://localhost:8082
just check
```

Deploy `target/release/riegel-site` with `target/release/assets/` next to it (see `Dockerfile`; build from the product root). Set `SITE_URL`; listening uses `HOST`/`PORT`.

## Layout

| File | Role |
| --- | --- |
| `core/` | Domain crate imported as `app_core`: `site.toml` parsing and validation. No rendering. |
| `src/content.rs` | Markdown + frontmatter, syntect highlighting, `<Note>`/`<Tabs>` → HTML, publication filter, search. No framework code. |
| `src/app.rs` | Router, `shell` (head/header/footer), 404 layout, search shard, home page |
| `src/app/{docs,blog}.rs` | Docs and changelog pages, with individual articles in `docs/doc.rs` and `blog/post.rs` |
| `src/feeds.rs` | RSS, sitemap, robots.txt, llms.txt, /health |

## Known limits

MDX is limited to `<Note>` and `<Tabs>` (tabs render as `<details>`); syntect's default grammars lack TOML; search sends one request per keystroke (no debounce); search covers title, description and body text without ranking.

## Topcoat notes

- Use `module_param!` for dynamic module segments; keep `path_param!` for captures declared explicitly in a handler path.
- Internal page links use `link_attrs` with hover/focus/touch prefetching. Page rendering must remain free of mutations. Feeds, hash links and configurable CTAs use ordinary anchors.
- Use `topcoat fmt --rustfmt src` to format and `topcoat fmt --check --rustfmt src` to check. Read the docs shipped with Topcoat.
- **Handler functions become unit structs.** A local named like a handler (`let index = …` next to `fn index`) fails to compile.
- **Topcoat requires Rust 1.99**; `topcoat-cli` refuses to install on 1.98.
- **Assets panic if the bundle is missing**, so HTML routes can't be tested in `cargo test` without bundling for the test binary. Tests here cover content and machine routes; HTML routes were smoke-tested against a running server.
