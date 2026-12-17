//! Test helper for `scripts/desktop-shots.sh`: reads the QR code in a page
//! dump of the desktop app (the SVG it shows) and writes what it encodes (a
//! pairing code) into a new file, readable only by its owner. Prints only
//! whether it decoded, never the content.
//!
//! `qr_dump_text <dump.html> <out-file>`

use anyhow::{Context, bail};
use zeroize::Zeroizing;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let (dump, expected) = (args.next().context("no dump")?, args.next().context("no out file")?);
    let html = Zeroizing::new(std::fs::read_to_string(dump)?);
    let svg = html
        .split("aria-label=\"QR code\"")
        .next()
        .and_then(|before| before.rsplit("<svg").next())
        .context("no QR code in the dump")?;
    let size: usize = svg
        .split("viewBox=\"0 0 ")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .context("no viewBox")?
        .parse()?;
    let rest = html.split("aria-label=\"QR code\"").nth(1).context("no QR code")?;
    let path = rest
        .split(" d=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .context("no path")?;
    let mut grid = vec![vec![false; size]; size];
    for run in path.split('M').filter(|r| !r.is_empty()) {
        let (xy, rest) = run.split_once('h').context("bad run")?;
        let (x, y) = xy.split_once(' ').context("bad run")?;
        let (x, y): (usize, usize) = (x.parse()?, y.parse()?);
        let w: usize = rest.split('v').next().context("bad run")?.parse()?;
        (x..x + w).for_each(|x| grid[y][x] = true);
    }
    const PX: usize = 4;
    let mut img =
        rqrr::PreparedImage::prepare_from_greyscale(
            size * PX,
            size * PX,
            |x, y| {
                if grid[y / PX][x / PX] { 0 } else { 255 }
            },
        );
    let grids = img.detect_grids();
    if grids.len() != 1 {
        bail!("expected one QR code, found {}", grids.len());
    }
    let (_, content) = grids[0].decode().context("the QR code does not decode")?;
    let content = Zeroizing::new(content);
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(expected)?.write_all(content.trim().as_bytes())?;
    println!("QR code decoded ({size} modules)");
    Ok(())
}
