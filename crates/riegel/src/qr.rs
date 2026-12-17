//! `riegel sync pair --qr` and `riegel sync recovery-kit`: a pairing code or
//! recovery kit as a QR code (and the kit as text), drawn on the terminal's
//! alternate screen so it never stays in the scrollback.

use std::io::{IsTerminal, Write};

use anyhow::{Result, bail};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::style::{Color, Print, ResetColor, SetBackgroundColor, SetForegroundColor};
use crossterm::{cursor, execute, queue, terminal};
use riegel_platform::qr::Matrix;

/// Light modules around the code. Phones read 2 fine; the colours below
/// make it light regardless of the terminal theme.
const QUIET: usize = 2;
/// Pure black and white from the 256-colour palette, which themes don't remap.
const DARK: Color = Color::AnsiValue(16);
const LIGHT: Color = Color::AnsiValue(231);

/// Refuses unless stdout is a terminal: the code must never end up in a
/// file or a pipe.
pub fn require_terminal() -> Result<()> {
    if !std::io::stdout().is_terminal() {
        bail!("this draws the code on the terminal, but stdout is not a terminal (see --help for the text form)");
    }
    Ok(())
}

/// Shows `text` as a QR code until a key is pressed (`Ok(false)`) or `done`
/// returns true (`Ok(true)`), polled every two seconds; then restores the screen.
pub fn show_until(text: &str, done: &mut dyn FnMut() -> Result<bool>) -> Result<bool> {
    require_terminal()?;
    let lines = render(&Matrix::new(text)?);
    let mut out = std::io::stdout();
    let _screen = AltScreen::enter(&mut out)?;
    loop {
        draw(&mut out, &lines, PAIR_HINT)?;
        if event::poll(std::time::Duration::from_secs(2))? {
            if let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                return Ok(false);
            }
            continue; // a resize redraws
        }
        if done()? {
            return Ok(true);
        }
    }
}

/// The recovery kit: first as text (to write down or copy), a terminal
/// page at a time, then as a QR code; a key press goes on, the last closes.
pub fn show_kit(kit: &str) -> Result<()> {
    require_terminal()?;
    // The text is the kit; the QR code only an extra (a long kit may not fit one).
    let qr = Matrix::new(kit).ok().map(|m| render(&m));
    let mut paragraphs = vec![
        "Recovery kit. It opens the whole vault (with the bucket's access key): keep it as safe as the vault.",
        "",
        kit,
    ];
    if qr.is_none() {
        paragraphs.extend(["", "(Too long for a QR code: keep this text.)"]);
    }
    let mut out = std::io::stdout();
    let _screen = AltScreen::enter(&mut out)?;
    // The first line on screen and the width it was measured at; the last
    // page goes on only once all was shown.
    let (mut offset, mut measured) = (0, 0);
    loop {
        let (cols, rows) = terminal::size()?;
        let width = (cols as usize).clamp(1, 100);
        if width != measured {
            // Lines move with the width: start over rather than skip any
            // (also when the resize event has not been read yet).
            (offset, measured) = (0, width);
        }
        let lines: Vec<String> = paragraphs.iter().flat_map(|p| wrap(p, width)).collect();
        let (start, end) = page(lines.len(), offset, rows);
        let last = end == lines.len();
        let hint = match (last, &qr) {
            (false, _) => format!("Lines {}–{end} of {}. Press any key for more.", start + 1, lines.len()),
            (true, Some(_)) => "Press any key for the QR code.".into(),
            (true, None) => KIT_HINT.into(),
        };
        draw_text(&mut out, &lines[start..end], &hint, cols)?;
        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if last {
                    break;
                }
                offset = end;
            }
            Event::Resize(..) => offset = 0,
            _ => {}
        }
    }
    if let Some(code) = qr {
        loop {
            draw(&mut out, &code, KIT_HINT)?;
            if let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                break;
            }
        }
    }
    Ok(())
}

/// The lines `start..end` to show from `offset` on a terminal of `rows`:
/// always within the `count` lines there are, whatever `offset` is.
fn page(count: usize, offset: usize, rows: u16) -> (usize, usize) {
    let start = offset.min(count);
    (start, (start + (rows as usize).saturating_sub(2).max(1)).min(count))
}

/// `text` in lines of at most `width` characters, broken at spaces where
/// there are any (the kit has none and is cut anywhere).
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line: Vec<char> = Vec::new();
    for word in text.split(' ') {
        let mut word: Vec<char> = word.chars().collect();
        if !line.is_empty() && line.len() + 1 + word.len() > width {
            lines.push(line.drain(..).collect());
        }
        if !line.is_empty() {
            line.push(' ');
        }
        while line.len() + word.len() > width {
            let take = width - line.len();
            line.extend(word.drain(..take));
            lines.push(line.drain(..).collect());
        }
        line.append(&mut word);
    }
    lines.push(line.into_iter().collect());
    lines
}

fn draw_text(out: &mut impl Write, lines: &[String], hint: &str, cols: u16) -> Result<()> {
    queue!(out, ResetColor, terminal::Clear(terminal::ClearType::All))?;
    for (i, line) in lines.iter().enumerate() {
        queue!(out, cursor::MoveTo(0, i as u16), Print(line))?;
    }
    let hint: String = hint.chars().take(cols as usize).collect();
    queue!(out, cursor::MoveTo(0, lines.len() as u16 + 1), Print(hint))?;
    out.flush()?;
    Ok(())
}

/// The code as text rows of half blocks: each row covers two module rows,
/// `▀` is dark on top, `▄` dark below, `█` both, space neither.
fn render(code: &Matrix) -> Vec<String> {
    let size = code.width() + 2 * QUIET;
    let dark = |x: usize, y: usize| x >= QUIET && y >= QUIET && code.is_dark(x - QUIET, y - QUIET);
    (0..size.div_ceil(2))
        .map(|row| {
            (0..size)
                .map(|x| match (dark(x, 2 * row), dark(x, 2 * row + 1)) {
                    (false, false) => ' ',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (true, true) => '█',
                })
                .collect()
        })
        .collect()
}

const PAIR_HINT: &str = "Scan it on the new device (or paste the text form). Waiting for its request… any key cancels.";
const KIT_HINT: &str = "Press any key to close. The kit is not shown again.";

fn draw(out: &mut impl Write, lines: &[String], hint: &str) -> Result<()> {
    let (cols, rows) = terminal::size()?;
    let width = lines.first().map_or(0, |l| l.chars().count());
    queue!(
        out,
        ResetColor,
        terminal::Clear(terminal::ClearType::All),
        cursor::MoveTo(0, 0)
    )?;
    if width > cols as usize || lines.len() + 2 > rows as usize {
        queue!(
            out,
            Print(format!(
                "The terminal is too small for the QR code: it needs {width}×{} characters, this one has {cols}×{rows}.",
                lines.len() + 2
            )),
            cursor::MoveTo(0, 1),
            Print("Enlarge the window or make the font smaller. Press any key to cancel.")
        )?;
    } else {
        for (i, line) in lines.iter().enumerate() {
            queue!(
                out,
                cursor::MoveTo(0, i as u16),
                SetForegroundColor(DARK),
                SetBackgroundColor(LIGHT),
                Print(line),
                ResetColor
            )?;
        }
        queue!(out, cursor::MoveTo(0, lines.len() as u16 + 1), Print(hint))?;
    }
    out.flush()?;
    Ok(())
}

/// Alternate screen, raw mode (so Ctrl-C is just a key), hidden cursor;
/// all undone on drop, also on an error.
struct AltScreen;

impl AltScreen {
    fn enter(out: &mut impl Write) -> Result<Self> {
        execute!(out, terminal::EnterAlternateScreen, cursor::Hide)?;
        let screen = Self;
        terminal::enable_raw_mode()?;
        Ok(screen)
    }
}

impl Drop for AltScreen {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            std::io::stdout(),
            ResetColor,
            cursor::Show,
            terminal::LeaveAlternateScreen
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use riegel_core::SyncConfig;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    /// Decodes what [`render`] drew, from the characters alone.
    fn decode(lines: &[String]) -> String {
        const PX: usize = 4;
        let grid: Vec<Vec<bool>> = lines
            .iter()
            .flat_map(|line| {
                let (top, bottom): (Vec<bool>, Vec<bool>) = line
                    .chars()
                    .map(|c| match c {
                        ' ' => (false, false),
                        '▀' => (true, false),
                        '▄' => (false, true),
                        '█' => (true, true),
                        other => panic!("unexpected {other:?}"),
                    })
                    .unzip();
                [top, bottom]
            })
            .collect();
        // Exactly what is drawn: around it is the terminal's own (maybe dark) background.
        let pad = 0;
        let (w, h) = (grid[0].len() + 2 * pad, grid.len() + 2 * pad);
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(w * PX, h * PX, |x, y| {
            let (mx, my) = ((x / PX).wrapping_sub(pad), (y / PX).wrapping_sub(pad));
            let dark = grid.get(my).and_then(|r| r.get(mx)).copied().unwrap_or(false);
            if dark { 0 } else { 255 }
        });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "one QR code expected");
        grids[0].decode().expect("decodes").1
    }

    fn offer(endpoint: &str, bucket: &str, prefix: &str, key_id: &str) -> Zeroizing<String> {
        riegel_core::pairing::Offer {
            id: Uuid::new_v4(),
            secret: Zeroizing::new([0xA5; 32]),
            vault_id: uuid::Uuid::new_v4(),
            epoch: u64::MAX,
            key_hash: [0xC3; 32],
            signed_at: 1_800_000_000,
            expires_in: riegel_core::pairing::OFFER_TTL_SECS,
            endpoint: endpoint.into(),
            region: "ap-southeast-2".into(),
            bucket: bucket.into(),
            prefix: prefix.into(),
            access_key_id: key_id.into(),
            put_signature: [0x5A; 32],
            get_signature: [0x3C; 32],
        }
        .encode()
        .unwrap()
    }

    fn kit(endpoint: &str, bucket: &str, prefix: &str, key_id: &str, secret: &str) -> Zeroizing<String> {
        riegel_core::pairing::RecoveryKit {
            vault_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            alg: riegel_core::kem::Alg::MlKem768P256,
            secret: riegel_core::kem::generate().0,
            sync: SyncConfig {
                endpoint: endpoint.into(),
                region: "ap-southeast-2".into(),
                bucket: bucket.into(),
                prefix: prefix.into(),
                access_key_id: key_id.into(),
                secret_access_key: secret.into(),
            },
            vault_name: Some("Family & Business Shared Vault (2026)".into()),
        }
        .encode()
        .unwrap()
    }

    fn report(what: &str, s: &str) -> (usize, usize) {
        let code = Matrix::new(s).unwrap();
        let lines = render(&code);
        assert_eq!(decode(&lines), *s);
        let size = (lines[0].chars().count(), lines.len());
        eprintln!(
            "{what}: {} characters -> {} modules, {}x{} terminal cells",
            s.len(),
            code.width(),
            size.0,
            size.1
        );
        size
    }

    #[test]
    fn typical_offer_decodes_and_fits_a_terminal() {
        let s = offer(
            "https://s3.eu-central-1.amazonaws.com",
            "my-bucket",
            "riegel/",
            "AKIAIOSFODNN7EXAMPLE",
        );
        let (w, h) = report("typical offer", &s);
        assert!(w <= 80 && h + 2 <= 40, "{w}x{h}");
    }

    #[test]
    fn worst_case_offer_and_kit_still_decode() {
        // Long values everywhere: a custom endpoint with port, a 63-character
        // bucket, a deep prefix, long R2/B2-style credentials.
        let endpoint =
            "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.example-storage-provider.com:8443";
        let bucket = "a-very-long-bucket-name-that-uses-all-sixty-three-characters-xx";
        let prefix = "devices/shared/password-manager/riegel/vaults/production/2026/";
        let key_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let (w, h) = report("worst-case offer", &offer(endpoint, bucket, prefix, key_id));
        assert!(w <= 100 && h + 2 <= 50, "{w}x{h}");
        report(
            "worst-case recovery kit",
            &kit(endpoint, bucket, prefix, key_id, &"0123456789abcdef".repeat(8)),
        );
    }

    /// Every character of the kit comes back from the wrapped lines, none
    /// longer than the width, words kept whole where they fit.
    #[test]
    fn wrapped_text_keeps_everything_within_the_width() {
        let kit = "riegel-recovery-1.".to_string() + &"Ab3".repeat(200);
        for width in [1, 7, 40, 100] {
            let lines = wrap(&kit, width);
            assert!(lines.iter().all(|l| l.chars().count() <= width));
            assert_eq!(lines.concat(), kit);
        }
        assert_eq!(wrap("keep it as safe", 8), ["keep it", "as safe"]);
        assert_eq!(wrap("", 10), [""]);
    }

    /// A page never reaches past the lines there are, also when they got
    /// fewer than the offset (a wider terminal) or the terminal is tiny.
    #[test]
    fn a_page_stays_within_the_lines() {
        assert_eq!(page(18, 0, 8), (0, 6));
        assert_eq!(page(18, 12, 8), (12, 18));
        for count in (0..=18).rev() {
            for rows in [0, 1, 2, 3, 8, 60] {
                let (start, end) = page(count, 12, rows);
                assert!(start <= end && end <= count, "{count} lines, {rows} rows");
            }
        }
        assert_eq!(page(5, 12, 8), (5, 5));
    }

    #[test]
    fn refuses_without_a_terminal() {
        // `cargo test` captures stdout; when it is not a terminal nothing is drawn.
        if !std::io::stdout().is_terminal() {
            assert!(require_terminal().is_err());
            assert!(show_until("riegel-pair-1.x", &mut || Ok(true)).is_err());
            assert!(show_kit("riegel-recovery-1.x").is_err());
        }
    }
}
