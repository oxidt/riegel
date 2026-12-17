//! The pairing code as a QR code: the module matrix, shared by
//! `riegel sync pair --qr` (drawn in the terminal) and the desktop app
//! (drawn as SVG).

use anyhow::{Context, Result};
use qrcode::{EcLevel, QrCode};
use zeroize::{Zeroize, Zeroizing};

/// The modules of a QR code, without a quiet zone. Wiped on drop: it is
/// the join string in another form.
pub struct Matrix {
    width: usize,
    /// 1 = dark, row by row.
    dark: Vec<u8>,
}

impl Matrix {
    /// Error correction L: the smallest code, fine for a screen.
    pub fn new(text: &str) -> Result<Self> {
        let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::L)
            .context("the join string is too long for a QR code")?;
        let dark = code
            .to_colors()
            .into_iter()
            .map(|c| u8::from(c == qrcode::Color::Dark))
            .collect();
        Ok(Self {
            width: code.width(),
            dark,
        })
    }

    pub fn width(&self) -> usize {
        self.width
    }

    /// Outside the code (the quiet zone) is light.
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.width && y < self.width && self.dark[y * self.width + x] == 1
    }

    /// Black modules on a white square with `quiet` light modules around,
    /// one SVG unit per module (scale it with CSS), whatever the theme.
    pub fn to_svg(&self, quiet: usize) -> Zeroizing<String> {
        use std::fmt::Write;
        let size = self.width + 2 * quiet;
        // Sized for the worst case up front: no reallocation leaves an
        // unwiped copy behind (at most one run per two modules, < 24 bytes each).
        let mut svg = Zeroizing::new(String::with_capacity(256 + self.width * self.width * 12));
        let _ = write!(
            svg,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="{size}" height="{size}" fill="#fff"/><path fill="#000" d=""##
        );
        for y in 0..self.width {
            let mut x = 0;
            while x < self.width {
                if !self.is_dark(x, y) {
                    x += 1;
                    continue;
                }
                let start = x;
                while self.is_dark(x, y) {
                    x += 1;
                }
                // Each run of dark modules is one rectangle, one module high.
                let _ = write!(svg, "M{} {}h{}v1h-{}z", start + quiet, y + quiet, x - start, x - start);
            }
        }
        svg.push_str(r#""/></svg>"#);
        svg
    }
}

impl Drop for Matrix {
    fn drop(&mut self) {
        self.dark.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes a light/dark grid with a QR reader.
    pub(crate) fn decode(width: usize, dark: impl Fn(usize, usize) -> bool) -> String {
        const PX: usize = 4;
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(width * PX, width * PX, |x, y| {
            if dark(x / PX, y / PX) { 0 } else { 255 }
        });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "one QR code expected");
        grids[0].decode().expect("decodes").1
    }

    /// The modules the SVG path draws, read back from its `M x y h w` runs.
    fn svg_grid(svg: &str) -> (usize, Vec<Vec<bool>>) {
        let size: usize = svg
            .split("viewBox=\"0 0 ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let mut grid = vec![vec![false; size]; size];
        let path = svg.split(" d=\"").nth(1).unwrap().split('"').next().unwrap();
        for run in path.split('M').filter(|r| !r.is_empty()) {
            let (xy, rest) = run.split_once('h').unwrap();
            let (x, y) = xy.split_once(' ').unwrap();
            let (x, y): (usize, usize) = (x.parse().unwrap(), y.parse().unwrap());
            let w: usize = rest.split('v').next().unwrap().parse().unwrap();
            (x..x + w).for_each(|x| grid[y][x] = true);
        }
        (size, grid)
    }

    /// A pairing offer with the given settings (no S3 secret in it).
    pub(crate) fn offer(endpoint: &str, bucket: &str, prefix: &str, key_id: &str) -> Zeroizing<String> {
        riegel_core::pairing::Offer {
            id: uuid::Uuid::new_v4(),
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

    /// A recovery kit (with the S3 secret: it must recover offline).
    pub(crate) fn kit(endpoint: &str, bucket: &str, prefix: &str, key_id: &str, secret: &str) -> Zeroizing<String> {
        riegel_core::pairing::RecoveryKit {
            vault_id: uuid::Uuid::new_v4(),
            device_id: uuid::Uuid::new_v4(),
            alg: riegel_core::kem::Alg::MlKem768P256,
            secret: riegel_core::kem::generate().0,
            sync: riegel_core::SyncConfig {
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

    const LONG_ENDPOINT: &str =
        "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.example-storage-provider.com:8443";
    const LONG_BUCKET: &str = "a-very-long-bucket-name-that-uses-all-sixty-three-characters-xx";
    const LONG_PREFIX: &str = "devices/shared/password-manager/riegel/vaults/production/2026/";
    const LONG_KEY_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn matrix_and_svg_decode_to_offers_and_kits() {
        for s in [
            offer(
                "https://s3.eu-central-1.amazonaws.com",
                "my-bucket",
                "riegel/",
                "AKIAIOSFODNN7EXAMPLE",
            ),
            // Worst case: long endpoint, bucket, prefix and key id.
            offer(LONG_ENDPOINT, LONG_BUCKET, LONG_PREFIX, LONG_KEY_ID),
            kit(
                LONG_ENDPOINT,
                LONG_BUCKET,
                LONG_PREFIX,
                LONG_KEY_ID,
                &"0123456789abcdef".repeat(8),
            ),
        ] {
            let m = Matrix::new(&s).unwrap();
            let q = 4;
            let decoded = decode(m.width() + 2 * q, |x, y| x >= q && y >= q && m.is_dark(x - q, y - q));
            assert_eq!(decoded, *s);
            let svg = m.to_svg(q);
            assert!(svg.contains(r##"fill="#fff""##) && svg.contains(r##"fill="#000""##));
            let (size, grid) = svg_grid(&svg);
            assert_eq!(size, m.width() + 2 * q);
            assert_eq!(decode(size, |x, y| grid[y][x]), *s);
        }
    }
}
