//! The version as people see it: `X.Y.Z-BUILD`, for example `0.10.0-106`.
//!
//! `Cargo.toml` holds it as `X.Y.Z+BUILD`, because SemVer reads a `-` as a pre-release
//! (`docs/development.md`, "Releasing").

const CARGO: &str = env!("CARGO_PKG_VERSION");
const SHOWN: [u8; CARGO.len()] = shown(CARGO);

/// Shown on the start page and by `GET /health`.
pub const VERSION: &str = match std::str::from_utf8(&SHOWN) {
    Ok(version) => version,
    Err(_) => panic!("the version is not UTF-8"),
};

const fn shown<const N: usize>(cargo: &str) -> [u8; N] {
    let bytes = cargo.as_bytes();
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = if bytes[i] == b'+' { b'-' } else { bytes[i] };
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_number_is_shown_after_a_hyphen() {
        assert_eq!(&shown::<10>("0.10.0+106"), b"0.10.0-106");
        assert_eq!(&shown::<5>("0.9.0"), b"0.9.0");
        assert_eq!(VERSION, CARGO.replace('+', "-"));
    }
}
