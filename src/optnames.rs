//! Option names of strategies, in one place.
//!
//! Strategies, user files and the built-in engine all use NetFreedom's own names (`--nf-desync`,
//! `--nf-hostlist`, `--nf-filter-tcp`, `--nf-new`, ...). The only program that speaks other names is
//! the external `nfqws` of the Linux build, so the names are translated right before it is started
//! (`nftrules::split_args`, the one caller) and nowhere else.

/// Prefix of a NetFreedom option and the prefix of the same option for nfqws.
const PREFIXES: [(&str, &str); 4] = [
    ("--nf-desync", "--dpi-desync"),
    ("--nf-hostlist", "--hostlist"),
    ("--nf-ipset", "--ipset"),
    ("--nf-filter-", "--filter-"),
];

/// Options without a family: matched whole (`--nf-new`) or with a value (`--nf-ip-id=zero`).
const WHOLE: [(&str, &str); 2] = [("--nf-new", "--new"), ("--nf-ip-id", "--ip-id")];

/// The nfqws spelling of one strategy argument, `None` when nfqws has no such option (NetFreedom's
/// own `--nf-mask`, `--nf-quic`, ... belong to the built-in engine).
pub fn to_nfqws(arg: &str) -> Option<String> {
    for (ours, theirs) in PREFIXES {
        if let Some(rest) = arg.strip_prefix(ours) {
            return Some(format!("{theirs}{rest}"));
        }
    }
    for (ours, theirs) in WHOLE {
        if let Some(rest) = arg.strip_prefix(ours) {
            if rest.is_empty() || rest.starts_with('=') {
                return Some(format!("{theirs}{rest}"));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_family_is_translated_and_the_engines_own_options_are_not() {
        for (a, b) in [
            ("--nf-desync=fake", "--dpi-desync=fake"),
            ("--nf-desync-split-pos=1,midsld-1", "--dpi-desync-split-pos=1,midsld-1"),
            ("--nf-desync-fwmark=0x1", "--dpi-desync-fwmark=0x1"),
            ("--nf-hostlist=lists/a.txt", "--hostlist=lists/a.txt"),
            ("--nf-hostlist-domains=googlevideo.com", "--hostlist-domains=googlevideo.com"),
            ("--nf-hostlist-exclude=x", "--hostlist-exclude=x"),
            ("--nf-ipset=x", "--ipset=x"),
            ("--nf-ipset-exclude=x", "--ipset-exclude=x"),
            ("--nf-filter-tcp=443", "--filter-tcp=443"),
            ("--nf-filter-udp=443", "--filter-udp=443"),
            ("--nf-filter-l7=tls", "--filter-l7=tls"),
            ("--nf-new", "--new"),
            ("--nf-ip-id=zero", "--ip-id=zero"),
        ] {
            assert_eq!(to_nfqws(a).as_deref(), Some(b), "{a}");
        }
        for own in ["--nf-mask=chrome", "--nf-quic=drop", "--nf-newer", "--nf-ip-idle", "--qnum=200", "--filter-tcp=443"] {
            assert_eq!(to_nfqws(own), None, "{own}");
        }
    }
}
