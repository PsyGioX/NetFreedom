//! Country profiles (menu item C, `netfreedom country`).
//!
//! A profile only tunes what the program does by itself: the ORDER in which auto mode tries
//! strategies, which strategies it skips, and whether it suggests encrypted DNS. It never claims
//! that a strategy works against a given censor: that is measured on the user's own link (`tune`,
//! `auto`). The notes about what each country does are taken from public reports and measurement
//! studies; part of them are single user reports and none was verified by this project.
//!
//! What a profile does NOT do: it does not change the domain lists (they are edited in
//! `list-general-user.txt`), and it cannot open what a country shuts off completely.

use crate::profiles;
use crate::ui::tr;

#[derive(Debug, Clone, Copy)]
pub struct Country {
    pub code: &'static str,
    pub ru: &'static str,
    pub en: &'static str,
    /// Strategies tried first by auto mode (known names; checked by a test).
    pub first: &'static [&'static str],
    /// The strategies named after Russian services are useful only where those services are not
    /// themselves blocked or suspicious.
    pub russian_decoys: bool,
    /// Plain DNS is reported to be tampered with: suggest encrypted DNS.
    pub dns_tampered: bool,
    pub note_ru: &'static str,
    pub note_en: &'static str,
}

/// Strategies whose fake ClientHello pretends to be a Russian service.
pub const RUSSIAN_DECOYS: [&str; 8] = ["hf-mail", "hf-vk", "hf-ok", "hf-r3", "disorder-ya", "hf-dzen", "hf-sber", "hf-gosuslugi"];

pub const DEFAULT: &str = "ru";

pub const COUNTRIES: [Country; 8] = [
    Country {
        code: "ru", ru: "Россия", en: "Russia", first: &[], russian_decoys: true, dns_tampered: true,
        note_ru: "ТСПУ: разбор SNI и QUIC, замедление, блокировки по IP. Здесь проект проверялся больше всего.",
        note_en: "TSPU: SNI and QUIC inspection, throttling, IP blocks. This is where the project was tested most.",
    },
    Country {
        code: "by", ru: "Беларусь", en: "Belarus", first: &[], russian_decoys: true, dns_tampered: true,
        note_ru: "По открытым данным, блокировки похожи на российские (DPI по SNI, блокировки по IP). Порядок стратегий как для России; проверьте `auto`.",
        note_en: "Reported to be similar to Russia (SNI DPI, IP blocks). The order is the same as for Russia; run `auto` to check.",
    },
    Country {
        code: "kz", ru: "Казахстан", en: "Kazakhstan", first: &["split", "disorder", "hostfake", "alt13"], russian_decoys: false, dns_tampered: true,
        note_ru: "Сообщают о блокировках по SNI и подмене DNS у части операторов. Сначала пробуются простые стратегии со сдвигом и разбиением.",
        note_en: "Reports mention SNI blocks and tampered DNS at some operators. Simple split/disorder strategies go first.",
    },
    Country {
        code: "tr", ru: "Турция", en: "Turkey", first: &["split", "disorder", "hostfake-tcp", "alt11", "hostfake"], russian_decoys: false, dns_tampered: true,
        note_ru: "Сообщают о подмене DNS и DPI у операторов, а также о блокировках по IP: смена DNS без шифрования помогает ненадолго. Включите шифрованный DNS (пункт D).",
        note_en: "Reports mention DNS tampering and ISP DPI as well as IP blocks: switching to plain DNS helps only briefly. Turn on encrypted DNS (item D).",
    },
    Country {
        code: "ir", ru: "Иран", en: "Iran", first: &["hostfake", "alt13", "mask", "hostfake-tcp"], russian_decoys: false, dns_tampered: true,
        note_ru: "По отчётам исследователей, DPI собирает TCP-поток целиком (простое дробление может не работать), есть подмена DNS, сброс соединений, блокировки по IP и отключения сети. WARP и многие VPN там часто закрыты. Сначала пробуются стратегии с фейками. Ждать многого не стоит.",
        note_en: "Researchers report DPI that reassembles the TCP stream (plain splitting may fail), DNS tampering, connection resets, IP blocks and shutdowns. WARP and many VPNs are often blocked there. Fake-based strategies go first. Do not expect much.",
    },
    Country {
        code: "cn", ru: "Китай", en: "China", first: &["alt13", "hostfake", "mask", "disorder"], russian_decoys: false, dns_tampered: true,
        note_ru: "Великий файрвол подменяет DNS, сбрасывает соединения по SNI и блокирует IP. Проект на него не рассчитан и не проверялся: стратегии здесь не обещают результат, а WARP обычно недоступен.",
        note_en: "The Great Firewall tampers with DNS, resets connections by SNI and blocks IPs. This project is not built or tested for it: strategies promise nothing here and WARP is usually unavailable.",
    },
    Country {
        code: "tm", ru: "Туркменистан", en: "Turkmenistan", first: &["alt13", "hostfake", "split"], russian_decoys: false, dns_tampered: true,
        note_ru: "Сильная фильтрация, закрыта большая часть зарубежных сервисов. Проект там не проверялся.",
        note_en: "Heavy filtering, most foreign services are closed. The project was not tested there.",
    },
    Country {
        code: "other", ru: "Другая страна", en: "Other country", first: &["split", "disorder", "hostfake", "alt13"], russian_decoys: false, dns_tampered: false,
        note_ru: "Общий порядок: простые стратегии, затем фейки. Свои заблокированные сайты добавьте в `list-general-user.txt`.",
        note_en: "General order: simple strategies, then fakes. Add your blocked sites to `list-general-user.txt`.",
    },
];

impl Country {
    pub fn name(&self) -> &'static str {
        tr(self.ru, self.en)
    }
    pub fn note(&self) -> &'static str {
        tr(self.note_ru, self.note_en)
    }
}

/// `ru`, `RU`, `Россия`... -> the profile; empty = Russia.
pub fn find(code: &str) -> Option<&'static Country> {
    let c = code.trim().to_lowercase();
    if c.is_empty() {
        return COUNTRIES.first();
    }
    COUNTRIES.iter().find(|k| k.code == c || k.en.to_lowercase() == c || k.ru.to_lowercase() == c)
}

pub fn current(saved: &str) -> &'static Country {
    find(saved).unwrap_or(&COUNTRIES[0])
}

/// The order in which auto mode tries bypass strategies: the saved one, the country's own first
/// choices, then the usual winners; Russian-service decoys are dropped where they do not belong.
pub fn bypass_order(country: &Country, saved: &str, max: usize) -> Vec<&'static str> {
    let usable = |n: &str| profiles::find(n).filter(|p| p.is_bypass()).map(|p| p.name).filter(|n| country.russian_decoys || !RUSSIAN_DECOYS.contains(n));
    let mut v: Vec<&'static str> = Vec::new();
    for n in std::iter::once(saved).chain(country.first.iter().copied()).chain(crate::tune::QUICK_BYPASS.iter().copied()) {
        if let Some(n) = usable(n) {
            if !v.contains(&n) {
                v.push(n);
            }
        }
    }
    v.truncate(max);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_named_strategy_exists_and_is_a_bypass_one() {
        for c in COUNTRIES {
            for n in c.first {
                assert!(profiles::find(n).is_some_and(|p| p.is_bypass()), "{}: unknown strategy {n}", c.code);
            }
        }
        for n in RUSSIAN_DECOYS {
            assert!(profiles::find(n).is_some(), "unknown decoy strategy {n}");
        }
    }

    #[test]
    fn codes_are_unique_and_findable() {
        let mut codes: Vec<_> = COUNTRIES.iter().map(|c| c.code).collect();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), COUNTRIES.len());
        assert_eq!(find("TR").unwrap().code, "tr");
        assert_eq!(find("Турция").unwrap().code, "tr");
        assert_eq!(find("").unwrap().code, DEFAULT);
        assert!(find("xx").is_none());
        assert_eq!(current("xx").code, DEFAULT, "an unknown saved value means the default");
    }

    #[test]
    fn russian_decoys_stay_in_russia_and_belarus_only() {
        for c in COUNTRIES {
            let v = bypass_order(&c, "", 99);
            let has = v.iter().any(|n| RUSSIAN_DECOYS.contains(n));
            assert_eq!(has, c.russian_decoys, "{}", c.code);
            assert!(!v.is_empty());
        }
    }

    #[test]
    fn country_choices_go_first_and_the_saved_strategy_before_them() {
        let tr_ = find("tr").unwrap();
        let v = bypass_order(tr_, "", 6);
        assert_eq!(v[0], "split");
        assert_eq!(bypass_order(tr_, "alt13", 6)[0], "alt13");
        assert_eq!(bypass_order(tr_, "hf-vk", 6).first().copied(), Some("split"), "a Russian decoy saved earlier is not used abroad");
        let ru = find("ru").unwrap();
        assert_eq!(bypass_order(ru, "", 3), crate::tune::QUICK_BYPASS[..3].to_vec(), "Russia keeps the old order");
    }
}
