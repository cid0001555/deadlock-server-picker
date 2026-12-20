use crate::models::Region;

const NA_EAST_CENTRAL: &[&str] = &[
    "iad", "atl", "ord", "dfw", "jfk", "ewr", "yyz", "ymq", "mia", "mco", "bos", "msp", "stl",
    "den", "iah", "clt", "bna", "dtw", "phl", "bwi", "pit", "rdu", "okc",
];

const NA_WEST: &[&str] = &[
    "sea", "eat", "lax", "sjc", "sfo", "phx", "slc", "yvr", "las", "san",
];

const SOUTH_AMERICA: &[&str] = &["gru", "eze", "scl", "lim", "bog", "gig", "for", "mvd"];

const EUROPE: &[&str] = &[
    "ams", "fra", "dfra", "fsn", "lhr", "dlhr", "mad", "par", "sto", "sto2", "dsto", "hel", "dhel",
    "vie", "dvie", "waw", "lux", "mil", "zrh", "prg", "bud", "otp", "sof", "ath", "lis", "dub",
    "osl", "cph", "bru", "ist", "mow", "led",
];

const ASIA: &[&str] = &[
    "bom", "bom2", "maa", "maa2", "del", "hkg", "seo", "sgp", "tyo", "tyo1", "tyo2", "osa", "tpe",
    "mnl", "bkk", "cgk", "kul", "sgn", "han", "ctu", "ctum", "ctut", "ctuu", "pek", "pekm", "pekt",
    "peku", "pvg", "pvgm", "pvgt", "pvgu", "tgd", "tgdm", "tgdt", "tgdu", "can", "sha", "tsn",
    "wuh", "pwg", "pwj", "pwu", "pww", "pwz", "canm", "cant", "canu", "shat", "sham", "shau",
    "tsnm", "tsnt", "tsnu",
];

const OCEANIA: &[&str] = &["syd", "gum", "mel", "akl", "per", "bne"];

const MIDDLE_EAST: &[&str] = &["dxb", "dfjr", "ruh", "bah", "doh", "tlv", "kwi", "mct"];

const AFRICA: &[&str] = &["jnb", "cpt", "cai", "los", "nbo", "cas"];

/// Classifies a Valve SDR PoP into a geographic region.
///
/// Uses an explicit PoP-code lookup table first because Valve's `geo` entries
/// occasionally swap `[lon, lat]` or invert signs (e.g. `dfra`, `dlhr`, `dvie`, `mad`).
/// Falls back to `geo` coordinates only for unknown future PoPs.
pub fn classify_pop(code: &str, geo: Option<[f64; 2]>) -> Region {
    let lc = code.trim().to_ascii_lowercase();
    let s = lc.as_str();

    if NA_EAST_CENTRAL.contains(&s) || NA_WEST.contains(&s) {
        return Region::NorthAmerica;
    }
    if SOUTH_AMERICA.contains(&s) {
        return Region::SouthAmerica;
    }
    if EUROPE.contains(&s) {
        return Region::Europe;
    }
    if ASIA.contains(&s) {
        return Region::Asia;
    }
    if OCEANIA.contains(&s) {
        return Region::Oceania;
    }
    if MIDDLE_EAST.contains(&s) {
        return Region::MiddleEast;
    }
    if AFRICA.contains(&s) {
        return Region::Africa;
    }

    if let Some(coords) = geo {
        return classify_by_geo(coords);
    }

    Region::Europe
}

/// Returns `true` if the PoP code is a North America East or Central server.
pub fn is_na_east_central(code: &str) -> bool {
    let lc = code.trim().to_ascii_lowercase();
    NA_EAST_CENTRAL.contains(&lc.as_str())
}

/// Coordinate fallback for unknown future PoPs assuming Valve's standard `[lon, lat]` order.
pub fn classify_by_geo(geo: [f64; 2]) -> Region {
    let lon = geo[0];
    let lat = geo[1];

    // Americas
    if (-170.0..=-30.0).contains(&lon) {
        if lat >= 12.0 {
            return Region::NorthAmerica;
        }
        return Region::SouthAmerica;
    }

    // Oceania (Australia, NZ, Guam/Pacific islands)
    if (110.0..=180.0).contains(&lon) && lat < 20.0 && (lat < -5.0 || lon >= 140.0) {
        return Region::Oceania;
    }

    // Middle East
    if (34.0..=62.0).contains(&lon) && (12.0..=36.0).contains(&lat) {
        return Region::MiddleEast;
    }

    // Africa
    if (-25.0..=55.0).contains(&lon) && (-40.0..=36.0).contains(&lat) {
        return Region::Africa;
    }

    // Europe
    if (-25.0..=45.0).contains(&lon) && (35.0..=75.0).contains(&lat) {
        return Region::Europe;
    }

    // Asia (default for eastern hemisphere)
    if lon > 45.0 && lat >= -10.0 {
        return Region::Asia;
    }

    Region::Europe
}
