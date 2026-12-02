use url::Url;

const COUNTRY_TLD: &[&str] = &[
    "ac", "ad", "ae", "af", "ag", "ai", "al", "am", "an", "ao", "aq", "ar", "as", "at", "au",
    "aw", "az", "ba", "bb", "bd", "be", "bf", "bg", "bh", "bi", "bj", "bm", "bn", "bo", "br",
    "bs", "bt", "bv", "bw", "by", "bz", "ca", "cc", "cd", "cf", "cg", "ch", "ci", "ck", "cl",
    "cm", "cn", "co", "cr", "cs", "cu", "cv", "cx", "cy", "cz", "de", "dj", "dk", "dm", "do",
    "dz", "ec", "ee", "eg", "eh", "er", "es", "et", "fi", "fj", "fk", "fm", "fo", "fr", "ga",
    "gb", "gd", "ge", "gf", "gh", "gi", "gl", "gm", "gn", "gp", "gq", "gr", "gs", "gt", "gu",
    "gw", "gy", "hk", "hm", "hn", "hr", "ht", "hu", "id", "ie", "il", "in", "io", "iq", "ir",
    "is", "it", "jm", "jo", "jp", "ke", "kg", "kh", "ki", "km", "kn", "kp", "kr", "kw", "ky",
    "kz", "la", "lb", "lc", "li", "lk", "lr", "ls", "lt", "lu", "lv", "ly", "ma", "mc", "md",
    "mg", "mh", "mk", "ml", "mm", "mn", "mo", "mp", "mq", "mr", "ms", "mt", "mu", "mv", "mw",
    "mx", "my", "mz", "na", "nc", "ne", "nf", "ng", "ni", "nl", "no", "np", "nr", "nu", "nz",
    "om", "pa", "pe", "pf", "pg", "ph", "pk", "pl", "pm", "pn", "pr", "pt", "pw", "py", "qa",
    "re", "ro", "ru", "rw", "sa", "sb", "sc", "sd", "se", "sg", "sh", "si", "sj", "sk", "sl",
    "sm", "sn", "so", "sr", "st", "sv", "sy", "sz", "tc", "td", "tf", "tg", "th", "tj", "tk",
    "tm", "tn", "to", "tp", "tr", "tt", "tv", "tw", "tz", "ua", "ug", "uk", "um", "us", "uy",
    "uz", "va", "vc", "ve", "vg", "vi", "vn", "vu", "wf", "ws", "ye", "yt", "yu", "za", "zm",
    "zr", "zw",
];

const COMMON_TLD: &[&str] = &[
    "com", "org", "net", "int", "edu", "gov", "mil", "arpa", "biz", "info", "name", "pro", "aero",
    "coop", "museum",
];

const ZONE_TLD: &[&str] = &["asia", "cat", "jobs", "mobi", "tel", "travel"];

pub fn validate_http_url(raw: &str) -> Result<Url, String> {
    if raw.trim().is_empty() {
        return Err("url is null or empty".to_string());
    }
    let parsed = Url::parse(raw).map_err(|e| format!("invalid url: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("unsupported protocol".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("missing host".to_string());
    }
    Ok(parsed)
}

pub fn get_tld(url: &Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    let units: Vec<&str> = host.split('.').collect();
    if units.len() < 2 {
        return None;
    }
    let last = units[units.len() - 1];
    let second_last = units[units.len() - 2];

    if COMMON_TLD.contains(&last) {
        return Some(format!("{second_last}.{last}"));
    }
    if COUNTRY_TLD.contains(&last) || ZONE_TLD.contains(&last) {
        if COMMON_TLD.contains(&second_last) {
            if units.len() < 3 {
                return None;
            }
            let third_last = units[units.len() - 3];
            return Some(format!("{third_last}.{second_last}.{last}"));
        }
        return Some(format!("{second_last}.{last}"));
    }
    None
}

pub fn compare_tld(url1: &Url, url2: &Url) -> bool {
    match (get_tld(url1), get_tld(url2)) {
        (Some(t1), Some(t2)) => t1 == t2,
        _ => false,
    }
}

pub fn append_state_query(raw_url: &str, state: &str) -> Result<String, String> {
    let mut parsed = validate_http_url(raw_url)?;
    if !state.is_empty() {
        parsed.query_pairs_mut().append_pair("state", state);
    }
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_tld_reference_cases() {
        let u1 = validate_http_url("http://baidu.com").unwrap();
        let u2 = validate_http_url("http://www.baidu.com").unwrap();
        assert!(compare_tld(&u1, &u2));

        let cn1 = validate_http_url("http://www.aaa.bbb.org.cn").unwrap();
        let cn2 = validate_http_url("http://www.bbb.org.cn").unwrap();
        let cn3 = validate_http_url("http://aabb.org.cn").unwrap();
        assert!(compare_tld(&cn1, &cn2));
        assert!(!compare_tld(&cn1, &cn3));
    }

    #[test]
    fn test_rejects_non_http_and_unsupported_tld() {
        assert!(validate_http_url("file:///etc/passwd").is_err());
        assert!(validate_http_url("javascript:alert(1)").is_err());
        let host = validate_http_url("https://auth.example.com").unwrap();
        let bad_tld = validate_http_url("https://evil.xyz").unwrap();
        assert!(!compare_tld(&host, &bad_tld));
    }

    #[test]
    fn test_append_state_query() {
        let out = append_state_query("https://app.example.com/cb?from=h5", "RD123").unwrap();
        assert_eq!(out, "https://app.example.com/cb?from=h5&state=RD123");
    }
}
