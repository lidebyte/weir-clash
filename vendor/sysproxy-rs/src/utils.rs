use crate::{Error, Result};
use iptools::iprange::{IPv4, IpRange, IpVer};

/// Convert ipv4 cidr to wildcard
///
/// Example:
/// ```
/// use sysproxy::utils::ipv4_cidr_to_wildcard;
/// assert_eq!(ipv4_cidr_to_wildcard("127.0.0.1/8").unwrap(), vec!["127.*".to_string()]);
/// ```
const MAX_WILDCARD_ENTRIES: usize = 64;

#[inline]
pub fn ipv4_cidr_to_wildcard(cidr: &str) -> Result<Vec<String>> {
    if let Some((address, prefix)) = cidr.rsplit_once('/')
        && prefix.trim() == "32"
    {
        let ip = address
            .trim()
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| Error::ParseStr(cidr.into()))?;
        return Ok(vec![ip.to_string()]);
    }

    let ip = IpRange::<IPv4>::new(cidr, "").map_err(|_| Error::ParseStr(cidr.into()))?;

    if ip.get_version() != IpVer::V4 {
        return Err(Error::ParseStr(cidr.into()));
    }

    let (start, end) = ip.get_range();
    let start = start.split('.').collect::<Vec<&str>>();
    let end = end.split('.').collect::<Vec<&str>>();

    let mut ret = vec![];
    let mut each = String::new();
    for i in 0..4 {
        if start[i] == end[i] {
            each.push_str(start[i]);
            if i != 3 {
                each.push('.');
            }
            continue;
        }

        if start[i] == "0" && end[i] == "255" {
            let mut wildcard = each.clone();
            wildcard.push('*');
            ret.push(wildcard);
            break;
        }

        let s = start[i]
            .parse::<u16>()
            .map_err(|_| Error::ParseStr(cidr.into()))?;
        let e = end[i]
            .parse::<u16>()
            .map_err(|_| Error::ParseStr(cidr.into()))?;

        for j in s..e + 1 {
            if ret.len() >= MAX_WILDCARD_ENTRIES {
                return Err(Error::ParseStr(cidr.into()));
            }
            let mut builder = each.clone();
            builder.push_str(&j.to_string());
            if i != 3 {
                builder.push_str(".*");
            }
            ret.push(builder);
        }
        break;
    }
    if ret.is_empty() {
        ret.push(each);
    }
    Ok(ret)
}

#[test]
fn ipv4_cidr_to_wildcard_returns_exact_single_ip_for_slash_32() {
    assert_eq!(
        ipv4_cidr_to_wildcard("192.0.2.17/32").unwrap(),
        vec!["192.0.2.17".to_string()]
    );
    assert_eq!(
        ipv4_cidr_to_wildcard("0.0.0.0/32").unwrap(),
        vec!["0.0.0.0".to_string()]
    );
}

#[test]
fn ipv4_cidr_to_wildcard_rejects_overwide_expansion() {
    assert!(
        ipv4_cidr_to_wildcard("127.0.0.1/1").is_err(),
        "wide CIDR expansion must hit the bounded entry limit"
    );
    assert!(
        ipv4_cidr_to_wildcard("127.0.0.1/2").is_ok(),
        "bounded expansions at the limit must remain usable"
    );
}

#[test]
fn test_ipv4_cidr_to_wildcard() {
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/1"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/2"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/3"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/4"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/5"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/6"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/7"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/8"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/9"));
    println!("{:?}", ipv4_cidr_to_wildcard("127.0.0.1/10"));
}
