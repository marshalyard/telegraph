//! Where functions may send requests.

use std::net::IpAddr;

use telegraph::outside::{find, is_public, Origin, Problem};

fn origin(text: &str) -> Origin {
    text.parse().unwrap()
}

#[test]
fn an_address_is_read_and_written() {
    for (text, written) in [
        ("https://api.example", "https://api.example"),
        ("https://API.example:443/", "https://api.example"),
        ("http://api.example:80", "http://api.example"),
        ("http://api.example:443", "http://api.example:443"),
        ("http://[::1]:8080", "http://[::1]:8080"),
    ] {
        assert_eq!(origin(text).to_string(), written);
        assert_eq!(origin(text), origin(written));
    }
    assert_ne!(origin("https://api.example"), origin("http://api.example"));
    for wrong in [
        "",
        "*",
        "api.example",
        "ftp://api.example",
        "https://api.example/path",
        "https://api.example/?query",
        "https://user@api.example",
        "https://*.example",
    ] {
        assert!(wrong.parse::<Origin>().is_err(), "{wrong}");
    }
}

#[test]
fn only_the_internet_is_public() {
    let public = |text: &str| is_public(text.parse::<IpAddr>().unwrap());
    for address in [
        "1.1.1.1",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.0",
        "192.167.255.255",
        "198.17.255.255",
        "198.20.0.0",
        "223.255.255.255",
        "2606:4700::1111",
        "2a00::1",
        // The same as 1.1.1.1, from a network that has only IPv6.
        "64:ff9b::101:101",
        "::ffff:1.1.1.1",
    ] {
        assert!(public(address), "{address}");
    }
    for address in [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.0.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        // An older way to write IPv4 as IPv6.
        "::127.0.0.1",
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::1",
        // These have an IPv4 address inside, too.
        "2001::1",
        "2002:7f00:1::1",
        "2001:db8::1",
        "3fff::1",
        "fc00::1",
        "fd00:ec2::254",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ] {
        assert!(!public(address), "{address}");
    }
}

/// However it is written. Most of these are 127.0.0.1 for the system's own lookup.
#[tokio::test]
async fn what_is_internal_is_not_found() {
    for host in [
        "localhost",
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "169.254.169.254",
        "[::1]",
        "[::]",
        "[::ffff:127.0.0.1]",
        "[::ffff:a9fe:a9fe]",
        "[fe80::1]",
    ] {
        match find(&origin(&format!("http://{host}:8080")), &[]).await {
            Err(Problem::Internal) => {}
            // Systems do not read the odd ones alike. What counts is where the connection would go.
            Err(Problem::Unknown(_)) if !host.contains(['[', 'l']) => {}
            Ok(found) if host == "0177.0.0.1" && found[0].ip().to_string() == "177.0.0.1" => {}
            other => panic!("{host}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn what_is_public_is_found() {
    let found = find(&origin("https://1.1.1.1"), &[]).await.unwrap();
    assert_eq!(found, ["1.1.1.1:443".parse().unwrap()]);
    let found = find(&origin("http://[2606:4700::1111]:8080"), &[]).await;
    assert_eq!(found.unwrap(), ["[2606:4700::1111]:8080".parse().unwrap()]);
}

#[tokio::test]
async fn the_owner_can_allow_single_ones() {
    let internal = [origin("http://localhost:8080")];
    let found = find(&internal[0], &internal).await.unwrap();
    assert!(found.iter().all(|one| one.ip().is_loopback()) && !found.is_empty());
    // The same machine by another name, port or scheme.
    for other in [
        "http://127.0.0.1:8080",
        "http://localhost:8081",
        "https://localhost:8080",
    ] {
        let found = find(&origin(other), &internal).await;
        assert!(matches!(found, Err(Problem::Internal)), "{other}");
    }
}
