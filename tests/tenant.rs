use telegraph::config::Check;
use telegraph::tenant::{check_name, key, parts, split_path, DEFAULT};

#[test]
fn only_the_default_tenant_is_left_out_of_a_key() {
    assert_eq!(key("shop", "resize"), "shop/resize");
    assert_eq!(key(DEFAULT, "resize"), "resize");
    assert_eq!(parts("shop/resize"), ("shop", "resize"));
    assert_eq!(parts("resize"), (DEFAULT, "resize"));
}

#[test]
fn an_address_may_name_a_tenant() {
    assert_eq!(split_path("/events"), Some((DEFAULT, "/events")));
    assert_eq!(
        split_path("/tenants/shop/events"),
        Some(("shop", "/events"))
    );
    assert_eq!(split_path("/tenants/shop/"), Some(("shop", "/")));
    // Not a tenant that anyone can have, which is for the component to refuse.
    assert_eq!(split_path("/tenants//events"), Some(("", "/events")));
    assert_eq!(split_path("/tenants/shop"), None);
    assert_eq!(split_path("/tenants/"), None);
    assert_eq!(split_path("/tenants"), Some((DEFAULT, "/tenants")));
}

#[test]
fn names_in_addresses_are_short_and_plain() {
    let problem = |name: &str| {
        let mut check = Check::new(&|_| None);
        check.short_name("tenants.x", name);
        check.finish(()).err().map(|errors| errors.to_string())
    };
    // Those with a `-` at an end may be in use, and must not stop a component.
    for good in ["shop", "a", "shop-2", &"a".repeat(63), "-shop", "shop-"] {
        assert_eq!(problem(good), None, "{good}");
    }
    for bad in ["", "Shop", "a_b", "a/b", "a.b", "é", &"a".repeat(64)] {
        assert!(problem(bad).unwrap().contains("tenants.x"), "{bad}");
    }
}

#[test]
fn a_new_name_has_to_do_for_a_repository_too() {
    for good in ["shop", "a", "0", "shop-2", "a--b", &"a".repeat(63)] {
        assert_eq!(check_name(good), Ok(()), "{good}");
    }
    let bad = ["", "-", "-shop", "shop-", "Shop", "a_b", "a.b", "a/b", "é"];
    for bad in bad.into_iter().chain([&*"a".repeat(64)]) {
        assert!(check_name(bad).is_err(), "{bad}");
    }
}
