//! What belongs to whom: how the things of a tenant are named and addressed, the same in every
//! component.

/// Owns everything for which no tenant is named.
pub const DEFAULT: &str = "default";
const PATH: &str = "/tenants/";

/// What a thing is known by inside a component: its name, after that of its tenant if it is not the
/// default one, as in `shop/resize`.
pub fn key(tenant: &str, name: &str) -> String {
    match tenant {
        DEFAULT => name.into(),
        _ => format!("{tenant}/{name}"),
    }
}

/// The tenant and the name that make up a [`key`].
pub fn parts(key: &str) -> (&str, &str) {
    key.split_once('/').unwrap_or((DEFAULT, key))
}

/// The tenant that an address is about, and what follows it: `/tenants/shop/events` is `/events` of
/// `shop`, and `/events` is that of the default tenant. `None` if only a tenant is named.
pub fn split_path(path: &str) -> Option<(&str, &str)> {
    match path.strip_prefix(PATH) {
        Some(rest) => rest.split_at_checked(rest.find('/')?),
        None => Some((DEFAULT, path)),
    }
}

/// Whether something new, such as a tenant or a function, can have this name. It has to do as the name
/// of a repository, a host and a container too.
pub fn check_name(name: &str) -> Result<(), &'static str> {
    if plain(name) && !name.starts_with('-') && !name.ends_with('-') {
        Ok(())
    } else {
        Err("a name is up to 63 lowercase letters and digits, with `-` only between them")
    }
}

/// Whether a name was allowed before, when a `-` could be at an end as well.
pub(crate) fn plain(name: &str) -> bool {
    let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    (1..=63).contains(&name.len()) && name.chars().all(valid)
}
