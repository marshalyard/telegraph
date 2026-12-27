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
