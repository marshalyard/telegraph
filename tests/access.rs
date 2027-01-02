use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use telegraph::access::{Access, AppliesTo, Ask, Decision, Effect, Policy, Rule, Statement};
use telegraph::identity::Name;

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

/// `run-orders` is `stationmaster:shop:policy/run-orders`, and others are whole.
fn policy_name(short: &str) -> Name {
    if short.contains(':') {
        name(short)
    } else {
        name(&format!("stationmaster:shop:policy/{short}"))
    }
}

fn set(access: &Access, short: &str, applies_to: Value, statements: Value) -> Result<(), String> {
    let policy = json!({"applies_to": applies_to, "statements": statements});
    let policy: Policy = serde_json::from_value(policy).map_err(|problem| problem.to_string())?;
    access.set_policy(&policy_name(short), &policy)
}

fn holds(access: &Access, who: &str, what: &[&str]) {
    access.set_holds(&name(who), what.iter().map(|short| policy_name(short)));
}

fn decide(access: &Access, caller: &str, action: &str, resource: &str) -> Decision {
    with(access, caller, action, resource, &[])
}

fn with(
    access: &Access,
    caller: &str,
    action: &str,
    resource: &str,
    facts: &[(&str, &str)],
) -> Decision {
    access.decide(&Ask {
        caller: &name(caller),
        action,
        resource: &name(resource),
        facts,
    })
}

fn rule(short: &str, statement: usize) -> Rule {
    let policy = policy_name(short);
    Rule { policy, statement }
}

fn nothing(tenant: &str) -> Decision {
    let tenant = tenant.into();
    Decision::NothingAllows { tenant }
}

const CALL: &str = "roundhouse:CallFunction";
const MIRA: &str = "stationmaster::user/mira";
const TOTAL: &str = "roundhouse:shop:function/orders-total";
const REFUND: &str = "roundhouse:shop:function/orders-refund";
const INVOICE: &str = "roundhouse:billing:function/invoice";

/// The example of the design.
fn shop() -> Access {
    let access = Access::default();
    let statements = json!([
        {"effect": "allow", "actions": [CALL], "resources": ["roundhouse:shop:function/orders-*"]},
        {"effect": "deny", "actions": ["roundhouse:*"], "resources": [REFUND]},
        {"effect": "allow", "actions": ["pointsman:SendEvent"], "resources": ["pointsman:shop:events"],
         "conditions": {"event.source": ["/shop/*"]}},
    ]);
    set(&access, "run-orders", json!("holders"), statements).unwrap();
    holds(
        &access,
        "stationmaster:shop:group/developers",
        &["run-orders"],
    );
    holds(&access, MIRA, &["stationmaster:shop:group/developers"]);
    access
}

#[test]
fn nothing_is_allowed_without_a_policy() {
    let access = Access::default();
    assert_eq!(decide(&access, MIRA, CALL, TOTAL), nothing("shop"));
    let access = shop();
    assert_eq!(
        decide(&access, "stationmaster::user/eve", CALL, TOTAL),
        nothing("shop")
    );
    assert_eq!(
        decide(&access, MIRA, "roundhouse:PutFunction", TOTAL),
        nothing("shop")
    );
    assert_eq!(
        decide(&access, MIRA, CALL, "roundhouse:shop:function/x"),
        nothing("shop")
    );
    assert_eq!(decide(&access, MIRA, CALL, INVOICE), nothing("billing"));
}

#[test]
fn a_deny_always_wins() {
    let access = shop();
    assert_eq!(
        decide(&access, MIRA, CALL, TOTAL),
        Decision::Allowed(rule("run-orders", 1))
    );
    assert_eq!(
        decide(&access, MIRA, CALL, REFUND),
        Decision::Denied(rule("run-orders", 2))
    );
    // Also over another policy that allows everything.
    let all = json!([{"effect": "allow", "actions": ["*"], "resources": ["*:shop:*"]}]);
    set(&access, "admin", json!("holders"), all).unwrap();
    holds(
        &access,
        MIRA,
        &["admin", "stationmaster:shop:group/developers"],
    );
    assert!(decide(&access, MIRA, "roundhouse:PutFunction", TOTAL).allowed());
    assert_eq!(
        decide(&access, MIRA, CALL, REFUND),
        Decision::Denied(rule("run-orders", 2))
    );
}

#[test]
fn conditions_look_at_the_facts() {
    let access = shop();
    let send = |facts: &[(&str, &str)]| {
        with(
            &access,
            MIRA,
            "pointsman:SendEvent",
            "pointsman:shop:events",
            facts,
        )
        .allowed()
    };
    assert!(send(&[("event.source", "/shop/web"), ("event.type", "x")]));
    assert!(!send(&[("event.source", "/billing")]));
    assert!(!send(&[]) && !send(&[("event.type", "/shop/web")]));

    // A deny that cannot be ruled out applies.
    let deny = json!([
        {"effect": "allow", "actions": ["*"], "resources": ["*:shop:*"]},
        {"effect": "deny", "actions": ["*"], "resources": ["*:shop:*"],
         "conditions": {"http.method": ["DELETE", "PUT"], "event.type": ["x"]}},
    ]);
    set(&access, "run-orders", json!("holders"), deny).unwrap();
    let call = |facts: &[(&str, &str)]| with(&access, MIRA, CALL, TOTAL, facts).allowed();
    assert!(call(&[("http.method", "GET"), ("event.type", "x")]));
    assert!(call(&[("http.method", "PUT"), ("event.type", "y")]));
    assert!(!call(&[("http.method", "PUT"), ("event.type", "x")]));
    assert!(!call(&[("http.method", "PUT")]) && !call(&[]));
    assert!(call(&[("http.method", "GET")]));
}

#[test]
fn both_tenants_have_to_agree() {
    let access = Access::default();
    let worker = "roundhouse:shop:function/orders-total";
    let role = "stationmaster:shop:role/order-worker";
    let theirs = "stationmaster:billing:policy/shop-may-invoice";
    holds(&access, worker, &[role]);
    let call = || decide(&access, worker, CALL, INVOICE);
    assert_eq!(call(), nothing("shop"));

    let resource = json!({"resource": INVOICE});
    let allow = json!([{"effect": "allow", "actions": [CALL], "principals": [role]}]);
    set(&access, theirs, resource.clone(), allow).unwrap();
    assert_eq!(call(), nothing("shop"), "only the other side");

    let allow = json!([{"effect": "allow", "actions": [CALL], "resources": [INVOICE]}]);
    set(&access, "use-invoice", json!("holders"), allow).unwrap();
    holds(&access, role, &["use-invoice"]);
    assert_eq!(call(), Decision::Allowed(rule(theirs, 1)));

    // The caller, its role or its whole tenant can be named.
    for (principal, allowed) in [
        (worker, true),
        ("stationmaster::tenant/shop", true),
        ("stationmaster::tenant/billing", false),
        ("stationmaster:shop:role/other", false),
    ] {
        let allow = json!([{"effect": "allow", "actions": [CALL], "principals": [principal]}]);
        set(&access, theirs, resource.clone(), allow).unwrap();
        assert_eq!(call().allowed(), allowed, "{principal}");
    }
    let deny = json!([
        {"effect": "allow", "actions": [CALL], "principals": [role]},
        {"effect": "deny", "actions": [CALL], "principals": [worker]},
    ]);
    set(&access, theirs, resource, deny).unwrap();
    assert_eq!(call(), Decision::Denied(rule(theirs, 2)));

    access.remove_policy(&name(theirs));
    assert_eq!(call(), nothing("billing"), "only the own side");
}

#[test]
fn the_policy_of_a_resource_is_enough_within_a_tenant() {
    let access = Access::default();
    let allow = json!([{"effect": "allow", "actions": [CALL], "principals": [MIRA]}]);
    set(&access, "open", json!({"resource": TOTAL}), allow).unwrap();
    assert!(decide(&access, MIRA, CALL, TOTAL).allowed());
    assert!(!decide(&access, MIRA, CALL, REFUND).allowed());
    assert!(!decide(&access, "stationmaster::user/eve", CALL, TOTAL).allowed());
}

#[test]
fn a_limit_holds_for_everyone_in_the_tenant() {
    let access = shop();
    let limit = "stationmaster:shop:limit/no-calls";
    let deny = json!([{"effect": "deny", "actions": [CALL], "resources": ["roundhouse:shop:*"]}]);
    set(&access, limit, json!("tenant"), deny).unwrap();
    assert_eq!(
        decide(&access, MIRA, CALL, TOTAL),
        Decision::Denied(rule(limit, 1))
    );
    // Also for what its callers do elsewhere.
    let deny = json!([{"effect": "deny", "actions": ["*"], "resources": ["*:billing:*"]}]);
    set(&access, limit, json!("tenant"), deny).unwrap();
    assert_eq!(
        decide(&access, TOTAL, CALL, INVOICE),
        Decision::Denied(rule(limit, 1))
    );
    assert!(decide(&access, MIRA, CALL, TOTAL).allowed());
}

#[test]
fn changes_take_effect_at_once() {
    let access = shop();
    assert!(decide(&access, MIRA, CALL, TOTAL).allowed());
    holds(&access, MIRA, &[]);
    assert!(!decide(&access, MIRA, CALL, TOTAL).allowed());
    holds(&access, MIRA, &["run-orders"]);
    assert!(decide(&access, MIRA, CALL, TOTAL).allowed());
    // Fewer statements than before: none may be left over.
    let one = json!([{"effect": "allow", "actions": [CALL], "resources": [REFUND]}]);
    set(&access, "run-orders", json!("holders"), one).unwrap();
    assert!(decide(&access, MIRA, CALL, REFUND).allowed());
    assert!(!decide(&access, MIRA, CALL, TOTAL).allowed());
    // A wrong one changes nothing.
    let wrong = json!([
        {"effect": "allow", "actions": ["*"], "resources": ["*:shop:*"]},
        {"effect": "allow", "actions": ["*"], "resources": ["*"]},
    ]);
    let problem = set(&access, "run-orders", json!("holders"), wrong).unwrap_err();
    assert!(
        problem.starts_with("statement 2: `*` is not a resource"),
        "{problem}"
    );
    assert!(decide(&access, MIRA, CALL, REFUND).allowed());
    assert!(!decide(&access, MIRA, CALL, TOTAL).allowed());
    access.remove_policy(&policy_name("run-orders"));
    assert_eq!(decide(&access, MIRA, CALL, REFUND), nothing("shop"));
}

#[test]
fn only_a_delivery_needs_no_policy() {
    let access = Access::default();
    let to = |caller: &str, action: &str| decide(&access, caller, action, TOTAL);
    assert_eq!(to("pointsman:shop:destination/d", CALL), Decision::Delivery);
    assert_eq!(to("gatehouse:shop:route/r", CALL), Decision::Delivery);
    for (caller, action) in [
        ("pointsman:shop:destination/d", "roundhouse:PutFunction"),
        ("pointsman:shop:events", CALL),
        ("gatehouse:shop:destination/d", CALL),
        ("roundhouse:shop:function/f", CALL),
        ("pointsman:billing:destination/d", CALL),
        ("pointsman::destination/d", CALL),
    ] {
        assert!(!to(caller, action).allowed(), "{caller} {action}");
    }
}

#[test]
fn a_route_may_send_events_to_its_own_tenant() {
    const SEND: &str = "pointsman:SendEvent";
    const EVENTS: &str = "pointsman:shop:events";
    const ROUTE: &str = "gatehouse:shop:route/orders";
    let access = Access::default();
    assert_eq!(decide(&access, ROUTE, SEND, EVENTS), Decision::Delivery);
    for (caller, action, resource) in [
        // An event that is delivered could make the next one, without end.
        ("pointsman:shop:destination/orders", SEND, EVENTS),
        ("gatehouse:billing:route/orders", SEND, EVENTS),
        (ROUTE, SEND, "pointsman:billing:events"),
        ("gatehouse::route/orders", SEND, EVENTS),
        ("gatehouse::route/orders", SEND, "pointsman::events"),
        ("gatehouse:shop:host/orders", SEND, EVENTS),
        ("roundhouse:shop:route/orders", SEND, EVENTS),
        (ROUTE, "pointsman:PutSubscription", EVENTS),
    ] {
        let decision = decide(&access, caller, action, resource);
        assert!(!decision.allowed(), "{caller} {action} {resource}");
    }
    // A deny still holds.
    let deny = json!([{"effect": "deny", "actions": [SEND], "resources": [EVENTS]}]);
    set(&access, "no-events", json!("tenant"), deny).unwrap();
    assert_eq!(
        decide(&access, ROUTE, SEND, EVENTS),
        Decision::Denied(rule("no-events", 1))
    );
}

#[test]
fn a_function_may_have_the_code_of_its_tenant() {
    const PULL: &str = "goodshed:PullImage";
    const CODE: &str = "goodshed:shop:repository/resize";
    const FUNCTION: &str = "roundhouse:shop:function/resize";
    let access = Access::default();
    assert_eq!(decide(&access, FUNCTION, PULL, CODE), Decision::OwnCode);
    for (caller, action, resource) in [
        (FUNCTION, "goodshed:PushImage", CODE),
        (FUNCTION, PULL, "goodshed:billing:repository/resize"),
        ("roundhouse:billing:function/resize", PULL, CODE),
        ("roundhouse::function/resize", PULL, CODE),
        (
            "roundhouse::function/resize",
            PULL,
            "goodshed::repository/resize",
        ),
        ("roundhouse:shop:other/resize", PULL, CODE),
        ("pointsman:shop:function/resize", PULL, CODE),
    ] {
        let decision = decide(&access, caller, action, resource);
        assert!(!decision.allowed(), "{caller} {action} {resource}");
    }
    // Another tenant's code needs the policies of both, so the rule does not stand for one of them.
    let theirs = "goodshed:billing:repository/resize";
    let policy = json!([{"effect": "allow", "principals": [FUNCTION], "actions": [PULL]}]);
    let billing = name("stationmaster:billing:policy/share");
    let policy = json!({"applies_to": {"resource": theirs}, "statements": policy});
    access
        .set_policy(&billing, &serde_json::from_value(policy).unwrap())
        .unwrap();
    assert_eq!(decide(&access, FUNCTION, PULL, theirs), nothing("shop"));
    // A deny still holds.
    let deny = json!([{"effect": "deny", "actions": [PULL], "resources": [CODE]}]);
    set(&access, "no-code", json!("tenant"), deny).unwrap();
    assert_eq!(
        decide(&access, FUNCTION, PULL, CODE),
        Decision::Denied(rule("no-code", 1))
    );
}

#[test]
fn groups_in_a_circle_do_no_harm() {
    let access = shop();
    let (a, b) = ("stationmaster:shop:group/a", "stationmaster:shop:group/b");
    holds(&access, a, &[b, "run-orders"]);
    holds(&access, b, &[a]);
    holds(&access, MIRA, &[b, MIRA]);
    assert!(decide(&access, MIRA, CALL, TOTAL).allowed());
    assert!(decide(&access, a, CALL, TOTAL).allowed());
}

#[test]
fn mistakes_are_found_when_a_policy_is_saved() {
    let access = Access::default();
    let allow = |change: Value| {
        let mut statement = json!({"effect": "allow", "actions": [CALL], "resources": [TOTAL]});
        for (key, value) in change.as_object().unwrap() {
            statement[key] = value.clone();
        }
        json!([statement])
    };
    let many = vec![CALL; 65];
    let own = json!({"resource": TOTAL});
    for (applies_to, statements, part) in [
        ("holders".into(), json!([]), "no statements"),
        (
            "holders".into(),
            allow(json!({"actions": []})),
            "`actions` is empty",
        ),
        (
            "holders".into(),
            allow(json!({"actions": many})),
            "more than 64",
        ),
        (
            "holders".into(),
            allow(json!({"actions": ["Call"]})),
            "`Call` is not an action",
        ),
        (
            "holders".into(),
            allow(json!({"actions": ["a:b:c"]})),
            "is not an action",
        ),
        (
            "holders".into(),
            allow(json!({"resources": []})),
            "`resources` is empty",
        ),
        (
            "holders".into(),
            allow(json!({"resources": ["*:*:*"]})),
            "tenant in full",
        ),
        (
            "holders".into(),
            allow(json!({"resources": ["a:sh*:b"]})),
            "tenant in full",
        ),
        (
            "holders".into(),
            allow(json!({"resources": ["a:b:c/\"d"]})),
            "is not a resource",
        ),
        (
            "holders".into(),
            allow(json!({"principals": [MIRA]})),
            "only the policy of a resource",
        ),
        (
            "holders".into(),
            allow(json!({"conditions": {"x": []}})),
            "`x` is empty",
        ),
        (
            "holders".into(),
            allow(json!({"condition": {"x": ["y"]}})),
            "unknown field",
        ),
        (
            "holders".into(),
            allow(json!({"effect": "Allow"})),
            "unknown variant",
        ),
        ("tenant".into(), allow(json!({})), "can only deny"),
        (
            own.clone(),
            allow(json!({"principals": [MIRA]})),
            "has no `resources`",
        ),
        (
            own,
            allow(json!({"resources": []})),
            "`principals` is empty",
        ),
        (
            json!({"resource": INVOICE}),
            allow(json!({})),
            "belongs to another tenant",
        ),
    ] {
        let problem = set(&access, "x", applies_to, statements).unwrap_err();
        assert!(problem.contains(part), "{problem} should contain {part}");
    }
}

#[test]
fn text_cannot_become_a_rule() {
    let access = Access::default();
    let trick = "\" || true || context.action like \"";
    let mut conditions = BTreeMap::new();
    conditions.insert("event.source".to_string(), vec![trick.to_string()]);
    conditions.insert(trick.to_string(), vec!["\\*".to_string(), "é*".to_string()]);
    let policy = Policy {
        applies_to: AppliesTo::Holders,
        statements: vec![Statement {
            effect: Effect::Allow,
            actions: vec!["*".into()],
            resources: vec!["*:shop:*".into()],
            principals: Vec::new(),
            conditions,
        }],
    };
    access.set_policy(&policy_name("trick"), &policy).unwrap();
    holds(&access, MIRA, &["trick"]);
    let ask = |facts: &[(&str, &str)]| with(&access, MIRA, CALL, TOTAL, facts).allowed();
    assert!(!ask(&[("event.source", "x"), (trick, "\\")]));
    // They are ordinary text, and match only themselves.
    assert!(ask(&[("event.source", trick), (trick, "\\x")]));
    assert!(ask(&[("event.source", trick), (trick, "éa")]));
    assert!(!ask(&[("event.source", trick), (trick, "*")]));
}

#[test]
fn a_policy_can_be_as_long_as_allowed() {
    let access = Access::default();
    let values = |start: &str| (0..64).map(|n| format!("{start}{n}")).collect::<Vec<_>>();
    let mut conditions = BTreeMap::new();
    for n in 0..64 {
        conditions.insert(format!("f{n}"), values("v"));
    }
    let statement = json!({
        "effect": "allow", "actions": values("a:B"), "resources": values("a:shop:c/d"),
        "conditions": conditions,
    });
    set(&access, "long", json!("holders"), json!([statement])).unwrap();
    holds(&access, MIRA, &["long"]);
    let names: Vec<String> = (0..64).map(|n| format!("f{n}")).collect();
    let facts: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "v63")).collect();
    assert!(with(&access, MIRA, "a:B63", "a:shop:c/d63", &facts).allowed());
    assert!(!with(&access, MIRA, "a:B63", "a:shop:c/d63", &facts[1..]).allowed());
}

/// The rules of the design again, as simply as possible.
struct Simple {
    policies: BTreeMap<Name, Policy>,
    holds: BTreeMap<Name, Vec<Name>>,
}

fn fits(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((start, rest)) => text.strip_prefix(start).is_some_and(|text| {
            let mut ends = (0..=text.len()).filter(|&end| text.is_char_boundary(end));
            ends.any(|end| fits(rest, &text[end..]))
        }),
    }
}

impl Simple {
    fn has(&self, caller: &Name) -> BTreeSet<Name> {
        let mut all = BTreeSet::from([caller.clone()]);
        loop {
            let more: Vec<Name> = all
                .iter()
                .flat_map(|n| self.holds.get(n).cloned())
                .flatten()
                .collect();
            let before = all.len();
            all.extend(more);
            if all.len() == before {
                break;
            }
        }
        if !caller.tenant().is_empty() {
            all.insert(name(&format!("stationmaster::tenant/{}", caller.tenant())));
        }
        all
    }

    /// Whether the policies of one tenant allow it, and whether they deny it.
    fn says(&self, tenant: &str, ask: &Ask<'_>) -> (bool, bool) {
        let has = self.has(ask.caller);
        let (mut allows, mut denies) = (false, false);
        for (policy, content) in self.policies.iter().filter(|(p, _)| p.tenant() == tenant) {
            for s in &content.statements {
                let to_this = match &content.applies_to {
                    AppliesTo::Holders => has.contains(policy),
                    AppliesTo::Tenant => true,
                    AppliesTo::Resource(resource) => {
                        resource == ask.resource && s.principals.iter().any(|p| has.contains(p))
                    }
                };
                let resource = matches!(content.applies_to, AppliesTo::Resource(_))
                    || s.resources.iter().any(|p| fits(p, ask.resource.as_str()));
                let action = s.actions.iter().any(|p| fits(p, ask.action));
                let conditions = s.conditions.iter().all(|(fact, values)| {
                    match ask.facts.iter().find(|(key, _)| key == fact) {
                        Some((_, value)) => values.iter().any(|p| fits(p, value)),
                        None => s.effect == Effect::Deny,
                    }
                });
                if to_this && resource && action && conditions {
                    allows |= s.effect == Effect::Allow;
                    denies |= s.effect == Effect::Deny;
                }
            }
        }
        (allows, denies)
    }

    fn allowed(&self, ask: &Ask<'_>) -> bool {
        let there = ask.resource.tenant();
        let home = if ask.caller.tenant().is_empty() {
            there
        } else {
            ask.caller.tenant()
        };
        let (a, b) = (self.says(home, ask), self.says(there, ask));
        a.0 && b.0 && !a.1 && !b.1
    }
}

/// The same numbers every time, so that a failure can be repeated.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }

    fn one<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.roll(of.len())].clone()
    }

    fn some(&mut self, of: &[&str]) -> Vec<String> {
        (0..=self.roll(2))
            .map(|_| self.one(of).to_string())
            .collect()
    }
}

#[test]
fn it_agrees_with_a_second_evaluator() {
    const TENANTS: [&str; 2] = ["shop", "billing"];
    const ACTIONS: [&str; 3] = ["a:Do", "a:Drop", "b:Do"];
    let callers = [
        MIRA,
        "a:shop:f/x",
        "a:shop:f/y",
        "a:billing:f/x",
        "stationmaster:shop:role/r",
    ];
    let holders = [
        MIRA,
        "a:shop:f/x",
        "a:shop:f/y",
        "a:billing:f/x",
        "stationmaster:shop:role/r",
        "stationmaster:billing:role/r",
        "stationmaster:shop:group/g",
    ];
    let principals = [
        MIRA,
        "a:shop:f/x",
        "a:billing:f/x",
        "stationmaster:shop:role/r",
        "stationmaster::tenant/shop",
        "stationmaster::tenant/billing",
    ];
    let resources = [
        "a:shop:t/one",
        "a:shop:t/two",
        "a:billing:t/one",
        "b:shop:q",
    ];
    let mut dice = Dice(0x5eed);
    let (mut allowed, mut crossed, mut count) = (0, 0, 0);
    for world in 0..400 {
        let access = Access::default();
        let mut simple = Simple {
            policies: BTreeMap::new(),
            holds: BTreeMap::new(),
        };
        for number in 0..=dice.roll(12) {
            let kind = dice.roll(8);
            // Every other world is one in which shop often reaches billing.
            let tenant = match kind {
                0..=3 if world % 2 == 1 => "shop",
                4..=6 if world % 2 == 1 => "billing",
                _ => dice.one(&TENANTS),
            };
            let policy = name(&format!("stationmaster:{tenant}:policy/p{number}"));
            let applies_to = match kind {
                0..=3 => AppliesTo::Holders,
                4..=6 => AppliesTo::Resource(name(&format!("a:{tenant}:t/one"))),
                _ => AppliesTo::Tenant,
            };
            let statements = (0..=dice.roll(2)).map(|_| {
                let deny = applies_to == AppliesTo::Tenant || dice.roll(12) == 0;
                let of_resource = matches!(applies_to, AppliesTo::Resource(_));
                let patterns = [
                    "*:shop:*",
                    "*:billing:*",
                    "a:shop:t/*",
                    "a:billing:t/one",
                    "*:shop:*o*",
                ];
                let mut conditions = BTreeMap::new();
                for fact in ["k", "m"] {
                    if dice.roll(4) == 0 {
                        conditions.insert(fact.to_string(), dice.some(&["1", "*", "2*", "*2"]));
                    }
                }
                let mut statement = Statement {
                    effect: if deny { Effect::Deny } else { Effect::Allow },
                    actions: dice.some(&["*", "a:*", "a:D*o", "a:Do", "*:Do", "b:Do"]),
                    resources: if of_resource {
                        Vec::new()
                    } else {
                        dice.some(&patterns)
                    },
                    principals: if of_resource {
                        dice.some(&principals).iter().map(|p| name(p)).collect()
                    } else {
                        Vec::new()
                    },
                    conditions,
                };
                if world % 2 == 1 && dice.roll(2) == 0 {
                    match applies_to {
                        AppliesTo::Holders => statement.resources.push("a:billing:*".into()),
                        AppliesTo::Resource(_) => {
                            let shop = name("stationmaster::tenant/shop");
                            statement.principals.push(shop);
                        }
                        AppliesTo::Tenant => {}
                    }
                }
                statement
            });
            let statements = statements.collect();
            let content = Policy {
                applies_to,
                statements,
            };
            access.set_policy(&policy, &content).unwrap();
            simple.policies.insert(policy, content);
        }
        let policies: Vec<Name> = simple.policies.keys().cloned().collect();
        for holder in holders {
            let mut held: Vec<Name> = match holder {
                "a:shop:f/x" if world % 2 == 1 => policies.clone(),
                _ => Vec::new(),
            };
            for _ in 0..dice.roll(4) {
                held.push(match dice.roll(3) {
                    0 => name(dice.one(&holders)),
                    _ => dice.one(&policies),
                });
            }
            access.set_holds(&name(holder), held.clone());
            simple.holds.insert(name(holder), held);
        }
        for caller in callers {
            for resource in resources {
                for action in ACTIONS {
                    let facts = [("k", dice.one(&["1", "2", "12", ""])), ("m", "2")];
                    let (caller, resource) = (name(caller), name(resource));
                    let ask = Ask {
                        caller: &caller,
                        action,
                        resource: &resource,
                        facts: &facts[..dice.roll(3)],
                    };
                    let (ours, simple) = (access.decide(&ask), simple.allowed(&ask));
                    assert!(!matches!(ours, Decision::Failed(_)), "{ours:?}");
                    assert_eq!(ours.allowed(), simple, "world {world}: {ask:?}: {ours}");
                    count += 1;
                    allowed += usize::from(simple);
                    let tenant = caller.tenant();
                    crossed +=
                        usize::from(simple && !tenant.is_empty() && tenant != resource.tenant());
                }
            }
        }
    }
    // Otherwise the comparison would say little.
    println!("{count} requests, {allowed} allowed, {crossed} of them across tenants");
    assert!(
        allowed > count / 20 && crossed > 200,
        "{allowed} and {crossed} of {count}"
    );
}
