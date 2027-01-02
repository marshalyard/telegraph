//! What a caller may do: policies like those of AWS IAM, evaluated by Cedar.
//!
//! Everything is refused unless a policy allows it, and a deny always wins. The
//! [design](https://marshalyard.github.io/docs/design/stationmaster.html#policies) says why.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::{self, Display};
use std::sync::{PoisonError, RwLock};

use cedar_policy::{
    Authorizer, Context, Decision as Answer, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    Policy as CedarPolicy, PolicyId, PolicySet, Request, RestrictedExpression,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::identity::Name;

/// The most entries of one list in a statement. Cedar nests them, so they cannot be endless.
const MOST: usize = 64;

/// A policy, as people write it. `*` stands for any characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub applies_to: AppliesTo,
    pub statements: Vec<Statement>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppliesTo {
    /// Whoever holds it, directly or through a group or a role.
    Holders,
    /// Requests for this resource, by the callers that each statement names.
    Resource(Name),
    /// Every request by or to the tenant. It can only deny: this is how an operator limits a
    /// tenant.
    Tenant,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub effect: Effect,
    /// Such as `roundhouse:CallFunction` or `roundhouse:*`.
    pub actions: Vec<String>,
    /// Such as `roundhouse:shop:function/orders-*`. The tenant cannot have a `*`. Empty, and only
    /// then, for the policy of a resource.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    /// Who may do it, for the policy of a resource: a caller, a role or group that it has, or all of
    /// a tenant, as `stationmaster::tenant/shop`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<Name>,
    /// Facts about the request, such as `event.source`, each with the values that fit. All must
    /// fit. A fact that the request does not state fits a deny, and does not fit an allow.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conditions: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Deny,
}

/// May `caller` do this?
#[derive(Clone, Copy, Debug)]
pub struct Ask<'a> {
    pub caller: &'a Name,
    pub action: &'a str,
    pub resource: &'a Name,
    /// What conditions can look at. Every component states all that its action has.
    pub facts: &'a [(&'a str, &'a str)],
}

/// One statement of a policy, counted from 1.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rule {
    pub policy: Name,
    pub statement: usize,
}

/// The answer, with the reason. That is for the log and for `explain`, and not for the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed(Rule),
    /// A component delivers to the target that it was given, which needs no policy.
    Delivery,
    /// A function's code is fetched in its own name, which needs no policy within its tenant.
    OwnCode,
    Denied(Rule),
    /// No policy of this tenant allows it. Across tenants, both have to.
    NothingAllows {
        tenant: String,
    },
    /// A policy could not be evaluated. It may have been a deny.
    Failed(String),
}

impl Decision {
    pub fn allowed(&self) -> bool {
        matches!(self, Self::Allowed(_) | Self::Delivery | Self::OwnCode)
    }
}

impl Display for Decision {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed(rule) => write!(to, "allowed by {rule}"),
            Self::Delivery => to.write_str("allowed, as it is a delivery to its target"),
            Self::OwnCode => to.write_str("allowed, as a function may have code of its own tenant"),
            Self::Denied(rule) => write!(to, "denied by {rule}"),
            Self::NothingAllows { tenant } if tenant.is_empty() => {
                to.write_str("no policy of the installation allows it")
            }
            Self::NothingAllows { tenant } => write!(to, "no policy of tenant {tenant} allows it"),
            Self::Failed(problem) => write!(to, "refused, as a policy failed: {problem}"),
        }
    }
}

impl Display for Rule {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(to, "{}, statement {}", self.policy, self.statement)
    }
}

/// The policies that a component knows, and who holds them. It can change while it decides.
#[derive(Default)]
pub struct Access(RwLock<Known>);

#[derive(Default)]
struct Known {
    /// By tenant, so that one tenant's policies cost another no time.
    tenants: HashMap<String, Tenant>,
    /// What each caller, group and role holds or belongs to.
    holds: HashMap<Name, BTreeSet<Name>>,
}

/// Each policy is a set of its own, so that only those that can apply are evaluated: the time depends
/// on what a caller holds, and not on how many policies there are.
#[derive(Default)]
struct Tenant {
    policies: HashMap<Name, Translated>,
    /// The policies of each resource.
    of_resource: HashMap<Name, BTreeSet<Name>>,
    limits: BTreeSet<Name>,
}

struct Translated {
    applies_to: AppliesTo,
    rules: PolicySet,
}

impl Access {
    /// Adds or replaces a policy. If there is something wrong with it, nothing changes.
    pub fn set_policy(&self, name: &Name, policy: &Policy) -> Result<(), String> {
        let rules = translate(name, policy)?;
        let applies_to = policy.applies_to.clone();
        let mut known = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let tenant = known.tenants.entry(name.tenant().into()).or_default();
        tenant.remove(name);
        match &applies_to {
            AppliesTo::Holders => {}
            AppliesTo::Resource(resource) => {
                let of_this = tenant.of_resource.entry(resource.clone()).or_default();
                of_this.insert(name.clone());
            }
            AppliesTo::Tenant => {
                tenant.limits.insert(name.clone());
            }
        }
        let translated = Translated { applies_to, rules };
        tenant.policies.insert(name.clone(), translated);
        Ok(())
    }

    pub fn remove_policy(&self, name: &Name) {
        let mut known = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(tenant) = known.tenants.get_mut(name.tenant()) {
            tenant.remove(name);
        }
    }

    /// Says which policies, groups and roles a caller, a group or a role has. This replaces what was
    /// said before; none removes it.
    pub fn set_holds(&self, name: &Name, holds: impl IntoIterator<Item = Name>) {
        let holds: BTreeSet<Name> = holds.into_iter().collect();
        let mut known = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if holds.is_empty() {
            known.holds.remove(name);
        } else {
            known.holds.insert(name.clone(), holds);
        }
    }

    pub fn decide(&self, ask: &Ask<'_>) -> Decision {
        let known = self.0.read().unwrap_or_else(PoisonError::into_inner);
        known.decide(ask)
    }
}

impl Known {
    fn decide(&self, ask: &Ask<'_>) -> Decision {
        let there = ask.resource.tenant();
        // A person belongs to no tenant: each says what they may do with what is its own.
        let home = match ask.caller.tenant() {
            "" => there,
            tenant => tenant,
        };
        let held = self.all(ask.caller);
        let (request, entities) = match question(ask, &held) {
            Ok(question) => question,
            Err(problem) => return Decision::Failed(problem),
        };
        let answer = |tenant: &str| {
            let says = match self.tenants.get(tenant) {
                Some(known) => known.answer(tenant, ask, &held, &request, &entities),
                None => Decision::NothingAllows {
                    tenant: tenant.into(),
                },
            };
            match says {
                // Its own tenant made it for this. A deny still holds.
                Decision::NothingAllows { .. } if tenant == home && delivers(ask) => {
                    Decision::Delivery
                }
                Decision::NothingAllows { .. } if home == there && fetches(ask) => {
                    Decision::OwnCode
                }
                says => says,
            }
        };
        let there_says = answer(there);
        if home == there {
            return there_says;
        }
        // Both have to allow it. A deny is the better reason, whichever side it is from.
        match (answer(home), there_says) {
            (Decision::Allowed(_) | Decision::Delivery, there_says) => there_says,
            (_, denied @ (Decision::Denied(_) | Decision::Failed(_))) => denied,
            (home_says, _) => home_says,
        }
    }

    /// All that a caller has, also through others.
    fn all(&self, caller: &Name) -> HashSet<Name> {
        let mut all = HashSet::new();
        let mut next = vec![caller];
        while let Some(name) = next.pop() {
            for held in self.holds.get(name).into_iter().flatten() {
                if all.insert(held.clone()) {
                    next.push(held);
                }
            }
        }
        all
    }
}

/// What components deliver to. They sign only for what they were given, so the target is the right one.
fn delivers(ask: &Ask<'_>) -> bool {
    let caller = (ask.caller.component(), ask.caller.kind());
    let is_delivery = matches!(
        (caller, ask.action),
        (
            ("pointsman", "destination") | ("gatehouse", "route"),
            "roundhouse:CallFunction"
        ) | (("gatehouse", "route"), "pointsman:SendEvent")
    );
    is_delivery && !ask.caller.tenant().is_empty()
}

/// roundhouse signs for a function to fetch its code. Asking every tenant for a policy that lets it would
/// only be a way to forget it.
fn fetches(ask: &Ask<'_>) -> bool {
    (ask.caller.component(), ask.caller.kind()) == ("roundhouse", "function")
        && !ask.caller.tenant().is_empty()
        && ask.action == "goodshed:PullImage"
}

fn question(ask: &Ask<'_>, held: &HashSet<Name>) -> Result<(Request, Entities), String> {
    let principal = uid(ask.caller.as_str());
    let mut parents: HashSet<EntityUid> = held.iter().map(|name| uid(name.as_str())).collect();
    if !ask.caller.tenant().is_empty() {
        let tenant = format!("stationmaster::tenant/{}", ask.caller.tenant());
        parents.insert(uid(&tenant));
    }
    // Cedar lets nothing be in itself.
    parents.remove(&principal);
    let caller = Entity::new_no_attrs(principal.clone(), parents);
    let entities = Entities::from_entities([caller], None).map_err(|p| p.to_string())?;

    let text = |text: &str| RestrictedExpression::new_string(text.into());
    let facts = ask
        .facts
        .iter()
        .map(|(key, value)| (key.to_string(), text(value)));
    let facts = RestrictedExpression::new_record(facts).map_err(|p| p.to_string())?;
    let context = Context::from_pairs([
        ("action".into(), text(ask.action)),
        ("resource".into(), text(ask.resource.as_str())),
        ("facts".into(), facts),
    ]);
    let context = context.map_err(|p| p.to_string())?;
    let any = uid("any");
    let request = Request::new(principal, any.clone(), any, context, None);
    Ok((request.map_err(|p| p.to_string())?, entities))
}

impl Tenant {
    fn remove(&mut self, name: &Name) {
        let Some(policy) = self.policies.remove(name) else {
            return;
        };
        match policy.applies_to {
            AppliesTo::Holders => {}
            AppliesTo::Resource(resource) => {
                if let Some(of_this) = self.of_resource.get_mut(&resource) {
                    of_this.remove(name);
                    if of_this.is_empty() {
                        self.of_resource.remove(&resource);
                    }
                }
            }
            AppliesTo::Tenant => {
                self.limits.remove(name);
            }
        }
    }

    fn answer(
        &self,
        tenant: &str,
        ask: &Ask<'_>,
        held: &HashSet<Name>,
        request: &Request,
        entities: &Entities,
    ) -> Decision {
        let of_resource = self.of_resource.get(ask.resource).into_iter().flatten();
        let names: BTreeSet<&Name> = held.iter().chain(of_resource).chain(&self.limits).collect();
        let mut allowed = None;
        for name in names {
            let Some(policy) = self.policies.get(name) else {
                continue;
            };
            let response = Authorizer::new().is_authorized(request, &policy.rules, entities);
            // Cedar skips a rule that fails, even if it would have denied the request.
            if let Some(problem) = response.diagnostics().errors().next() {
                return Decision::Failed(problem.to_string());
            }
            // Each rule has the number of its statement.
            let numbers = response.diagnostics().reason();
            let first = numbers.filter_map(|id| id.to_string().parse().ok()).min();
            let rule = first.map(|statement| Rule {
                policy: name.clone(),
                statement,
            });
            match (response.decision(), rule) {
                (Answer::Deny, Some(rule)) => return Decision::Denied(rule),
                (Answer::Deny, None) => {}
                (Answer::Allow, Some(rule)) => allowed = allowed.or(Some(rule)),
                (Answer::Allow, None) => return Decision::Failed("allowed by no rule".into()),
            }
        }
        match allowed {
            Some(rule) => Decision::Allowed(rule),
            None => Decision::NothingAllows {
                tenant: tenant.into(),
            },
        }
    }
}

/// All entities have one type: names tell them apart.
fn uid(id: &str) -> EntityUid {
    static TYPE: std::sync::LazyLock<EntityTypeName> = std::sync::LazyLock::new(|| {
        // A constant, so every test would notice.
        "Name".parse().expect("a type")
    });
    EntityUid::from_type_name_and_id(TYPE.clone(), EntityId::new(id))
}

/// Makes a Cedar rule of each statement. They are built as data and not as text, so that nothing in a
/// policy can be taken for a part of a rule.
fn translate(name: &Name, policy: &Policy) -> Result<PolicySet, String> {
    if policy.statements.is_empty() {
        return Err("it has no statements".into());
    }
    let mut rules = PolicySet::new();
    for (statement, number) in policy.statements.iter().zip(1..) {
        let added = check(name, &policy.applies_to, statement).and_then(|()| {
            let id = PolicyId::new(number.to_string());
            let body = rule_of(name, &policy.applies_to, statement);
            let rule = CedarPolicy::from_json(Some(id), body).map_err(|p| p.to_string())?;
            rules.add(rule).map_err(|p| p.to_string())
        });
        added.map_err(|problem| format!("statement {number}: {problem}"))?;
    }
    Ok(rules)
}

fn check(name: &Name, applies_to: &AppliesTo, statement: &Statement) -> Result<(), String> {
    let Statement {
        effect,
        actions,
        resources,
        principals,
        conditions,
    } = statement;
    match applies_to {
        AppliesTo::Resource(resource) => {
            if resource.tenant() != name.tenant() {
                return Err(format!(
                    "{resource} belongs to another tenant than the policy"
                ));
            }
            if !resources.is_empty() {
                return Err("the policy of a resource has no `resources`".into());
            }
            size("principals", principals.len())?;
        }
        AppliesTo::Holders | AppliesTo::Tenant => {
            if !principals.is_empty() {
                return Err("only the policy of a resource has `principals`".into());
            }
            size("resources", resources.len())?;
        }
    }
    if *applies_to == AppliesTo::Tenant && *effect == Effect::Allow {
        return Err("the limit of a tenant can only deny".into());
    }
    size("actions", actions.len())?;
    let part = |text: &str| {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-_.*".contains(&b);
        !text.is_empty() && text.bytes().all(allowed)
    };
    for action in actions {
        let good = action == "*"
            || matches!(action.split_once(':'), Some((component, action))
                if part(component) && part(action));
        if !good {
            return Err(format!(
                "`{action}` is not an action like roundhouse:CallFunction"
            ));
        }
    }
    for resource in resources {
        let parts: Vec<&str> = resource.split(':').collect();
        let good = matches!(parts[..], [component, tenant, rest]
            if part(component)
                && (tenant.is_empty() || part(tenant) && !tenant.contains('*'))
                && rest.splitn(2, '/').all(part));
        if !good {
            return Err(format!(
                "`{resource}` is not a resource like roundhouse:shop:function/orders-*, \
                 with its tenant in full"
            ));
        }
    }
    if conditions.len() > MOST {
        return Err(format!("more than {MOST} conditions"));
    }
    for (fact, values) in conditions {
        size(fact, values.len())?;
    }
    Ok(())
}

fn size(what: &str, count: usize) -> Result<(), String> {
    match count {
        0 => Err(format!("`{what}` is empty")),
        1..=MOST => Ok(()),
        _ => Err(format!("`{what}` has more than {MOST} entries")),
    }
}

fn rule_of(name: &Name, applies_to: &AppliesTo, statement: &Statement) -> Value {
    let context = |attribute: &str| json!({".": {"left": {"Var": "context"}, "attr": attribute}});
    let entity = |name: &Name| json!({"type": "Name", "id": name.as_str()});
    let (action, resource) = (context("action"), context("resource"));
    let mut all = vec![any(&statement.actions, |pattern| like(&action, pattern))];
    all.push(match applies_to {
        AppliesTo::Resource(name) => {
            json!({"==": {"left": resource, "right": {"Value": name.as_str()}}})
        }
        _ => any(&statement.resources, |pattern| like(&resource, pattern)),
    });
    if !statement.principals.is_empty() {
        all.push(any(&statement.principals, |name| {
            let right = json!({"Value": {"__entity": entity(name)}});
            json!({"in": {"left": {"Var": "principal"}, "right": right}})
        }));
    }
    let facts = context("facts");
    for (fact, values) in &statement.conditions {
        let stated = json!({"has": {"left": facts, "attr": fact}});
        let value = json!({".": {"left": facts, "attr": fact}});
        let fits = any(values, |pattern| like(&value, pattern));
        all.push(match statement.effect {
            Effect::Allow => json!({"&&": {"left": stated, "right": fits}}),
            Effect::Deny => {
                json!({"||": {"left": {"!": {"arg": stated}}, "right": fits}})
            }
        });
    }
    let body = join("&&", all);
    let principal = match applies_to {
        AppliesTo::Holders => json!({"op": "in", "entity": entity(name)}),
        _ => json!({"op": "All"}),
    };
    json!({
        "effect": match statement.effect { Effect::Allow => "permit", Effect::Deny => "forbid" },
        "principal": principal,
        "action": {"op": "All"},
        "resource": {"op": "All"},
        "conditions": [{"kind": "when", "body": body}],
    })
}

fn any<T>(list: &[T], one: impl Fn(&T) -> Value) -> Value {
    join("||", list.iter().map(one).collect())
}

/// Joins in halves, so that a long list does not nest deeply. Nothing calls it without a part, and
/// that would fit nothing.
fn join(operator: &str, mut parts: Vec<Value>) -> Value {
    if parts.len() > 1 {
        let right = join(operator, parts.split_off(parts.len() / 2));
        let left = join(operator, parts);
        return json!({operator: {"left": left, "right": right}});
    }
    parts.pop().unwrap_or(json!({"Value": false}))
}

fn like(value: &Value, pattern: &str) -> Value {
    let mut parts = Vec::new();
    for (number, literal) in pattern.split('*').enumerate() {
        if number > 0 {
            parts.push(json!("Wildcard"));
        }
        if !literal.is_empty() {
            parts.push(json!({"Literal": literal}));
        }
    }
    json!({"like": {"left": value, "pattern": parts}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_that_fails_refuses() {
        let name = |text: &str| text.parse::<Name>().unwrap();
        let access = Access::default();
        let policy = json!({"applies_to": "holders", "statements": [
            {"effect": "allow", "actions": ["*"], "resources": ["*:shop:*"]},
        ]});
        let all = name("stationmaster:shop:policy/all");
        let policy: Policy = serde_json::from_value(policy).unwrap();
        access.set_policy(&all, &policy).unwrap();
        let (caller, resource) = (name("a:shop:b/c"), name("a:shop:d/e"));
        access.set_holds(&caller, [all]);
        let ask = Ask {
            caller: &caller,
            action: "a:Do",
            resource: &resource,
            facts: &[],
        };
        assert!(access.decide(&ask).allowed());
        // No policy can become such a rule. Cedar alone would allow the request.
        let broken = "forbid (principal, action, resource) when { context.missing == 1 };";
        let broken = CedarPolicy::parse(Some(PolicyId::new("broken")), broken).unwrap();
        let mut known = access.0.write().unwrap();
        let shop = known.tenants.get_mut("shop").unwrap();
        let policy = shop.policies.values_mut().next().unwrap();
        policy.rules.add(broken).unwrap();
        assert!(matches!(known.decide(&ask), Decision::Failed(_)));
    }
}
