//! The endpoints an API was seen to have. A pod keeps one [`Inventory`] in memory; the
//! inventories of several pods add up. It holds names, types and counts, never a value.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};

use crate::shape::{Shape, is_identifier};

/// Segments of a path that is recorded.
const MAX_SEGMENTS: usize = 16;
/// Names at one place of a path that are told apart; with more they are a parameter.
const MAX_NAMES: usize = 32;
/// Hosts kept for a route, and the length of a name in DNS.
const MAX_HOSTS: usize = 16;
const MAX_HOST: usize = 253;
/// Query parameters and media types kept for an endpoint.
const MAX_QUERY: usize = 64;
const MAX_MEDIA: usize = 8;
/// Endpoints, parameters and body members of a process.
const ROOM: usize = 50_000;
/// Of these, what one route may take.
const ROUTE_ROOM: usize = 10_000;

/// Place of an identifier in a path.
pub const ID: &str = "{id}";
/// Place of a name with many values in a path.
pub const NAME: &str = "{name}";

/// One answered request.
#[derive(Clone, Debug, Default)]
pub struct Observation {
    /// Route of the gateway.
    pub route: String,
    /// Host.
    pub host: String,
    /// Path without the query.
    pub path: String,
    /// Method.
    pub method: String,
    /// What it adds to its endpoint.
    pub endpoint: Endpoint,
}

/// What was seen of one method on one path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Endpoint {
    /// Requests.
    pub requests: u64,
    /// Unix milliseconds of the first and the last one.
    pub first_seen_ms: u64,
    /// See `first_seen_ms`.
    pub last_seen_ms: u64,
    /// Requests by answered status.
    pub statuses: BTreeMap<u16, u64>,
    /// Requests by the kind of credentials: `bearer`, `basic`, `authorization`, `apiKey`,
    /// `cookie` or `none`.
    pub credentials: BTreeMap<String, u64>,
    /// Requests that the OpenAPI document of the policy does not describe; `None` without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undocumented: Option<u64>,
    /// Query parameters.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, Shape>,
    /// Request bodies by media type.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub bodies: BTreeMap<String, Shape>,
    /// Media types of the answers.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub answers: BTreeSet<String>,
}

fn add<K: Ord>(to: &mut BTreeMap<K, u64>, from: BTreeMap<K, u64>) {
    for (k, n) in from {
        let v = to.entry(k).or_default();
        *v = v.saturating_add(n);
    }
}

fn add_shapes(
    to: &mut BTreeMap<String, Shape>,
    from: BTreeMap<String, Shape>,
    max: usize,
    room: &mut usize,
) {
    for (k, s) in from {
        if let Some(t) = to.get_mut(&k) {
            t.merge(s, room);
        } else if to.len() < max && *room > 0 {
            *room -= 1;
            let mut t = Shape::default();
            t.merge(s, room);
            to.insert(k, t);
        }
    }
}

impl Endpoint {
    fn merge(&mut self, o: Endpoint, room: &mut usize) {
        self.first_seen_ms = match self.requests {
            0 => o.first_seen_ms,
            _ => self.first_seen_ms.min(o.first_seen_ms),
        };
        self.last_seen_ms = self.last_seen_ms.max(o.last_seen_ms);
        self.requests = self.requests.saturating_add(o.requests);
        add(&mut self.statuses, o.statuses);
        add(&mut self.credentials, o.credentials);
        if let Some(n) = o.undocumented {
            *self.undocumented.get_or_insert(0) += n;
        }
        add_shapes(&mut self.query, o.query, MAX_QUERY, room);
        add_shapes(&mut self.bodies, o.bodies, MAX_MEDIA, room);
        for a in o.answers {
            if self.answers.len() < MAX_MEDIA {
                self.answers.insert(a);
            }
        }
    }
}

/// One place in the paths of a route.
#[derive(Clone, Debug, Default)]
struct Node {
    methods: BTreeMap<String, Endpoint>,
    names: BTreeMap<String, Node>,
    id: Option<Box<Node>>,
    /// All names together, once there were too many.
    name: Option<Box<Node>>,
}

impl Node {
    fn merge(&mut self, o: Node, room: &mut usize) {
        for (m, e) in o.methods {
            self.methods.entry(m).or_default().merge(e, room);
        }
        if let Some(n) = o.id {
            self.id.get_or_insert_default().merge(*n, room);
        }
        if let Some(n) = o.name {
            self.collapse(room).merge(*n, room);
        }
        for (k, n) in o.names {
            self.child(&k, room).merge(n, room);
        }
    }

    fn collapse(&mut self, room: &mut usize) -> &mut Node {
        let names = std::mem::take(&mut self.names);
        let all = self.name.get_or_insert_default();
        for n in names.into_values() {
            all.merge(n, room);
        }
        all
    }

    fn child(&mut self, segment: &str, room: &mut usize) -> &mut Node {
        if segment == ID {
            return self.id.get_or_insert_default();
        }
        let full = self.names.len() == MAX_NAMES && !self.names.contains_key(segment);
        if segment == NAME || self.name.is_some() || full {
            return self.collapse(room);
        }
        if is_identifier(segment) {
            return self.id.get_or_insert_default();
        }
        self.names.entry(segment.to_owned()).or_default()
    }

    /// The endpoint, if the path was seen before.
    fn find(&self, segments: &[&str], method: &str) -> bool {
        let Some((s, rest)) = segments.split_first() else {
            return self.methods.contains_key(method);
        };
        let next = match self.names.get(*s) {
            Some(n) => Some(n),
            None if self.name.is_some() => self.name.as_deref(),
            None if is_identifier(s) => self.id.as_deref(),
            None => None,
        };
        next.is_some_and(|n| n.find(rest, method))
    }

    fn list(self, path: &str, out: &mut Vec<(String, String, Endpoint)>) {
        for (m, e) in self.methods {
            let path = if path.is_empty() { "/" } else { path };
            out.push((path.to_owned(), m, e));
        }
        let names = self.names.into_iter();
        let params = [(ID, self.id), (NAME, self.name)];
        for (k, n) in names.chain(
            params
                .into_iter()
                .filter_map(|(k, n)| Some((k.to_owned(), *n?))),
        ) {
            n.list(&format!("{path}/{k}"), out);
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Route {
    hosts: BTreeSet<String>,
    root: Node,
    used: usize,
}

impl Route {
    fn host(&mut self, host: String) {
        if !host.is_empty() && host.len() <= MAX_HOST && self.hosts.len() < MAX_HOSTS {
            self.hosts.insert(host);
        }
    }
}

/// The endpoints of a process or of several.
#[derive(Clone, Debug)]
pub struct Inventory {
    routes: BTreeMap<String, Route>,
    room: usize,
    dropped: u64,
}

impl Default for Inventory {
    fn default() -> Self {
        Inventory {
            routes: BTreeMap::new(),
            room: ROOM,
            dropped: 0,
        }
    }
}

/// An [`Inventory`] as JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    /// Endpoints.
    pub endpoints: Vec<Listed>,
    /// Hosts by route.
    #[serde(default)]
    pub hosts: BTreeMap<String, BTreeSet<String>>,
    /// Requests that were not recorded because there was no room.
    #[serde(default)]
    pub dropped: u64,
}

/// One endpoint of a [`Listing`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listed {
    /// Route of the gateway.
    pub route: String,
    /// Method.
    pub method: String,
    /// Path with [`ID`] and [`NAME`].
    pub path: String,
    /// What was seen.
    #[serde(rename = "seen")]
    pub endpoint: Endpoint,
}

impl Inventory {
    /// Adds an answered request. Answers that say there is no such endpoint do not make one, so
    /// that a scanner does not fill the inventory.
    pub fn record(&mut self, o: Observation) {
        let missing = o
            .endpoint
            .statuses
            .keys()
            .all(|s| matches!(s, 404 | 405 | 501));
        if missing && !self.knows(&o) {
            return;
        }
        self.add(o);
    }

    fn knows(&self, o: &Observation) -> bool {
        self.routes
            .get(&o.route)
            .is_some_and(|r| r.root.find(&segments(&o.path), &o.method))
    }

    fn add(&mut self, o: Observation) {
        let path = segments(&o.path);
        let known = self.knows(&o);
        let used = self.routes.get(&o.route).map_or(0, |r| r.used);
        let start = self.room.min(ROUTE_ROOM.saturating_sub(used));
        if !known && (start < path.len() + 1 || path.len() > MAX_SEGMENTS) {
            self.dropped = self.dropped.saturating_add(o.endpoint.requests);
            return;
        }
        let mut room = start;
        if !known {
            room -= path.len() + 1;
        }
        let route = self.routes.entry(o.route).or_default();
        route.host(o.host);
        let mut node = &mut route.root;
        for s in path {
            node = node.child(s, &mut room);
        }
        node.methods
            .entry(o.method)
            .or_default()
            .merge(o.endpoint, &mut room);
        route.used += start - room;
        self.room -= start - room;
    }

    /// Adds the endpoints of another process.
    pub fn extend(&mut self, l: Listing) {
        self.dropped = self.dropped.saturating_add(l.dropped);
        for e in l.endpoints {
            self.add(Observation {
                route: e.route,
                host: String::new(),
                path: e.path,
                method: e.method,
                endpoint: e.endpoint,
            });
        }
        for (route, hosts) in l.hosts {
            if let Some(r) = self.routes.get_mut(&route) {
                hosts.into_iter().for_each(|h| r.host(h));
            }
        }
    }

    /// The endpoints by route and path.
    pub fn listing(&self) -> Listing {
        let mut endpoints = Vec::new();
        for (route, r) in &self.routes {
            let mut found = Vec::new();
            r.root.clone().list("", &mut found);
            found.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
            endpoints.extend(found.into_iter().map(|(path, method, endpoint)| Listed {
                route: route.clone(),
                method,
                path,
                endpoint,
            }));
        }
        Listing {
            endpoints,
            hosts: self
                .routes
                .iter()
                .map(|(route, r)| (route.clone(), r.hosts.clone()))
                .collect(),
            dropped: self.dropped,
        }
    }
}

fn segments(path: &str) -> Vec<&str> {
    let path = path.strip_prefix('/').unwrap_or(path);
    if path.is_empty() {
        return Vec::new();
    }
    path.split('/').collect()
}

fn process() -> &'static Mutex<Inventory> {
    static I: OnceLock<Mutex<Inventory>> = OnceLock::new();
    I.get_or_init(Mutex::default)
}

/// Adds a request to the inventory of this process.
pub fn record(o: Observation) {
    process()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .record(o);
}

/// The inventory of this process.
pub fn listing() -> Listing {
    let copy = process()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    copy.listing()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(path: &str, status: u16) -> Observation {
        Observation {
            route: "httproute/shop/api".into(),
            host: "shop.example.com".into(),
            path: path.into(),
            method: "GET".into(),
            endpoint: Endpoint {
                requests: 1,
                first_seen_ms: 5,
                last_seen_ms: 5,
                statuses: BTreeMap::from([(status, 1)]),
                query: BTreeMap::from([("page".to_owned(), Shape::text("2"))]),
                ..Endpoint::default()
            },
        }
    }

    fn paths(i: &Inventory) -> Vec<(String, u64)> {
        i.listing()
            .endpoints
            .into_iter()
            .map(|e| (e.path, e.endpoint.requests))
            .collect()
    }

    fn list(v: &[(&str, u64)]) -> Vec<(String, u64)> {
        v.iter().map(|(p, n)| ((*p).to_owned(), *n)).collect()
    }

    #[test]
    fn identifiers_and_many_names_become_parameters() {
        let mut i = Inventory::default();
        for p in ["/", "/users/1/orders", "/users/2/orders", "/users/me"] {
            i.record(seen(p, 200));
        }
        assert_eq!(
            paths(&i),
            list(&[("/", 1), ("/users/me", 1), ("/users/{id}/orders", 2)])
        );
        for a in 'a'..='z' {
            for b in ["x", "y"] {
                i.record(seen(&format!("/tags/{a}{b}"), 200));
            }
        }
        assert_eq!(paths(&i)[1], ("/tags/{name}".to_owned(), 52));
    }

    #[test]
    fn a_missing_page_makes_no_endpoint() {
        let mut i = Inventory::default();
        i.record(seen("/wp-admin", 404));
        assert!(paths(&i).is_empty());
        i.record(seen("/cart/1", 200));
        i.record(seen("/cart/2", 404));
        let l = i.listing();
        assert_eq!(l.endpoints.len(), 1);
        assert_eq!(
            l.endpoints[0].endpoint.statuses,
            BTreeMap::from([(200, 1), (404, 1)])
        );
    }

    #[test]
    fn inventories_of_pods_add_up() {
        let (mut a, mut b) = (Inventory::default(), Inventory::default());
        for n in 0..40 {
            a.record(seen(&format!("/tags/t{}", "x".repeat(n)), 200));
        }
        b.record(seen("/tags/other", 200));
        b.record(seen("/users/9", 200));
        for (mut x, y) in [(a.clone(), &b), (b.clone(), &a)] {
            let text = serde_json::to_string(&y.listing()).unwrap();
            x.extend(serde_json::from_str(&text).unwrap());
            assert_eq!(paths(&x), list(&[("/tags/{name}", 41), ("/users/{id}", 1)]));
            let l = x.listing();
            assert!(l.hosts["httproute/shop/api"].contains("shop.example.com"));
            assert_eq!(l.endpoints[0].endpoint.query["page"].integers, 41);
        }
    }

    #[test]
    fn the_size_is_bounded() {
        let mut i = Inventory {
            room: 6,
            ..Inventory::default()
        };
        for p in ["/a/b", "/c/d", "/e/f"] {
            i.record(seen(p, 200));
        }
        assert_eq!(paths(&i).len(), 1, "{:?}", paths(&i));
        assert_eq!(i.listing().dropped, 2);
        i.record(seen("/a/b", 200));
        assert_eq!(paths(&i), list(&[("/a/b", 2)]));
        let mut i = Inventory::default();
        i.record(seen(&"/a".repeat(17), 200));
        assert_eq!((paths(&i).len(), i.listing().dropped), (0, 1));
    }
    #[test]
    fn one_route_leaves_room_for_the_others() {
        let mut i = Inventory::default();
        for n in 0..ROUTE_ROOM {
            i.record(seen(&format!("/x{}/y{}", n % 40, n), 200));
        }
        let used = i.routes["httproute/shop/api"].used;
        assert!(used <= ROUTE_ROOM, "{used}");
        let mut other = seen("/a", 200);
        other.route = "httproute/shop/other".into();
        i.record(other);
        assert!(i.routes.contains_key("httproute/shop/other"));
    }
}
