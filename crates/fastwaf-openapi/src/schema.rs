//! Schema conversion into the arena.
//!
//! Inline subschemas are converted recursively with an explicit depth counter (bounded by the
//! document depth budget). A `$ref` never recurses: its target gets an arena slot keyed by the
//! canonical pointer and is queued; [`Ctx::drain_pending`] converts queued targets in a loop.
//! So recursive schemas become back references in the arena, and long chains of distinct
//! schemas cost queue entries, not stack frames.
//!
//! `$ref` siblings: in 2.0 and 3.0 they are ignored (a warning names ignored validation
//! keywords); in 3.1 a `$ref` with validation siblings becomes a node with the siblings'
//! constraints and the target in `allOf`. `x-fastwaf-*` siblings are honoured in every version
//! the same way, so a shared schema can be marked sensitive or exempt at one use site.

use fastwaf_core::diag::codes;
use fastwaf_ir::{
    Additional, ArrayC, Format, JsonLiteral, NumberC, NumericBound, ObjectC, PatternId, Schema,
    SchemaId, SchemaNode, SpecVersion, StringC, TypeSet,
};
use serde_json::{Map, Value};

use crate::import::{Ctx, ExtRaw, ExtScope, Fatal, check_ext_keys, has_fastwaf_ext, sorted};
use crate::pattern::{analyze_pattern, compile_pattern, translate_pattern};
use crate::pointer::{self, push};

const ANNOTATIONS: [&str; 12] = [
    "$ref",
    "$comment",
    "$id",
    "$schema",
    "description",
    "title",
    "summary",
    "example",
    "examples",
    "default",
    "deprecated",
    "externalDocs",
];

const UNSUPPORTED_31: [&str; 12] = [
    "if",
    "then",
    "else",
    "dependentSchemas",
    "dependentRequired",
    "unevaluatedProperties",
    "unevaluatedItems",
    "contains",
    "minContains",
    "maxContains",
    "$dynamicRef",
    "$recursiveRef",
];

/// Keys next to `$ref` that change validation (not annotations, not vendor extensions).
fn validation_siblings(map: &Map<String, Value>) -> Vec<&str> {
    let mut v: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !ANNOTATIONS.contains(k) && !k.starts_with("x-"))
        .collect();
    v.sort_unstable();
    v
}

fn f64_of(v: &Value) -> Option<f64> {
    v.as_f64()
}

impl<'a> Ctx<'a> {
    /// A schema object that is only a reference to another schema.
    fn is_pure_ref(&self, v: &Value) -> bool {
        let Some(map) = v.as_object() else {
            return false;
        };
        if !map.contains_key("$ref") || has_fastwaf_ext(map) {
            return false;
        }
        self.version != SpecVersion::Oas31 || validation_siblings(map).is_empty()
    }

    /// Reserves an arena slot.
    pub(crate) fn alloc(&mut self) -> Result<SchemaId, Fatal> {
        if self.schemas.len() >= self.opts.limits.max_schemas {
            self.diags.error(
                codes::SPEC_NODES,
                "/",
                format!("more than {} schemas", self.opts.limits.max_schemas),
            );
            return Err(Fatal);
        }
        let id = SchemaId(u32::try_from(self.schemas.len()).map_err(|_| Fatal)?);
        self.schemas.push(SchemaNode::True);
        Ok(id)
    }

    /// The shared accept-all node.
    pub(crate) fn true_id(&mut self) -> Result<SchemaId, Fatal> {
        if let Some(id) = self.true_id {
            return Ok(id);
        }
        let id = self.alloc()?;
        self.true_id = Some(id);
        Ok(id)
    }

    /// Wraps `id` in a node that carries parameter-level `x-fastwaf-*` flags.
    pub(crate) fn wrap_ext(&mut self, id: SchemaId, ext: &ExtRaw) -> Result<SchemaId, Fatal> {
        let skip = ext.skip_signatures == Some(true);
        let sensitive = ext.sensitive == Some(true);
        if !skip && !sensitive {
            return Ok(id);
        }
        let w = self.alloc()?;
        self.schemas[w.0 as usize] = SchemaNode::Schema(Box::new(Schema {
            all_of: vec![id],
            skip_signatures: skip,
            sensitive,
            ..Schema::default()
        }));
        Ok(w)
    }

    fn ref_id(&mut self, canonical: String) -> Result<SchemaId, Fatal> {
        if let Some(id) = self.ref_ids.get(&canonical) {
            return Ok(*id);
        }
        let id = self.alloc()?;
        self.ref_ids.insert(canonical.clone(), id);
        self.pending.push_back((id, canonical));
        Ok(id)
    }

    /// Resolves the `$ref` of a schema object to an arena id (accept-all on failure). The
    /// chain is followed through pure references, so the slot belongs to the first target
    /// with content.
    fn ref_target(&mut self, v: &Value, ptr: &str) -> Result<SchemaId, Fatal> {
        let first = std::cell::Cell::new(true);
        let target = self
            .follow(v, ptr, |cx, x| first.replace(false) || cx.is_pure_ref(x))
            .map(|(_, p)| p);
        match target {
            Some(canon) => self.ref_id(canon),
            None => self.true_id(),
        }
    }

    fn warn_ignored_siblings(&mut self, map: &Map<String, Value>, ptr: &str) {
        if self.version == SpecVersion::Oas31 {
            return;
        }
        let ignored = validation_siblings(map);
        if !ignored.is_empty() {
            self.diags.warn(
                codes::SPEC_UNSUPPORTED,
                ptr,
                format!(
                    "keywords next to $ref are ignored before OpenAPI 3.1: {}",
                    ignored.join(", ")
                ),
            );
        }
    }

    /// Converts a schema value at `ptr` and returns its arena id.
    pub(crate) fn schema(&mut self, v: &Value, ptr: &str, depth: usize) -> Result<SchemaId, Fatal> {
        if depth > self.opts.limits.max_depth {
            self.diags.error(
                codes::SPEC_DEPTH,
                ptr,
                format!("schema nesting deeper than {}", self.opts.limits.max_depth),
            );
            return Err(Fatal);
        }
        if self.is_pure_ref(v) {
            if let Some(map) = v.as_object() {
                self.warn_ignored_siblings(map, ptr);
            }
            return self.ref_target(v, ptr);
        }
        let id = self.alloc()?;
        let node = self.node(v, ptr, depth)?;
        self.schemas[id.0 as usize] = node;
        Ok(id)
    }

    /// Converts queued `$ref` targets until the queue is empty.
    pub(crate) fn drain_pending(&mut self) -> Result<(), Fatal> {
        while let Some((id, canon)) = self.pending.pop_front() {
            let root: &'a Value = self.root;
            let Some(v) = pointer::resolve_canonical(root, &canon) else {
                continue;
            };
            let node = self.node(v, &canon, 0)?;
            self.schemas[id.0 as usize] = node;
        }
        Ok(())
    }

    fn node(&mut self, v: &Value, ptr: &str, depth: usize) -> Result<SchemaNode, Fatal> {
        match v {
            Value::Bool(b) => {
                if self.version != SpecVersion::Oas31 {
                    self.diags.warn(
                        codes::SPEC_INVALID,
                        ptr,
                        "boolean schemas need OpenAPI 3.1; treated as true",
                    );
                    return Ok(SchemaNode::True);
                }
                Ok(if *b {
                    SchemaNode::True
                } else {
                    SchemaNode::False
                })
            }
            Value::Object(map) => {
                if map.contains_key("$ref") {
                    self.warn_ignored_siblings(map, ptr);
                    let target = self.ref_target(v, ptr)?;
                    let mut s =
                        self.keywords(map, ptr, depth, self.version != SpecVersion::Oas31)?;
                    s.all_of.insert(0, target);
                    return Ok(SchemaNode::Schema(Box::new(s)));
                }
                let s = self.keywords(map, ptr, depth, false)?;
                Ok(SchemaNode::Schema(Box::new(s)))
            }
            _ => {
                self.diags.warn(
                    codes::SPEC_INVALID,
                    ptr,
                    "schema must be an object; treated as true",
                );
                Ok(SchemaNode::True)
            }
        }
    }

    fn sub(
        &mut self,
        map: &Map<String, Value>,
        key: &str,
        ptr: &str,
        depth: usize,
    ) -> Result<Option<SchemaId>, Fatal> {
        match map.get(key) {
            Some(v) => Ok(Some(self.schema(v, &push(ptr, key), depth + 1)?)),
            None => Ok(None),
        }
    }

    fn sub_list(
        &mut self,
        map: &Map<String, Value>,
        key: &str,
        ptr: &str,
        depth: usize,
    ) -> Result<Vec<SchemaId>, Fatal> {
        let Some(v) = map.get(key) else {
            return Ok(Vec::new());
        };
        let kptr = push(ptr, key);
        let Some(items) = v.as_array() else {
            self.diags.warn(
                codes::SPEC_INVALID,
                &kptr,
                format!("{key} must be an array"),
            );
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            out.push(self.schema(item, &push(&kptr, &i.to_string()), depth + 1)?);
        }
        Ok(out)
    }

    fn uint(&mut self, map: &Map<String, Value>, key: &str, ptr: &str) -> Option<u64> {
        let v = map.get(key)?;
        if let Some(n) = v.as_u64() {
            return Some(n);
        }
        if let Some(f) = v.as_f64()
            && f >= 0.0
            && f.fract() == 0.0
            && f < 1.8e19
        {
            return Some(f as u64);
        }
        self.diags.warn(
            codes::SPEC_INVALID,
            &push(ptr, key),
            format!("{key} must be a non-negative integer; ignored"),
        );
        None
    }

    fn number(&mut self, map: &Map<String, Value>, key: &str, ptr: &str) -> Option<String> {
        let v = map.get(key)?;
        match v {
            Value::Number(n) => Some(n.to_string()),
            _ => {
                self.diags.warn(
                    codes::SPEC_INVALID,
                    &push(ptr, key),
                    format!("{key} must be a number; ignored"),
                );
                None
            }
        }
    }

    fn bound(
        &mut self,
        map: &Map<String, Value>,
        ptr: &str,
        plain: &str,
        exclusive: &str,
        lower: bool,
    ) -> Option<NumericBound> {
        let base = self.number(map, plain, ptr);
        let mut out = base.map(|value| NumericBound {
            value,
            exclusive: false,
        });
        match map.get(exclusive) {
            None => {}
            Some(Value::Bool(flag)) => {
                if self.version == SpecVersion::Oas31 {
                    self.diags.warn(
                        codes::SPEC_INVALID,
                        &push(ptr, exclusive),
                        format!("boolean {exclusive} is OpenAPI 3.0 syntax; applied as 3.0"),
                    );
                }
                if *flag {
                    match &mut out {
                        Some(b) => b.exclusive = true,
                        None => self.diags.warn(
                            codes::SPEC_INVALID,
                            &push(ptr, exclusive),
                            format!("{exclusive} without {plain}; ignored"),
                        ),
                    }
                }
            }
            Some(Value::Number(n)) => {
                if self.version != SpecVersion::Oas31 {
                    self.diags.warn(
                        codes::SPEC_INVALID,
                        &push(ptr, exclusive),
                        format!("numeric {exclusive} is OpenAPI 3.1 syntax; applied as 3.1"),
                    );
                }
                let ex = NumericBound {
                    value: n.to_string(),
                    exclusive: true,
                };
                out = match out {
                    None => Some(ex),
                    Some(b) => {
                        let bv = b.value.parse::<f64>().ok();
                        let ev = f64_of(&Value::Number(n.clone()));
                        let ex_stricter = match (bv, ev) {
                            (Some(bv), Some(ev)) => {
                                if lower {
                                    ev >= bv
                                } else {
                                    ev <= bv
                                }
                            }
                            _ => true,
                        };
                        Some(if ex_stricter { ex } else { b })
                    }
                };
            }
            Some(_) => self.diags.warn(
                codes::SPEC_INVALID,
                &push(ptr, exclusive),
                format!("{exclusive} must be a boolean or number; ignored"),
            ),
        }
        out
    }

    fn pattern(&mut self, source: &str, ptr: &str) -> Option<PatternId> {
        if let Some(cached) = self.pattern_by_source.get(source) {
            return *cached;
        }
        let limits = self.opts.limits.pattern_limits();
        let result = translate_pattern(source, &limits)
            .and_then(|t| compile_pattern(&t, &limits).map(|_| t));
        let id = match result {
            Ok(translated) => {
                if let Some(id) = self.pattern_by_translation.get(&translated) {
                    Some(*id)
                } else {
                    match u32::try_from(self.patterns.len()) {
                        Ok(n) => {
                            let id = PatternId(n);
                            self.pattern_info.push(analyze_pattern(&translated));
                            self.pattern_by_translation.insert(translated.clone(), id);
                            self.patterns.push(translated);
                            Some(id)
                        }
                        Err(_) => None,
                    }
                }
            }
            Err(e) => {
                self.stats.patterns_rejected += 1;
                self.lossy(
                    codes::SPEC_PATTERN_REJECTED,
                    ptr,
                    format!("pattern dropped: {e}"),
                );
                None
            }
        };
        self.pattern_by_source.insert(source.to_owned(), id);
        id
    }

    fn types(&mut self, map: &Map<String, Value>, ptr: &str, binary: &mut bool) -> TypeSet {
        let mut types = TypeSet::any();
        let Some(v) = map.get("type") else {
            return types;
        };
        let tptr = push(ptr, "type");
        let names: Vec<&Value> = match v {
            Value::String(_) => vec![v],
            Value::Array(items) => {
                if self.version != SpecVersion::Oas31 {
                    self.diags.warn(
                        codes::SPEC_INVALID,
                        &tptr,
                        "type arrays need OpenAPI 3.1; applied anyway",
                    );
                }
                items.iter().collect()
            }
            _ => {
                self.diags
                    .warn(codes::SPEC_INVALID, &tptr, "type must be a string or array");
                return types;
            }
        };
        for n in names {
            match n.as_str() {
                Some("file") if self.version == SpecVersion::Swagger20 => {
                    types.insert(TypeSet::STRING);
                    *binary = true;
                }
                Some("null") if self.version == SpecVersion::Oas30 => {
                    self.diags.warn(
                        codes::SPEC_INVALID,
                        &tptr,
                        "type null needs OpenAPI 3.1; use nullable",
                    );
                    types.insert(TypeSet::NULL);
                }
                Some(name) => match TypeSet::from_name(name) {
                    Some(t) => types.insert(t),
                    None => self.diags.warn(
                        codes::SPEC_INVALID,
                        &tptr,
                        format!("unknown type {name}; ignored"),
                    ),
                },
                None => self
                    .diags
                    .warn(codes::SPEC_INVALID, &tptr, "type names must be strings"),
            }
        }
        types
    }

    fn keywords(
        &mut self,
        map: &Map<String, Value>,
        ptr: &str,
        depth: usize,
        ext_only: bool,
    ) -> Result<Schema, Fatal> {
        let ext = check_ext_keys(self, map, ptr, ExtScope::Schema);
        let mut s = Schema {
            skip_signatures: ext.skip_signatures == Some(true),
            sensitive: ext.sensitive == Some(true),
            ..Schema::default()
        };
        if ext_only {
            return Ok(s);
        }
        let v31 = self.version == SpecVersion::Oas31;

        let mut binary = false;
        s.types = self.types(map, ptr, &mut binary);
        let nullable_key = if self.version == SpecVersion::Swagger20 {
            "x-nullable"
        } else {
            "nullable"
        };
        if let Some(n) = map.get(nullable_key) {
            if v31 {
                self.diags.warn(
                    codes::SPEC_INVALID,
                    &push(ptr, nullable_key),
                    "nullable is OpenAPI 3.0 syntax; applied as 3.0",
                );
            }
            if n.as_bool() == Some(true) && !s.types.is_any() {
                s.types.insert(TypeSet::NULL);
            }
        }

        if let Some(e) = map.get("enum") {
            match e.as_array() {
                Some(items) => {
                    s.enum_values = Some(items.iter().map(JsonLiteral::from_value).collect());
                }
                None => self.diags.warn(
                    codes::SPEC_INVALID,
                    &push(ptr, "enum"),
                    "enum must be an array; ignored",
                ),
            }
        }
        if let Some(c) = map.get("const") {
            if v31 {
                s.const_value = Some(JsonLiteral::from_value(c));
            } else {
                self.diags.warn(
                    codes::SPEC_UNSUPPORTED,
                    &push(ptr, "const"),
                    "const needs OpenAPI 3.1; ignored",
                );
            }
        }

        let mut string = StringC {
            min_len: self.uint(map, "minLength", ptr),
            max_len: self.uint(map, "maxLength", ptr),
            ..StringC::default()
        };
        if let Some(p) = map.get("pattern") {
            match p.as_str() {
                Some(src) => string.pattern = self.pattern(src, &push(ptr, "pattern")),
                None => self.diags.warn(
                    codes::SPEC_INVALID,
                    &push(ptr, "pattern"),
                    "pattern must be a string; ignored",
                ),
            }
        }
        if binary {
            string.format = Some(Format::Binary);
        } else if let Some(f) = map.get("format") {
            match f.as_str().map(|n| (n, Format::from_name(n))) {
                Some((_, Some(fmt))) => string.format = Some(fmt),
                Some((name, None)) => self.diags.warn(
                    codes::SPEC_UNKNOWN_FORMAT,
                    &push(ptr, "format"),
                    format!("unknown format {name}; ignored"),
                ),
                None => self.diags.warn(
                    codes::SPEC_INVALID,
                    &push(ptr, "format"),
                    "format must be a string; ignored",
                ),
            }
        }
        if string != StringC::default() {
            s.string = Some(string);
        }

        let number = NumberC {
            minimum: self.bound(map, ptr, "minimum", "exclusiveMinimum", true),
            maximum: self.bound(map, ptr, "maximum", "exclusiveMaximum", false),
            multiple_of: match self.number(map, "multipleOf", ptr) {
                Some(m) if m.parse::<f64>().is_ok_and(|f| f > 0.0) => Some(m),
                Some(_) => {
                    self.diags.warn(
                        codes::SPEC_INVALID,
                        &push(ptr, "multipleOf"),
                        "multipleOf must be greater than 0; ignored",
                    );
                    None
                }
                None => None,
            },
        };
        if number != NumberC::default() {
            s.number = Some(number);
        }

        let mut array = ArrayC::default();
        match map.get("items") {
            Some(Value::Array(_)) => {
                if v31 {
                    self.diags.warn(
                        codes::SPEC_INVALID,
                        &push(ptr, "items"),
                        "array-form items is not 2020-12; read as prefixItems",
                    );
                }
                array.prefix_items = self.sub_list(map, "items", ptr, depth)?;
                if let Some(extra) = map.get("additionalItems") {
                    array.items =
                        Some(self.schema(extra, &push(ptr, "additionalItems"), depth + 1)?);
                }
            }
            Some(_) => {
                if v31 && map.contains_key("prefixItems") {
                    array.prefix_items = self.sub_list(map, "prefixItems", ptr, depth)?;
                }
                array.items = self.sub(map, "items", ptr, depth)?;
            }
            None => {
                if v31 {
                    array.prefix_items = self.sub_list(map, "prefixItems", ptr, depth)?;
                }
            }
        }
        array.min_items = self.uint(map, "minItems", ptr);
        array.max_items = self.uint(map, "maxItems", ptr);
        array.unique_items = map.get("uniqueItems").and_then(Value::as_bool) == Some(true);
        if array != ArrayC::default() {
            s.array = Some(array);
        }

        let mut object = ObjectC::default();
        let mut has_object = false;
        if let Some(p) = map.get("properties") {
            has_object = true;
            let pptr = push(ptr, "properties");
            match p.as_object() {
                Some(props) => {
                    for (name, sub) in sorted(props) {
                        let id = self.schema(sub, &push(&pptr, name), depth + 1)?;
                        object.properties.insert(name.clone(), id);
                    }
                }
                None => self
                    .diags
                    .warn(codes::SPEC_INVALID, &pptr, "properties must be an object"),
            }
        }
        if let Some(r) = map.get("required") {
            match r.as_array() {
                Some(items) => {
                    has_object = true;
                    for item in items {
                        match item.as_str() {
                            Some(n) => {
                                object.required.insert(n.to_owned());
                            }
                            None => self.diags.warn(
                                codes::SPEC_INVALID,
                                &push(ptr, "required"),
                                "required names must be strings",
                            ),
                        }
                    }
                }
                None => self.diags.warn(
                    codes::SPEC_INVALID,
                    &push(ptr, "required"),
                    "required must be an array of names; ignored",
                ),
            }
        }
        if let Some(a) = map.get("additionalProperties") {
            has_object = true;
            object.additional = match a {
                Value::Bool(true) => Additional::Allow,
                Value::Bool(false) => Additional::Deny,
                other => Additional::Schema(self.schema(
                    other,
                    &push(ptr, "additionalProperties"),
                    depth + 1,
                )?),
            };
        }
        if let Some(pp) = map.get("patternProperties") {
            let ppptr = push(ptr, "patternProperties");
            if !v31 {
                self.diags.warn(
                    codes::SPEC_UNSUPPORTED,
                    &ppptr,
                    "patternProperties needs OpenAPI 3.1; ignored",
                );
            } else if let Some(entries) = pp.as_object() {
                has_object = true;
                for (pat, sub) in sorted(entries) {
                    let eptr = push(&ppptr, pat);
                    let Some(pid) = self.pattern(pat, &eptr) else {
                        continue;
                    };
                    let id = self.schema(sub, &eptr, depth + 1)?;
                    object.pattern_properties.push((pid, id));
                }
            } else {
                self.diags.warn(
                    codes::SPEC_INVALID,
                    &ppptr,
                    "patternProperties must be an object",
                );
            }
        }
        if v31 && let Some(pn) = map.get("propertyNames") {
            has_object = true;
            object.property_names =
                Some(self.schema(pn, &push(ptr, "propertyNames"), depth + 1)?);
        }
        object.min_properties = self.uint(map, "minProperties", ptr);
        object.max_properties = self.uint(map, "maxProperties", ptr);
        if has_object || object != ObjectC::default() {
            s.object = Some(object);
        }

        s.all_of = self.sub_list(map, "allOf", ptr, depth)?;
        s.any_of = self.sub_list(map, "anyOf", ptr, depth)?;
        s.one_of = self.sub_list(map, "oneOf", ptr, depth)?;
        s.not = self.sub(map, "not", ptr, depth)?;
        s.read_only = map.get("readOnly").and_then(Value::as_bool) == Some(true);
        s.write_only = map.get("writeOnly").and_then(Value::as_bool) == Some(true);
        s.discriminator = match map.get("discriminator") {
            Some(Value::String(name)) => Some(name.clone()),
            Some(Value::Object(d)) => d
                .get("propertyName")
                .and_then(Value::as_str)
                .map(str::to_owned),
            _ => None,
        };

        if v31 {
            let unsupported: Vec<&str> = UNSUPPORTED_31
                .iter()
                .copied()
                .filter(|k| map.contains_key(*k))
                .collect();
            if !unsupported.is_empty() {
                self.diags.warn(
                    codes::SPEC_UNSUPPORTED,
                    ptr,
                    format!("keywords not enforced: {}", unsupported.join(", ")),
                );
            }
        }
        Ok(s)
    }

    /// Fixes for the imported side and derived flags after the arena is complete: `required`
    /// names of `readOnly` properties (of `writeOnly` ones for responses) are dropped, and
    /// `free_text` is derived.
    pub(crate) fn post_passes(&mut self) {
        let responses = self.responses.is_some();
        let other_side: Vec<bool> = self
            .schemas
            .iter()
            .map(|n| {
                matches!(n, SchemaNode::Schema(s)
                    if if responses { s.write_only } else { s.read_only })
            })
            .collect();
        let strict: Vec<bool> = self.pattern_info.iter().map(|i| i.is_strict()).collect();
        for node in &mut self.schemas {
            let SchemaNode::Schema(s) = node else {
                continue;
            };
            if let Some(o) = &mut s.object {
                let props = &o.properties;
                o.required.retain(|name| {
                    !props
                        .get(name)
                        .is_some_and(|id| other_side.get(id.0 as usize).copied().unwrap_or(false))
                });
            }
            s.free_text = crate::pattern::derive_free_text(s, &strict);
        }
    }
}
