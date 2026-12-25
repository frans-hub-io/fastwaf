//! What costs need from a schema: the fields of every type, whether they are lists, and their
//! types.

use std::collections::HashMap;

use apollo_parser::Parser;
use apollo_parser::cst::{self, CstNode, Definition, FieldsDefinition};

/// Tokens of a schema at most.
const MAX_TOKENS: usize = 2_000_000;

#[derive(Debug, Default)]
pub(super) struct Schema {
    types: HashMap<String, HashMap<String, FieldType>>,
    pub(super) query: String,
    pub(super) mutation: String,
    pub(super) subscription: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct FieldType {
    pub(super) name: String,
    pub(super) list: bool,
}

fn field_type(ty: &cst::Type) -> Option<FieldType> {
    match ty {
        cst::Type::NamedType(n) => Some(FieldType {
            name: n.name()?.text().to_string(),
            list: false,
        }),
        cst::Type::ListType(l) => field_type(&l.ty()?).map(|t| FieldType { list: true, ..t }),
        cst::Type::NonNullType(n) => match (n.named_type(), n.list_type()) {
            (Some(n), _) => field_type(&cst::Type::NamedType(n)),
            (None, Some(l)) => field_type(&cst::Type::ListType(l)),
            _ => None,
        },
    }
}

impl Schema {
    pub(super) fn parse(sdl: &str) -> Result<Self, String> {
        let tree = Parser::new(sdl).token_limit(MAX_TOKENS).parse();
        if let Some(e) = tree.errors().next() {
            return Err(format!("{} at byte {}", e.message(), e.index()));
        }
        let mut s = Schema {
            query: "Query".into(),
            mutation: "Mutation".into(),
            subscription: "Subscription".into(),
            ..Schema::default()
        };
        for d in tree.document().definitions() {
            match d {
                Definition::SchemaDefinition(d) => {
                    s.roots(d.root_operation_type_definitions());
                }
                Definition::SchemaExtension(d) => s.roots(d.root_operation_type_definitions()),
                Definition::ObjectTypeDefinition(d) => s.add(d.name(), d.fields_definition()),
                Definition::ObjectTypeExtension(d) => s.add(d.name(), d.fields_definition()),
                Definition::InterfaceTypeDefinition(d) => s.add(d.name(), d.fields_definition()),
                Definition::InterfaceTypeExtension(d) => s.add(d.name(), d.fields_definition()),
                Definition::UnionTypeDefinition(d) => s.add(d.name(), None),
                Definition::OperationDefinition(_) | Definition::FragmentDefinition(_) => {
                    return Err("operations do not belong in a schema".into());
                }
                _ => {}
            }
        }
        if !s.types.contains_key(&s.query) {
            return Err(format!("the query type {} is missing", s.query));
        }
        Ok(s)
    }

    fn roots(&mut self, all: cst::CstChildren<cst::RootOperationTypeDefinition>) {
        for r in all {
            let (Some(op), Some(name)) =
                (r.operation_type(), r.named_type().and_then(|n| n.name()))
            else {
                continue;
            };
            let name = name.text().to_string();
            match op.syntax().text().to_string().trim() {
                "query" => self.query = name,
                "mutation" => self.mutation = name,
                _ => self.subscription = name,
            }
        }
    }

    fn add(&mut self, name: Option<cst::Name>, fields: Option<FieldsDefinition>) {
        let Some(name) = name else { return };
        let into = self.types.entry(name.text().to_string()).or_default();
        for f in fields.into_iter().flat_map(|f| f.field_definitions()) {
            if let (Some(name), Some(ty)) = (f.name(), f.ty().as_ref().and_then(field_type)) {
                into.insert(name.text().to_string(), ty);
            }
        }
    }

    /// The field, or `None` when the type is known and has no such field; `Err` when the type is
    /// not known.
    pub(super) fn field(&self, ty: &str, field: &str) -> Result<Option<&FieldType>, ()> {
        self.types.get(ty).map(|t| t.get(field)).ok_or(())
    }
}
