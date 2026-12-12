//! Readable assertions on the petstore import (the golden files hold the full output).

use fastwaf_core::Mode;
use fastwaf_ir::{Additional, Format, ParamIn, SchemaNode, Style, TypeSet};
use fastwaf_openapi::{ImportOptions, derive_free_text, import};

fn petstore() -> fastwaf_openapi::Imported {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/petstore-3.1.yaml"
    ))
    .unwrap();
    import(&bytes, &ImportOptions::new("petstore")).unwrap()
}

fn schema(spec: &fastwaf_ir::ApiSpec, id: fastwaf_ir::SchemaId) -> &fastwaf_ir::Schema {
    match &spec.schemas[id.0 as usize] {
        SchemaNode::Schema(s) => s,
        other => panic!("not a schema: {other:?}"),
    }
}

#[test]
fn petstore_semantics() {
    let imported = petstore();
    let spec = &imported.spec;
    assert_eq!(spec.servers.len(), 1);
    assert_eq!(spec.servers[0].hosts, ["api.example.com"]);
    assert_eq!(spec.servers[0].base_path, "/v1");

    let list = spec.operations.iter().find(|o| o.id == "listPets").unwrap();
    assert_eq!(list.template, "/pets");
    assert_eq!(list.security.len(), 1);
    assert_eq!(list.security[0][0].scheme, "api_key");
    let tags = list.params.iter().find(|p| p.name == "tags").unwrap();
    assert_eq!((tags.style, tags.explode), (Style::Form, true));
    let rid = list
        .params
        .iter()
        .find(|p| p.name == "x-request-id")
        .unwrap();
    assert_eq!(rid.location, ParamIn::Header);
    let rid_schema = schema(spec, rid.schema);
    assert_eq!(
        rid_schema.string.as_ref().unwrap().format,
        Some(Format::Uuid)
    );
    assert!(!rid_schema.free_text, "uuid strings are not free text");

    let create = spec
        .operations
        .iter()
        .find(|o| o.id == "createPet")
        .unwrap();
    assert_eq!(create.ext.mode, Some(Mode::Strict));
    assert_eq!(create.ext.max_body, Some(64 * 1024));
    let body = create.body.as_ref().unwrap();
    assert!(body.required);
    let pet = schema(spec, body.content[0].1);
    let obj = pet.object.as_ref().unwrap();
    assert_eq!(obj.additional, Additional::Deny);
    assert!(
        !obj.required.contains("id"),
        "readOnly id is not required on the request side"
    );
    assert!(obj.required.contains("name"));
    let tag = schema(spec, obj.properties["tag"]);
    assert_eq!(tag.types, TypeSet::STRING.union(TypeSet::NULL));
    let age = schema(spec, obj.properties["age"]);
    let min = age.number.as_ref().unwrap().minimum.as_ref().unwrap();
    assert_eq!((min.value.as_str(), min.exclusive), ("0", true));
    let owner = schema(spec, obj.properties["owner"]);
    let pets = schema(spec, owner.object.as_ref().unwrap().properties["pets"]);
    assert_eq!(
        pets.array.as_ref().unwrap().items,
        Some(body.content[0].1),
        "recursion is an arena back reference"
    );
    let email = schema(spec, owner.object.as_ref().unwrap().properties["email"]);
    assert!(email.sensitive);

    let show = spec
        .operations
        .iter()
        .find(|o| o.id == "showPetById")
        .unwrap();
    assert_eq!(show.ext.rate_limit.as_deref(), Some("per-client"));
    let pet_id = schema(spec, show.params[0].schema);
    let pid = pet_id.string.as_ref().unwrap().pattern.unwrap();
    assert!(imported.pattern_info[pid.0 as usize].is_strict());
    assert!(!pet_id.free_text);
    let strict: Vec<bool> = imported
        .pattern_info
        .iter()
        .map(|i| i.is_strict())
        .collect();
    assert!(!derive_free_text(pet_id, &strict));

    let delete = spec
        .operations
        .iter()
        .find(|o| o.id == "deletePet")
        .unwrap();
    assert!(delete.security.is_empty());
    let upload = spec
        .operations
        .iter()
        .find(|o| o.id == "uploadPhoto")
        .unwrap();
    assert!(upload.ext.skip_signatures);
    assert_eq!(imported.stats.skip_signatures, 1);
    assert_eq!(
        upload.body.as_ref().unwrap().content[0].0.to_string(),
        "multipart/form-data"
    );
}
