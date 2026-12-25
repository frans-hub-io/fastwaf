//! The response side of the importer.

use fastwaf_ir::SchemaNode;
use fastwaf_openapi::{ImportOptions, import, import_responses};

const SPEC: &str = r##"
openapi: 3.0.3
info: {title: orders, version: "1"}
paths:
  /orders/{id}:
    get:
      operationId: getOrder
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: {$ref: "#/components/schemas/Order"}
        4xx:
          $ref: "#/components/responses/Problem"
        default: {description: other}
        teapot: {description: not a status}
components:
  responses:
    Problem:
      description: problem
      content:
        application/problem+json: {schema: {type: object}}
  schemas:
    Order:
      type: object
      required: [id, secret]
      properties:
        id: {type: integer, readOnly: true}
        secret: {type: string, writeOnly: true}
"##;

#[test]
fn responses_are_a_model_of_their_own() {
    let opts = ImportOptions::new("orders");
    let (model, diags) = import_responses(SPEC.as_bytes(), &opts).expect("import");
    assert!(model.is_consistent());
    let r = &model.operations["getOrder"];
    let status: Vec<&str> = r.iter().map(|r| r.status.as_str()).collect();
    assert_eq!(status, ["200", "4XX", "default"]);
    assert_eq!(r[1].content.len(), 1);
    assert!(r[2].content.is_empty());
    assert_eq!(diags.len(), 1, "{diags:?}");

    let SchemaNode::Schema(order) = &model.schemas[r[0].content[0].1.0 as usize] else {
        panic!("schema expected")
    };
    let required = &order.object.as_ref().expect("object").required;
    assert!(required.contains("id") && !required.contains("secret"));
}

#[test]
fn the_request_model_does_not_change() {
    let with = import(SPEC.as_bytes(), &ImportOptions::new("orders")).expect("import");
    assert_eq!(with.spec.operations[0].id, "getOrder");
    assert_eq!(with.spec.operations[0].params.len(), 1);
    assert_eq!(with.spec.schemas.len(), 1);
}
