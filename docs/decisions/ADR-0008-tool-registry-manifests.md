# ADR-0008: Tools exist only through reviewed manifests

- Status: Accepted
- Date: 2026-12-13

## Context
Spec sections 8 and 12 want every tool call to go through the Tool Gateway
with schema validation, authorization, idempotency and limits. The gateway
needs one reviewed source of truth for what a tool is and what it may do.

## Decision
1. Tools are declared in `configs/tools/*.yaml`, reviewed like code. There is
   no runtime discovery: a tool without a manifest does not exist.
2. Each manifest fixes name, semver version, description, risk class, input
   and output JSON Schemas (Draft 2020-12), required scopes, allowed roles,
   rate limit, timeout and maximum output size.
3. Load-time checks fail startup on: invalid schemas, an input schema that is
   not an object or that allows unknown fields (`additionalProperties: false`
   is required), any write tool that is not marked idempotent, duplicate names,
   and unknown manifest fields.
4. The risk class used by the policy engine comes from the manifest, never
   from the model (ADR-0007, point 4).
5. Output schemas are deliberately looser than input schemas: tool output is
   untrusted data and is validated, size-limited and normalized by the
   gateway, not trusted because it matches.

## Consequences
- Adding a tool is a config PR with a visible risk class and scope list.
- A sloppy manifest breaks startup, not a live run.
- MCP-provided tools (later phases) must be mapped onto a manifest before use.
