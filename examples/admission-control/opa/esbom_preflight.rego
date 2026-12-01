# Pre-Flight Deployment Gate for Self-Contained E-SBOMs (esbom-v1, cce >= 0.0.58)
#
# Because cce v0.0.58 stamps `mapping_source`, `commit`, and `lens_file_sha256`
# directly onto every row in `esbom.json`, OPA can evaluate the E-SBOM without
# joining against `cce-access-request.json`:
#   1. Reject any unverified `sdk_inferred` entitlement from automated role grants.
#   2. Enforce that every granted IAM/RBAC permission (Plane B) is backed by at
#      least one static source-code call site in Plane A (Plane B \ Plane A == 0).
package esbom.preflight

import rego.v1

# Plane A: canonical permissions present in the self-contained E-SBOM
plane_a_permissions contains perm if {
	some ent in input.esbom.entitlements
	ent.mapping_source != "sdk_inferred"
	perm := ent.canonical_permission
}

# 1. Dead privilege violation: Granted in Plane B, absent from Static E-SBOM (Plane A)
deny contains msg if {
	some granted in input.granted_permissions
	not granted in plane_a_permissions
	msg := sprintf("over-privileged drift (Plane B \\ Plane A): permission %q is granted in IAM/RBAC but has zero call sites in commit %q", [granted, input.esbom.commit])
}

# 2. Fail-closed violation: Unverified sdk_inferred operation present without review
deny contains msg if {
	some ent in input.esbom.entitlements
	ent.mapping_source == "sdk_inferred"
	msg := sprintf("unverified sdk_inferred operation %s/%s/%s in commit %q requires human review or a pinned lens before deployment", [ent.provider, ent.resource, ent.operation, ent.commit])
}

# 3. Custom lens provenance violation: custom_lens row missing a 64-hex lens_file_sha256 pin
deny contains msg if {
	some ent in input.esbom.entitlements
	ent.mapping_source == "custom_lens"
	not regex.match(`^[A-Fa-f0-9]{64}$`, object.get(ent, "lens_file_sha256", ""))
	msg := sprintf("custom_lens entitlement %s/%s/%s is missing a 64-character SHA-256 lens_file_sha256 pin", [ent.provider, ent.resource, ent.operation])
}
