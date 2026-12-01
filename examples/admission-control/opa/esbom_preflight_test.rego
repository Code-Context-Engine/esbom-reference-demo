package esbom.preflight_test

import data.esbom.preflight
import rego.v1

test_allows_aligned_esbom_and_granted_policy if {
	violations := preflight.deny with input as {
		"esbom": {
			"schema_version": "esbom-v1",
			"commit": "87f0bad",
			"entitlements": [
				{
					"provider": "AWS",
					"resource": "s3",
					"operation": "get_object",
					"canonical_permission": "s3:GetObject",
					"mapping_source": "catalog_mapped",
					"commit": "87f0bad",
				},
			],
		},
		"granted_permissions": ["s3:GetObject"],
	}
	count(violations) == 0
}

test_denies_dead_privilege_and_unpinned_custom_lens if {
	violations := preflight.deny with input as {
		"esbom": {
			"schema_version": "esbom-v1",
			"commit": "87f0bad",
			"entitlements": [
				{
					"provider": "AWS",
					"resource": "s3",
					"operation": "get_object",
					"canonical_permission": "s3:GetObject",
					"mapping_source": "catalog_mapped",
					"commit": "87f0bad",
				},
				{
					"provider": "TECH_DEBT",
					"resource": "requests",
					"operation": "get",
					"mapping_source": "custom_lens",
					"commit": "87f0bad",
				},
			],
		},
		"granted_permissions": ["s3:GetObject", "iam:PassRole"],
	}
	count(violations) == 2
}
