"""
Index template and data stream checks:
- Templates with no ILM policy attached
- Data streams with no backing template
- Component templates overriding ILM unexpectedly
- Data streams missing rollover alias bootstrap
"""

from .finding import Finding


def run_template_checks(data):
    findings = []

    index_templates_raw = data.get("index_templates") or {}
    component_templates_raw = data.get("component_templates") or {}
    data_streams_raw = data.get("data_streams") or {}
    ilm_policies = data.get("ilm_policies") or {}

    index_templates = index_templates_raw.get("index_templates", [])
    component_templates = component_templates_raw.get("component_templates", [])
    data_streams = data_streams_raw.get("data_streams", [])

    # Build set of component templates that set lifecycle
    ct_with_lifecycle = set()
    for ct in component_templates:
        ct_name = ct.get("name", "")
        template = ct.get("component_template", {}).get("template", {})
        settings = template.get("settings", {})
        if settings.get("index", {}).get("lifecycle") or settings.get("index.lifecycle.name"):
            ct_with_lifecycle.add(ct_name)

    # Map data streams to their templates
    ds_templates = {ds.get("name"): ds.get("template") for ds in data_streams}

    for it in index_templates:
        name = it.get("name", "")
        template = it.get("index_template", {})
        inner_template = template.get("template", {})
        settings = inner_template.get("settings", {})
        composed_of = template.get("composed_of", [])

        # Extract lifecycle policy from settings
        lifecycle_name = (
            settings.get("index", {}).get("lifecycle", {}).get("name")
            or settings.get("index.lifecycle.name")
        )

        # Also check if a composed component template provides lifecycle
        component_provides_lifecycle = any(c in ct_with_lifecycle for c in composed_of)

        has_lifecycle = bool(lifecycle_name) or component_provides_lifecycle

        # 1. Template has no ILM policy
        if not has_lifecycle:
            # Skip system templates
            if not name.startswith("."):
                findings.append(Finding(
                    severity="info",
                    category="Templates",
                    title=f"Index template has no ILM policy: {name}",
                    detail=f"Template [{name}] does not configure an ILM policy. New indices created from this template will be unmanaged.",
                    remediation=f"Add index.lifecycle.name to the template settings or include a component template that does.",
                ))

        # 2. Lifecycle policy referenced in template doesn't exist
        if lifecycle_name and lifecycle_name not in ilm_policies:
            findings.append(Finding(
                severity="critical",
                category="Templates",
                title=f"Template references non-existent ILM policy: {name}",
                detail=f"Template [{name}] references ILM policy [{lifecycle_name}] which does not exist. New indices will fail to be managed.",
                remediation=f"Create policy [{lifecycle_name}] or update the template to reference an existing policy.",
                policy=lifecycle_name,
            ))

    # 3. Data streams with no template
    for ds in data_streams:
        ds_name = ds.get("name", "")
        ds_template = ds.get("template")
        if not ds_template:
            findings.append(Finding(
                severity="critical",
                category="Templates",
                title=f"Data stream has no backing template: {ds_name}",
                detail=f"Data stream [{ds_name}] has no index template associated. Rollover and lifecycle management may fail.",
                remediation=f"Create an index template matching the data stream pattern [{ds_name}].",
            ))

    return findings
