//! The feature-toggle registry: one [`Feature`] variant per switch,
//! one `feature_toggles` row per stored state. See `docs/feature-toggles.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

// SPEC-7.1.126, SPEC-7.1.132: keys are stable; only these rows can turn a feature on
/// One admin-managed feature switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    /// Pricing surface. The registry entry is the public read surface; the
    /// DB column `tier_config.pricing_enabled` is the current writer and
    /// still drives `GET /v1/pricing`'s 200-unpublished branch. A follow-up
    /// migration moves the state here and drops the column.
    Pricing,
    /// Tenant hostnames. Gates nothing yet; a follow-up adds the routing writer.
    TenantHostnames,
    /// Application URL health worker. When off the worker is a no-op; the
    /// migration and the admin "Last check" column are present either way.
    /// Flip on to start probing; flip off during an incident to stop writes.
    UrlHealth,
}

impl Feature {
    // SPEC-7.1.126: admin-page order
    /// Every registered feature, in admin-page order.
    pub const ALL: &'static [Feature] = &[
        Feature::Pricing,
        Feature::TenantHostnames,
        Feature::UrlHealth,
    ];

    // SPEC-7.1.126: never rename; a rename reads as a new, off feature
    /// The stable key: the `feature_toggles.key` value and the wire name.
    /// Never rename one; a renamed key reads as a new, off feature.
    pub const fn key(self) -> &'static str {
        match self {
            Feature::Pricing => "pricing",
            Feature::TenantHostnames => "tenant_hostnames",
            Feature::UrlHealth => "url_health_enabled",
        }
    }

    // SPEC-7.1.127: admin row title
    /// The admin page's row title.
    pub const fn label(self) -> &'static str {
        match self {
            Feature::Pricing => "Pricing",
            Feature::TenantHostnames => "Tenant Hostnames",
            Feature::UrlHealth => "URL Health",
        }
    }

    // SPEC-7.1.127: admin help text
    /// The admin page's help text: what the switch shows or hides.
    pub const fn help(self) -> &'static str {
        match self {
            Feature::Pricing => {
                "Public pricing surface at /pricing. The live source today is still `tier_config.pricing_enabled`; this toggle is a parallel surface that a follow-up migration will cut over to."
            }
            Feature::TenantHostnames => {
                "Custom hostnames per tenant. Nothing reads this switch yet, so flipping it changes nothing today."
            }
            Feature::UrlHealth => {
                "Periodic URL health probes of every hosted application entry. The worker writes one history row per probe and never fetches a private, loopback or link-local address. Off keeps the admin Last-check column empty."
            }
        }
    }

    // SPEC-7.1.128: None for an unknown key
    /// The variant a stored key names, or `None` for a key no variant matches.
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|f| f.key() == key)
    }
}

// BUNYIP-1124: changing `Feature::ALL`'s length requires bumping the literal
// below, and that is the one-line cue to also update the toggles table in
// `docs/feature-toggles.md` and the registry-size prose in
// `docs/specification.md`. The two prior drifts BUNYIP-1065 and BUNYIP-1123
// fixed both landed because nothing failed at compile time.
const _: () = assert!(
    Feature::ALL.len() == 3,
    "Feature::ALL size changed: bump the literal in this assert, then update \
     docs/feature-toggles.md's toggles table and the registry-size count in \
     docs/specification.md."
);

// SPEC-7.1.130: warn once per key per process
/// Unknown keys already warned about, so a stale row warns once per process.
static WARNED_UNKNOWN_KEYS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

// SPEC-7.1.131: default is every feature off
/// The resolved state of every registered feature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureToggles {
    on: BTreeSet<Feature>,
}

// SPEC-7.1.131: all off until the first load
/// The process-wide snapshot bunyip-api reads; all off until the first load.
pub type FeatureToggleSnapshot = Arc<RwLock<FeatureToggles>>;

impl FeatureToggles {
    // SPEC-7.1.129, SPEC-7.1.130: no row is off; an unknown key is warned and ignored
    /// Resolve stored `(key, enabled)` rows. No row means off; an unknown key is ignored.
    pub fn from_rows<'a>(rows: impl IntoIterator<Item = (&'a str, bool)>) -> Self {
        let mut on = BTreeSet::new();
        for (key, enabled) in rows {
            match Feature::from_key(key) {
                Some(feature) if enabled => {
                    on.insert(feature);
                }
                Some(_) => {}
                None => {
                    let first = WARNED_UNKNOWN_KEYS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key.to_string());
                    if first {
                        tracing::warn!(
                            key,
                            "feature_toggles holds a key no Feature variant matches; ignoring it"
                        );
                    }
                }
            }
        }
        Self { on }
    }

    // SPEC-7.1.129: on only when a row enables it
    pub fn enabled(&self, feature: Feature) -> bool {
        self.on.contains(&feature)
    }

    // SPEC-7.1.131: registered keys only
    /// Every registered key with its state, the shape the public probe publishes.
    pub fn as_map(&self) -> BTreeMap<&'static str, bool> {
        Feature::ALL
            .iter()
            .map(|f| (f.key(), self.enabled(*f)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_is_unique_and_snake_case() {
        let mut seen = BTreeSet::new();
        for feature in Feature::ALL {
            let key = feature.key();
            assert!(seen.insert(key), "{key} is registered twice");
            assert!(
                key.starts_with(|c: char| c.is_ascii_lowercase())
                    && key
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{key} is not snake_case (the migration's CHECK would refuse it)"
            );
            assert_eq!(Feature::from_key(key), Some(*feature));
            assert!(!feature.label().is_empty() && !feature.help().is_empty());
        }
    }

    #[test]
    fn a_feature_with_no_row_is_off() {
        let toggles = FeatureToggles::from_rows([]);
        for feature in Feature::ALL {
            assert!(!toggles.enabled(*feature), "{} defaults on", feature.key());
        }
        assert_eq!(FeatureToggles::default(), toggles);
    }

    #[test]
    fn an_unknown_key_is_ignored() {
        let toggles =
            FeatureToggles::from_rows([("retired_feature", true), ("tenant_hostnames", true)]);
        assert!(toggles.enabled(Feature::TenantHostnames));
        let map = toggles.as_map();
        assert_eq!(
            map.len(),
            Feature::ALL.len(),
            "only registered keys publish"
        );
        assert!(!map.contains_key("retired_feature"));
    }

    /// No environment variable, declared configuration key or file-provider key
    /// names a feature, so none can turn one on.
    #[test]
    fn no_other_provider_can_turn_a_feature_on() {
        use crate::config::ENV_INVENTORY;
        use crate::config_providers::{CONFIG_KEYS, SYSTEM_SETTINGS_KEYS};

        for feature in Feature::ALL {
            let key = feature.key();
            let upper = key.to_ascii_uppercase();
            for name in [key, upper.as_str()] {
                assert!(
                    !CONFIG_KEYS
                        .iter()
                        .any(|spec| spec.key == name || spec.source_var == name),
                    "{name} is a declared configuration key"
                );
                assert!(
                    !ENV_INVENTORY.iter().any(|spec| spec.name == name),
                    "{name} is an environment variable"
                );
                assert!(
                    !SYSTEM_SETTINGS_KEYS.contains(&name),
                    "{name} is a file-provider key"
                );
            }
        }
    }
}
