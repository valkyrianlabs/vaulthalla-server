// ws models: admin — S3 price budgets (storage::s3::pricing), the settings document (config::Config) and the
// operator email delivery history.

#include "models.hpp"

namespace vh::contract::ws::detail {

namespace {

// ---- price budgets (core/src/storage/s3/pricing/PriceBudget.cpp, to_json) ----------------------------------------

const std::vector<std::string>& adminBudgetScopes() {
    static const std::vector<std::string> v{"global", "provider", "vault", "gateway_credential",
                                            "gateway_credential_vault"};
    return v;
}

const std::vector<std::string>& adminBudgetModes() {
    static const std::vector<std::string> v{"off", "report", "warn", "enforce"};
    return v;
}

const std::vector<std::string>& adminBudgetWindows() {
    static const std::vector<std::string> v{"per_run", "daily", "monthly"};
    return v;
}

const std::vector<std::string>& adminNotificationSeverities() {
    static const std::vector<std::string> v{"info", "warning", "error", "critical"};
    return v;
}

WsField adminDecimal(std::string name) { return str(std::move(name)).desc("Decimal string (8 fractional digits)."); }

WsField adminDbTime(std::string name) { return str(std::move(name)).desc("PostgreSQL timestamp text."); }

std::vector<WsModel> adminBudgetModels() {
    std::vector<WsModel> out;

    out.push_back(model("PriceBudgetPolicy",
        "An S3 price budget policy (PriceBudget.cpp to_json(PriceBudgetPolicy)). Costs are decimal strings; null "
        "means no limit for that window.",
        {uinteger("id"), str("scope").oneOf(adminBudgetScopes()), str("provider_key").nullable(),
         uinteger("vault_id").nullable(), uinteger("gateway_credential_id").nullable(),
         str("mode").oneOf(adminBudgetModes()), str("currency"), adminDecimal("max_run_cost").nullable(),
         adminDecimal("max_daily_cost").nullable(), adminDecimal("max_monthly_cost").nullable(),
         boolean("allow_stale_catalog"),
         integer("max_catalog_age_seconds").nullable(), boolean("is_active")}));

    out.push_back(model("PriceBudgetWindowCheck",
        "One policy window evaluated by a budget decision (PriceBudget.cpp to_json(PriceBudgetWindowCheck)).",
        {uinteger("policy_id"), str("scope").oneOf(adminBudgetScopes()), str("mode").oneOf(adminBudgetModes()),
         str("window").oneOf(adminBudgetWindows()), str("currency"),
         adminDecimal("limit").nullable().desc("Null: the window has no limit."), adminDecimal("used_before"),
         adminDecimal("remaining_before"), adminDecimal("requested"), boolean("exceeded")}));

    out.push_back(model("PriceBudgetDecision",
        "A price budget preflight decision (PriceBudget.cpp to_json(PriceBudgetDecision)). The exceeded_* and "
        "primary_blocking_* strings are empty when nothing blocks.",
        {boolean("allowed"), boolean("stalled"), strArray("warnings"), uinteger("exceeded_policy_id").nullable(),
         str("exceeded_scope"), str("limit"), str("used_before"), str("remaining_before"), str("requested"),
         str("currency"), str("reason"), objectArray("policies", "PriceBudgetPolicy"),
         objectArray("checks", "PriceBudgetWindowCheck"), objectArray("blocking_checks", "PriceBudgetWindowCheck"),
         intArray("blocking_policy_ids"), object("primary_blocking_check", "PriceBudgetWindowCheck").nullable(),
         str("primary_blocking_scope"), str("primary_blocking_window")}));

    out.push_back(model("PriceBudgetLedgerEntry",
        "A budget reservation ledger row (PriceBudget.cpp to_json(PriceBudgetLedgerEntry)).",
        {uinteger("id"), uinteger("policy_id"), str("run_uuid"), uinteger("vault_id"),
         uinteger("gateway_credential_id").nullable(), str("request_uuid").nullable(), str("operation").nullable(),
         str("object_key").nullable(), adminDecimal("estimated_cost").nullable(), str("usage_source").nullable(),
         boolean("synthetic"), str("provider_key"), str("currency"), str("window").oneOf(adminBudgetWindows()),
         adminDbTime("window_start"), adminDbTime("window_end"), adminDecimal("reserved_cost"),
         adminDecimal("committed_cost").nullable(),
         str("status").oneOf({"reserved", "committed", "released", "expired"}), adminDbTime("created_at")}));

    out.push_back(model("PriceBudgetNotification",
        "An operator (cost alert) notification (PriceBudget.cpp to_json(PriceBudgetNotification)).",
        {uinteger("id"), str("type"), str("severity").oneOf(adminNotificationSeverities()), str("title"),
         str("message"), str("scope").nullable(), uinteger("vault_id").nullable(), str("provider_key").nullable(),
         uinteger("policy_id").nullable(), str("run_uuid").nullable(),
         object("metadata").desc("Free-form details recorded with the alert ({} when none); keys vary by type."),
         adminDbTime("acknowledged_at").nullable(), uinteger("acknowledged_by").nullable(), adminDbTime("created_at"),
         adminDbTime("expires_at").nullable()}));

    out.push_back(model("PriceBudgetNotificationSummary",
        "Open (unacknowledged, unexpired) alerts in scope (PriceBudget.cpp to_json(PriceBudgetNotificationSummary)); "
        "worst_severity is null when nothing is open.",
        {uinteger("open_count"), str("worst_severity").nullable().oneOf(adminNotificationSeverities())}));

    out.push_back(model("PriceBudgetOverride",
        "A one-time budget override request (PriceBudget.cpp to_json(PriceBudgetOverride)).",
        {uinteger("id"), str("run_uuid").nullable(), uinteger("vault_id"), uinteger("requested_by").nullable(),
         uinteger("approved_by").nullable(),
         str("status").oneOf({"requested", "approved", "denied", "expired", "used", "cancelled"}),
         str("reason").nullable(), str("scope").desc("\"single_run\"."), intArray("policy_ids"),
         adminDecimal("estimated_cost").nullable(), str("currency"), adminDbTime("expires_at"),
         adminDbTime("created_at"), adminDbTime("decided_at").nullable(), adminDbTime("used_at").nullable()}));

    out.push_back(model("PriceBudgetTrendStats",
        "Spend and projection for one policy window (PriceBudget.cpp to_json(PriceBudgetTrendStats)).",
        {str("scope"), str("provider_key").nullable(), uinteger("vault_id").nullable(),
         uinteger("gateway_credential_id").nullable(), uinteger("policy_id"), str("currency"),
         str("window_type").oneOf(adminBudgetWindows()), adminDbTime("window_start"), adminDbTime("window_end"),
         adminDecimal("committed_cost"), adminDecimal("reserved_cost"), adminDecimal("total_cost"),
         adminDecimal("limit").nullable(), adminDecimal("remaining").nullable(), number("percent_used"),
         adminDecimal("projected_window_cost").nullable(), adminDecimal("projected_overage").nullable(),
         str("predicted_exhaustion_at").nullable(), str("confidence"), adminDecimal("recent_daily_average"),
         adminDecimal("recent_7d_average"), adminDecimal("recent_30d_average"), strArray("warnings")}));

    out.push_back(model("PriceBudgetDashboardStats",
        "The price budget dashboard (PriceBudget.cpp to_json(PriceBudgetDashboardStats)). The monthly spends are "
        "null when no monthly budget window (or projection) exists: not measured, never a fake zero.",
        {uinteger("active_policies"), uinteger("blocked_syncs_24h"), uinteger("warning_notifications"),
         uinteger("critical_notifications"), uinteger("unacknowledged_notifications"), uinteger("pending_overrides"),
         adminDecimal("current_monthly_spend").nullable(), adminDecimal("projected_monthly_spend").nullable(),
         str("currency"), objectArray("trends", "PriceBudgetTrendStats"),
         objectArray("active_notifications", "PriceBudgetNotification"),
         objectArray("recent_overrides", "PriceBudgetOverride")}));

    // ---- price estimates (core/src/storage/s3/pricing/PriceBotModels.cpp, LocalEstimator.cpp) ----
    out.push_back(model("PriceProfileTarget",
        "The price profile an estimate rates against (PriceBotModels.cpp to_json(PriceProfileTarget)).",
        {str("provider"), str("region"), str("storage_class"), str("profile_id")}));

    out.push_back(model("PriceEstimateBreakdownItem",
        "One metered line of an estimate (LocalEstimator.cpp makeBreakdown). Quantities, rates and cost are decimal "
        "strings.",
        {str("meter_key"), str("quantity"), str("billable_quantity"), str("unit"), str("rate"), str("rate_unit"),
         str("cost"), strArray("notes")}));

    out.push_back(model("PriceEstimateReport",
        "An S3 cost estimate (PriceBotModels.cpp to_json(PriceEstimateReport)). estimated_cost and currency are null "
        "unless available; unavailable_reason says why not.",
        {boolean("available"), boolean("supported"), boolean("stale"), object("target", "PriceProfileTarget"),
         adminDecimal("estimated_cost").nullable(), str("currency").nullable(), str("price_profile_id").nullable(),
         str("catalog_version").nullable(), str("catalog_source").nullable(), boolean("catalog_verified"),
         integer("catalog_age_seconds").nullable(), str("confidence_level").nullable(),
         str("estimate_mode").nullable(), str("free_tier_policy").nullable(),
         boolean("free_tiers_applied").nullable(), strArray("unknowns"),
         objectArray("breakdown", "PriceEstimateBreakdownItem"), str("unavailable_reason").nullable()}));

    return out;
}

// ---- settings (core/src/config/Config.cpp, to_json) ----------------------------------------------------------------

WsField adminLogLevel(std::string name) {
    return uinteger(std::move(name)).max(6).desc("spdlog level number: 0 trace, 1 debug, 2 info, 3 warn, 4 err, "
                                                 "5 critical, 6 off.");
}

std::vector<WsModel> adminSettingsModels() {
    std::vector<WsModel> out;

    out.push_back(model("Settings",
        "The daemon's settings document: config.yaml as JSON without secrets (config::Config, Config.cpp to_json).",
        {object("websocket_server", "WebsocketServerConfig"), object("http_preview_server", "HttpPreviewServerConfig"),
         object("s3_gateway", "S3GatewayConfig"), object("device_server", "DeviceServerConfig"),
         object("caching", "CachingConfig"),
         object("preview", "PreviewConfig"), object("database", "DatabaseConfig"), object("auth", "AuthConfig"),
         object("sync", "SyncConfig"), object("discovery", "DiscoveryConfig"),
         object("pricing", "PricingConfig"), object("services", "ServicesConfig"),
         object("stats_snapshots", "StatsSnapshotsConfig"), object("sharing", "SharingConfig"),
         object("fixes", "FixesConfig").opt().desc("Absent from an older server's or client's settings: unchanged."),
         object("vaults", "VaultsConfig"), object("email", "EmailConfig"),
         object("operator_emails", "OperatorEmailsConfig"), object("auditing", "AuditConfig"),
         object("logging", "LoggingConfig"), object("dev", "DevConfig"),
         object("transfer", "TransferConfig")}));

    out.push_back(model("WebsocketServerConfig", "websocket_server.* (Config.cpp to_json(WebsocketConfig)).",
        {boolean("enabled"), str("host"), uinteger("port").max(65535), uinteger("max_connections"),
         uinteger("max_upload_size_bytes").desc(
             "The largest file an upload may have, from transfer.max_file_bytes. Read-only: ignored in an update."),
         arrayOf("allowed_origins", str("origin")).opt().desc(
             "Browser origins (scheme://host[:port]) allowed to open the websocket besides the request's own host.")}));
    out.push_back(model("HttpPreviewServerConfig", "http_preview_server.* (Config.cpp to_json(HttpPreviewConfig)).",
        {boolean("enabled"), str("host"), uinteger("port").max(65535), uinteger("max_connections"),
         uinteger("max_preview_size_bytes")}));

    out.push_back(model("DeviceServerConfig",
        "device_server.* (Config.cpp to_json(DeviceServerConfig)): the device listener. remote is changed with "
        "device.remote.enable|disable; a settings.update that changes the section rebinds the listener in place.",
        {boolean("enabled"), uinteger("port").max(65535),
         boolean("remote").desc("Every interface; else loopback only."), uinteger("max_connections"),
         object("advertise", "DeviceAdvertiseConfig").opt()
             .desc("What device.endpoints lists (absent: the defaults).")}));
    out.push_back(model("DeviceAdvertiseConfig",
        "device_server.advertise.* (Config.cpp to_json(DeviceAdvertiseConfig); docs/reference/transfer-protocol.md "
        "§1.1, §5).",
        {boolean("interfaces").desc("Advertise interface addresses."), boolean("include_ipv6"),
         strArray("exclude_interfaces").desc("Interface-name globs never advertised."),
         strArray("hostnames").desc("Extra LAN names (kind lan, the listener's port)."),
         objectArray("public", "DeviceAdvertiseEndpoint")
             .desc("Names or addresses that reach the listener from outside (port forwards, tunnels, passthroughs).")}));
    out.push_back(model("DeviceAdvertiseEndpoint", "device_server.advertise.public[] (Config.cpp).",
        {str("host"), uinteger("port").max(65535).desc("0: the listener's port."),
         str("kind").oneOf({"lan", "vpn", "wan", "passthrough"})}));

    out.push_back(model("S3GatewayConfig", "s3_gateway.* (Config.cpp to_json(S3GatewayConfig)).",
        {boolean("enabled"), str("host"), uinteger("port").max(65535), uinteger("max_connections"),
         uinteger("max_body_size_bytes"), boolean("require_sigv4"), boolean("allow_path_style"),
         boolean("allow_virtual_hosted_style"), str("default_bucket_mode"), boolean("default_api_exclusive"),
         str("default_upstream_profile").opt().desc("The upstream profile a CreateBucket uses for credentials that "
                                                    "opted into the server default; empty: none. Absent from older "
                                                    "clients' settings updates: unchanged."),
         boolean("reapply_upstream_profile_changes").opt().desc("Absent from older clients' settings updates: unchanged."),
         object("multipart", "S3GatewayMultipartConfig"),
         object("synthetic_local_request_cost_usd", "S3GatewaySyntheticLocalRequestCostConfig")}));
    out.push_back(model("S3GatewayMultipartConfig",
        "s3_gateway.multipart.* (Config.cpp to_json(S3GatewayMultipartConfig)).",
        {uinteger("min_part_size_mb"), uinteger("min_part_size_bytes").opt(), uinteger("abort_after_days")}));
    out.push_back(model("S3GatewaySyntheticLocalRequestCostConfig",
        "s3_gateway.synthetic_local_request_cost_usd.*: USD decimal strings per request kind and per GB "
        "(Config.cpp to_json(S3GatewaySyntheticLocalRequestCostConfig)).",
        {str("list"), str("head"), str("get"), str("put"), str("delete"), str("copy"), str("downloaded_gb"),
         str("uploaded_gb")}));

    out.push_back(model("CachingConfig", "caching.* (Config.cpp to_json(CachingConfig)).",
        {object("thumbnails", "ThumbnailsConfig"),
         uinteger("max_size_mb").desc("max_size_bytes in units of 1024 * 1024, for older clients. The bytes count when both are sent."),
         uinteger("max_size_bytes").opt()}));
    out.push_back(model("ThumbnailsConfig", "caching.thumbnails.* (Config.cpp to_json(ThumbnailsConfig)).",
        {strArray("formats"), WsField{.name = "sizes", .types = {"array"}, .items = "integer"},
         uinteger("expiry_days")}));

    out.push_back(model("PreviewConfig", "preview.* (Config.cpp to_json(PreviewConfig)).",
        {object("media", "PreviewMediaConfig"), object("derive", "PreviewDeriveConfig"),
         object("text", "PreviewTextConfig"), uinteger("max_render_pixels")}));
    out.push_back(model("PreviewMediaConfig", "preview.media.* (Config.cpp to_json(PreviewMediaConfig)).",
        {str("integrity").oneOf({"optimistic", "strict"}), str("remote").oneOf({"hydrate", "ranged", "off"}),
         str("hwaccel").oneOf({"auto", "software", "vaapi", "qsv", "nvenc"}),
         str("transcode").oneOf({"off", "on_demand"})}));
    out.push_back(model("PreviewDeriveConfig",
        "preview.derive.* (Config.cpp to_json(PreviewDeriveConfig)). helper_dir is read-only through the API.",
        {str("helper_dir"), uinteger("max_concurrency"), uinteger("max_queue"), uinteger("max_ram_mb"),
         uinteger("max_ram_bytes").opt(),
         uinteger("max_cpu_seconds"), uinteger("wall_timeout_seconds"), uinteger("max_output_mb"), uinteger("max_output_bytes").opt(),
         uinteger("failure_ttl_hours")}));
    out.push_back(model("PreviewTextConfig", "preview.text.* (Config.cpp to_json(PreviewTextConfig)).",
        {uinteger("max_edit_bytes")}));

    out.push_back(model("TransferConfig",
        "transfer.* (Config.cpp to_json(TransferConfig)): resumable uploads (/upload/sessions, "
        "docs/reference/transfer-protocol.md). Out-of-range values are refused (invalid), never clamped.",
        {uinteger("part_default_bytes"), uinteger("part_min_bytes").min(1),
         uinteger("max_part_bytes").max(4294967296).desc("Device listener cap."),
         uinteger("max_parts_in_flight").min(1).max(16), uinteger("max_file_bytes").desc("0 = only the format limit."),
         uinteger("max_session_files").min(1).max(65536), uinteger("commit_workers").min(1).max(8),
         uinteger("session_idle_ttl_hours").min(1), uinteger("session_max_age_hours").min(1),
         object("http", "TransferHttpConfig")}));
    out.push_back(model("TransferHttpConfig", "transfer.http.* (Config.cpp to_json(TransferHttpConfig)).",
        {uinteger("max_part_bytes").desc("Web listener cap; keep <= 95000000 behind Cloudflare Free/Pro.")}));

    out.push_back(model("DatabaseConfig",
        "database.* (Config.cpp to_json(DatabaseConfig)); the password is never part of it.",
        {str("host"), uinteger("port").max(65535), str("name"), str("user"),
         integer("pool_size").desc("Pooled connections, read at startup; kept within 4..256.")}));
    out.push_back(model("AuthConfig", "auth.* (Config.cpp to_json(AuthConfig)); the JWT secret is never part of it.",
        {uinteger("access_token_expiry_minutes"), uinteger("refresh_token_expiry_days"),
         object("webauthn", "WebAuthnConfig").opt(), object("mfa", "MfaConfig").opt(),
         object("identity_check", "IdentityCheckConfig").opt()}));
    out.push_back(model("IdentityCheckConfig",
        "auth.identity_check.* (Config.cpp to_json(AuthConfig); design/core/identity-gates.md): identity checks before "
        "protected vaults open. Turning all_vaults off needs the caller's session to be identity verified.",
        {uinteger("idle_seconds").min(60).max(86400).opt().desc(
             "How long one identity check lasts on a session without using a protected vault (sliding)."),
         boolean("all_vaults").opt().desc("Every vault's contents need an identity check, not only the vaults that "
                                          "ask for one (vault.identity.set).")}));
    out.push_back(model("MfaConfig",
        "auth.mfa.* (Config.cpp to_json(MfaConfig), #359, #360): multi-factor authentication settings. Changing policy, "
        "the admin flags or auth.webauthn.rp_id is audited (auth.mfa.policy.change); weakening them is mailed to "
        "operator_emails.recipients.security.",
        {str("policy").oneOf({"optional", "admins", "all"}).opt().desc(
             "Who must sign in with a second factor: nobody (per-account requirements still apply), the super admin and "
             "privileged admins (the default), or every account. Applied at each session's next use."),
         boolean("admin_webauthn_only").opt().desc("Privileged admins may use passkeys only (no authenticator apps). "
                                                   "Needs auth.webauthn.rp_id."),
         boolean("admin_device_bound_only").opt().desc("Privileged admins may use device-bound passkeys only (no synced "
                                                       "ones); implies admin_webauthn_only. Needs auth.webauthn.rp_id."),
         uinteger("recovery_cooldown_hours").min(1).max(168).opt().desc(
             "After a recovery-code sign-in or an MFA reset, keys, device.trust, identity.admin, secrets, settings and "
             "connector.trust are refused (recovery_cooldown) for this long."),
         uinteger("step_up_ttl_seconds").min(60).max(900).desc(
            "How long a step-up grant lasts, and how recent an aal 2 sign-in must be to stand in for a family-wide one.")}));
    out.push_back(model("WebAuthnConfig",
        "auth.webauthn.* (Config.cpp to_json(WebAuthnConfig), #355): the passkey relying party, explicit configuration "
        "only (never derived from request headers). An empty rp_id means passkeys are unavailable.",
        {str("rp_id").desc("A lowercase host name, never an IP address; empty: passkeys unavailable. Changing it makes "
                           "passkeys registered for the old one unusable."),
         str("rp_name").desc("Shown by authenticators; 1..64 characters."),
         strArray("origins").desc("Exact console origins (https://host[:port], or http://localhost:<port>) under "
                                  "rp_id; required when rp_id is set, at most 16.")}));
    out.push_back(model("SyncConfig", "sync.* (Config.cpp to_json(SyncConfig)).",
        {uinteger("event_audit_retention_days").desc("Days sync runs are kept."),
         uinteger("event_audit_max_entries").desc("How many runs that succeeded are kept, the newest of all vaults. Others stay for "
                                                  "event_audit_retention_days, for each vault its newest this many."),
         uinteger("worker_threads").max(256).opt().desc(
             "Threads that run sync operations (uploads, downloads, deletes); 0: one per CPU core (at least 4, at most "
             "64). Read at startup. Absent from older clients' settings updates: unchanged."),
         uinteger("max_concurrent_passes").max(64).opt().desc(
             "Sync passes that run at once, on threads of their own; 0: 4. Read at startup. Absent from older clients' "
             "settings updates: unchanged."),
         object("replicas", "ReplicasConfig").opt().desc("Absent from older clients' settings updates: unchanged.")}));
    out.push_back(model("ReplicasConfig", "sync.replicas.* (design/cloud/mirrors.md).",
        {boolean("experimental").desc("Replicated vaults (vh vault join, leave, replica remove): experimental, off by "
                                      "default.")}));

    out.push_back(model("DiscoveryConfig", "Read-only service discovery on existing server links. One link is one hop.",
        {uinteger("max_hops").max(16).desc("Maximum distance from the source for announcements and catalog replies. Zero stops both."),
         uinteger("accept_max_hops").max(16).desc("Maximum distance accepted here. Zero ignores announcements and disables forwarding."),
         boolean("price_autodiscovery").opt().desc("Automatically accept price publishers over participating linked servers. Off by default."),
         uinteger("price_pair_max_hops").max(16).opt().desc("Automatic API pairing radius on this node. Zero disables automatic pairing."),
         uinteger("price_max_hops").max(16).opt().desc("Maximum route for price reads, also bounded by accept_max_hops. Zero disables peer reads.")}));

    out.push_back(model("PricingConfig", "pricing.* (Config.cpp to_json(PricingConfig)).",
        {boolean("enabled").desc("false: the advanced administrative switch (no acquisition, no requests, cached "
                                 "catalogs kept but not used; enforce budgets still refuse)."),
         str("source_policy").opt().nullable().oneOf({"sovereign", "sovereign_with_cloud_fallback"}).desc(
             "Where prices may come from (#547); null: not chosen yet, so nothing is acquired. Always present in "
             "answers; absent from a settings update: unchanged."),
         object("storage_rates_api", "StorageRatesApiConfig")}));
    out.push_back(model("StorageRatesApiConfig",
        "pricing.storage_rates_api.* (Config.cpp to_json(StorageRatesApiConfig)).",
        {str("base_url").desc("The remote source: GET {base_url}/v1/catalog.bundle.json."), uinteger("timeout_ms"),
         str("signature_public_key_path").nullable().desc("An independent publisher's Ed25519 public key (PEM), "
                                                          "trusted instead of the keys pinned in the server."),
         strArray("fallback_artifact_base_urls"),
         // Protocol v1 members that are no longer settings (#547): fixed values out, ignored in.
         boolean("remote_refresh_enabled").desc("Whether the source policy lets this node contact the configured "
                                                "source. Ignored on update."),
         uinteger("cache_ttl_seconds").desc("Always 86400. Ignored on update."),
         uinteger("refresh_interval_seconds").desc("Always 86400: the catalog is fetched daily. Ignored on update."),
         boolean("fail_open").desc("Always true: an unavailable estimate never blocks work unless a price budget "
                                   "policy requires it. Ignored on update."),
         boolean("signature_warning_only").desc("Always false: every artifact must verify. Ignored on update."),
         boolean("prefer_full_catalog").desc("Always false: there is no full catalog. Ignored on update."),
         boolean("use_remote_estimator_for_debug").desc("Always false: estimates are local. Ignored on update.")}));

    out.push_back(model("ServicesConfig", "services.* (Config.cpp to_json(ServicesConfig)).",
        {object("db_sweeper", "DBSweeperConfig"),
         object("connection_lifecycle_manager", "ConnectionLifecycleManagerConfig")}));
    out.push_back(model("DBSweeperConfig", "services.db_sweeper.* (Config.cpp to_json(DBSweeperConfig)).",
        {uinteger("sweep_interval_minutes")}));
    out.push_back(model("ConnectionLifecycleManagerConfig",
        "services.connection_lifecycle_manager.* (Config.cpp to_json(ConnectionLifecycleManagerConfig)).",
        {uinteger("idle_timeout_minutes"), uinteger("unauthenticated_timeout_seconds"),
         uinteger("sweep_interval_seconds")}));
    out.push_back(model("StatsSnapshotsConfig", "stats_snapshots.* (Config.cpp to_json(StatsSnapshotsConfig)).",
        {boolean("enabled"), uinteger("runtime_interval_seconds"), uinteger("gauge_observation_interval_seconds"),
         uinteger("vault_interval_seconds"), uinteger("retention_days"), uinteger("rollup_5m_retention_days"),
         uinteger("rollup_1h_retention_days")}));

    out.push_back(model("FixesConfig",
        "fixes.*: what the server does about causes it knows (Config.cpp to_json(FixesConfig); diag.rules.list has each rule in words).",
        {boolean("automatic").desc("Off: nothing is done by itself, and the same fixes are offered."),
         object("rules", "", {boolean("outage_cleared"), boolean("sign_in_again"), boolean("plan_again"), boolean("use_region"),
                              boolean("restart_sync")}).desc("One switch per rule: off, it neither does nor offers anything.")}));

    out.push_back(model("SharingConfig",
        "sharing.*: the share-link switches (Config.cpp to_json(SharingConfig)). enabled gates every link; "
        "enable_anonymous gates access_mode public, enable_email_validated access_mode email_validated.",
        {boolean("enabled"), boolean("enable_anonymous"), boolean("enable_email_validated"),
         strArray("public_urls").opt().desc("https://host[:port] where other people reach this server, at most 16: the addresses its links "
                                           "can have, the first one unless their maker picks another. Empty: links have the address their "
                                           "maker uses. Absent from older clients' settings updates: unchanged."),
         boolean("enable_max_share_bandwidth").opt().desc("Whether downloads and uploads this server hands out for linked servers (Proxy Mirror) are "
                                                          "refused once its links and gifts have taken max_share_bandwidth_volume_bytes in the "
                                                          "period. Off by default. This server's own links are counted, never refused."),
         str("max_share_bandwidth_period").oneOf({"1d", "1w", "1m"}).opt().desc("The last 24 hours, 7 days or 30 days (1m is a month)."),
         uinteger("max_share_bandwidth_volume_bytes").opt().desc("Bytes to and from visitors in the period; 0 is refused (invalid): switch it off instead.")}));
    out.push_back(model("VaultsConfig",
        "vaults.*: deleted-vault retention and S3 vault defaults (Config.cpp to_json(VaultsConfig)). Durations are "
        "config duration strings (\"30s\", \"5m\", \"12h\", \"90d\", \"2w\").",
        {str("retention_window"), str("tpm_retention_window"), object("s3", "VaultsS3Config"),
         object("smart_versioning", "VaultsSmartVersioningConfig").opt().desc("Absent from older clients' settings updates: unchanged.")}));
    out.push_back(model("VaultsSmartVersioningConfig",
        "vaults.smart_versioning.*: what the server keeps of files changed in their buckets without Vaulthalla, until somebody "
        "decides (Config.cpp to_json(VaultsConfig)).",
        {number("limit_gb").desc("Of all vaults together, in GB. 0: nothing is kept for a decision.")}));
    out.push_back(model("VaultsS3Config",
        "vaults.s3.*: defaults for new S3/R2 vaults (Config.cpp to_json(VaultsS3Config)).",
        {str("default_remote_sync_strategy").desc("hybrid | cache | sync | mirror."),
         str("default_remote_conflict_policy").desc("auto | keep_local | keep_remote | ask."),
         str("tpm_retention_window").desc("Config duration string.")}));

    out.push_back(model("EmailConfig", "email.*: the outbound email provider (Config.cpp to_json(EmailConfig)).",
        {boolean("enabled"), str("provider").oneOf({"none", "resend", "ses"}), str("from"),
         str("reply_to").nullable(), str("base_url").nullable(), object("resend", "ResendEmailConfig"),
         object("ses", "SesEmailConfig")}));
    out.push_back(model("ResendEmailConfig",
        "email.resend.* (Config.cpp to_json(ResendEmailConfig)); the API key lives in the secrets manager.",
        {str("endpoint")}));
    out.push_back(model("SesEmailConfig",
        "email.ses.* (Config.cpp to_json(SesEmailConfig)); an access key lives in the secrets manager. A changed "
        "roles_anywhere is saved after AWS has issued a session for it, and replaces a stored access key.",
        {str("region"), str("endpoint").nullable(), str("auth").opt().oneOf({"access_key", "roles_anywhere"}),
         object("roles_anywhere", "RolesAnywhere").opt().nullable()}));

    out.push_back(model("OperatorEmailsConfig",
        "operator_emails.*: who gets operator email and when (Config.cpp to_json(OperatorEmailsConfig)).",
        {boolean("enabled"), object("recipients", "OperatorEmailRecipientsConfig"),
         object("alerting", "OperatorEmailAlertingConfig"), object("weekly_digest", "OperatorEmailDigestConfig"),
         object("security_alerts", "OperatorEmailSecurityAlertsConfig")}));
    out.push_back(model("OperatorEmailRecipientsConfig",
        "operator_emails.recipients.*: addresses per mail kind (Config.cpp to_json(OperatorEmailRecipientsConfig)).",
        {strArray("alerts"), strArray("weekly"), strArray("security")}));
    out.push_back(model("OperatorEmailAlertingConfig",
        "operator_emails.alerting.* (Config.cpp to_json(OperatorEmailAlertingConfig)).",
        {boolean("enabled"), str("min_severity").desc("info | warning | critical."),
         uinteger("dedupe_window_minutes"), uinteger("repeat_after_hours"), boolean("send_recovery"),
         uinteger("health_poll_seconds")}));
    out.push_back(model("OperatorEmailDigestConfig",
        "operator_emails.weekly_digest.* (Config.cpp to_json(OperatorEmailDigestConfig)).",
        {boolean("enabled"), str("weekday").desc("sunday through saturday."), uinteger("hour_local").max(23),
         str("timezone")}));
    out.push_back(model("OperatorEmailSecurityAlertsConfig",
        "operator_emails.security_alerts.* (Config.cpp to_json(OperatorEmailSecurityAlertsConfig)).",
        {boolean("enabled"), boolean("admin_role_changes")}));

    out.push_back(model("AuditConfig", "auditing.* (Config.cpp to_json(AuditConfig)).",
        {object("audit_log", "AuditLogConfig"), object("trail", "AuditTrailConfig").opt(),
         object("encryption_waivers", "EncryptionWaiverConfig"), object("files_trashed", "FilesTrashedConfig")}));
    out.push_back(model("AuditEvent",
        "One event of the audit trail (ops::audit::toJson(Record), core/src/ops/Audit.cpp; migration 117).",
        {uinteger("seq").desc("Position in the hash chain."),
         uinteger("occurred_us").desc("µs since the Unix epoch (UTC)."),
         str("occurred_at").desc("ISO-8601 UTC."),
         str("level"),
         str("action").desc("Dotted: auth.login.success, rbac.role.update, fs.delete, ..."),
         str("outcome").oneOf({"success", "failure", "denied", "info"}),
         uinteger("actor_id").nullable(),
         str("actor"),
         str("origin").desc("Where it came from when known (\"device <id>\" for a paired device)."),
         uinteger("vault_id").nullable(),
         uinteger("entry_id").nullable().desc("The file or folder, by id (never its name)."),
         str("message"),
         str("details").desc("A JSON object as text: the exact bytes the hash covers."),
         str("prev_hash").desc("SHA-256, hex."),
         str("hash").desc("SHA-256, hex (audit/Chain.hpp has the byte layout).")}));
    out.push_back(model("AuditVerification",
        "audit.verify's answer (ops::audit::toJson(Verification)).",
        {boolean("ok").desc("The chain is intact and every signed head checks out."),
         uinteger("events_checked"),
         uinteger("first_seq").nullable(),
         uinteger("last_seq").nullable(),
         uinteger("anchor_seq").nullable().desc("The retention checkpoint the chain starts after."),
         uinteger("broken_at").nullable().desc("The first event that fails."),
         str("problem"),
         uinteger("heads_valid"),
         uinteger("heads_invalid"),
         uinteger("last_signed_seq").nullable(),
         uinteger("unsigned_events").desc("Events after the newest valid signed head (signed at the next interval)."),
         strArray("head_problems")}));
    out.push_back(model("AuditTrailConfig",
        "auditing.trail.*: the hash-chained audit trail in the database (Config.cpp to_json(AuditTrailConfig)).",
        {uinteger("retention_days").desc("Days of audit events kept (minimum 30; default 2190, six years)."),
         uinteger("head_interval_minutes").desc("How often the chain head is signed (1..1440)."),
         boolean("syslog").desc("Also send audit events to the local syslog."),
         str("syslog_facility").oneOf({"auth", "authpriv", "local0", "local1", "local2", "local3", "local4",
                                       "local5", "local6", "local7"})}));
    out.push_back(model("AuditLogConfig",
        "auditing.audit_log.* (Config.cpp to_json(AuditLogConfig)). The sizes are there as text (50MB, 1GiB) for older clients, "
        "and in bytes, which count when both are sent. The interval is \"<n>h\"/\"<n>d\".",
        {uinteger("retention_days"), str("rotate_max_size"),
         uinteger("rotate_max_size_bytes").opt(), str("rotate_interval"),
         str("compression").oneOf({"none", "gzip", "zstd"}), str("max_retained_logs_size"),
         uinteger("max_retained_logs_size_bytes").opt(),
         boolean("strict_retention")}));
    out.push_back(model("EncryptionWaiverConfig",
        "auditing.encryption_waivers.* (Config.cpp to_json(EncryptionWaiverConfig)).", {uinteger("retention_days")}));
    out.push_back(model("FilesTrashedConfig", "auditing.files_trashed.* (Config.cpp to_json(FilesTrashedConfig)): how long "
        "the record of a file is kept that has left the trash. How long it stays in the trash is trash.keep (trash.server.set).",
        {uinteger("retention_days")}));

    out.push_back(model("LoggingConfig", "logging.* (Config.cpp to_json(LoggingConfig)).",
        {object("levels", "LogLevelsConfig"),
         str("file_paths").oneOf({"ids", "full"}).opt()
             .desc("How log lines name files: ids (entry ids, opaque per-run tags) or full (with vault paths).")}));
    out.push_back(model("LogLevelsConfig", "logging.levels.* (Config.cpp to_json(LogLevelsConfig)).",
        {adminLogLevel("console_log_level"), adminLogLevel("file_log_level"),
         object("subsystem_levels", "SubsystemLogLevelsConfig")}));
    std::vector<WsField> subsystems;
    for (const auto* s : {"vaulthalla", "filesystem", "crypto", "cloud", "auth", "websocket", "http", "shell", "db",
                          "sync", "thumb", "storage", "types", "runtime"})
        subsystems.push_back(adminLogLevel(s));
    out.push_back(model("SubsystemLogLevelsConfig",
        "logging.levels.subsystem_levels.*: per-subsystem log levels (Config.cpp to_json(SubsystemLogLevelsConfig)).",
        std::move(subsystems)));

    out.push_back(model("DevConfig", "dev.* (Config.cpp to_json(DevConfig)).",
        {boolean("enabled")}));

    return out;
}

// ---- operator email history (core/src/protocols/ws/handler/Email.cpp) ---------------------------------------------

WsModel adminEmailDeliveryRecord() {
    return model("EmailDeliveryRecord",
        "One operator email delivery (Email::deliveryRecordJson, protocols/ws/handler/Email.cpp). Times are ISO-8601 "
        "UTC (\"2026-10-20T12:00:00Z\").",
        {uinteger("id"), str("event_key"), str("event_type"), str("severity"), str("provider"), str("subject"),
         str("recipient_group").nullable(), uinteger("recipient_count"), str("provider_message_id").nullable(),
         str("status").oneOf({"queued", "sent", "failed", "suppressed", "dry_run"}), str("error_summary").nullable(),
         str("fingerprint"), str("first_seen_at"), str("last_seen_at"), str("sent_at").nullable(),
         str("created_at")});
}

}

// ---- the pricing source policy (ops/Pricing.cpp toJson) -----------------------------------------------------------

namespace {

std::vector<WsModel> adminPricingSourceModels() {
    const std::vector<std::string> policies{"undecided", "sovereign", "sovereign_with_cloud_fallback"};
    const auto cached = [](const bool active) {
        std::vector<WsField> f{str("publisher_id").desc("Hex SHA-256 of the publisher key's DER SubjectPublicKeyInfo."),
                               str("origin").oneOf({"hosted", "independent"}),
                               str("catalog_version").nullable(), str("generated_at").nullable(),
                               boolean("authorized").desc("The source policy permits using it."),
                               boolean("active").desc("The catalog estimates use.")};
        if (active) {
            f.push_back(str("expires_at").nullable().desc("The earliest expiry among its profiles."));
            f.push_back(str("prices_retrieved_at").nullable().desc("The oldest provider price check among its profiles."));
        }
        return f;
    };
    std::vector<WsModel> out;
    out.push_back(model("PricingSource", "pricing.source.get / .set (ops/Pricing.cpp toJson(SourceSetting)).",
        {str("policy").oneOf(policies), str("label").desc("Full Sovereignty | Sovereignty with Cloud Fallback | Not chosen."),
         boolean("decided"), boolean("disabled").desc("pricing.enabled is false (the administrative switch).")}));
    out.push_back(model("PricingCachedCatalog", "A cached price catalog (ops/Pricing.cpp).", cached(false)));
    out.push_back(model("PricingActiveCatalog", "The catalog estimates use (ops/Pricing.cpp).", cached(true)));
    out.push_back(model("PricingProviderStatus", "One provider of the active catalog (ops/Pricing.cpp).",
        {str("provider"), str("confirmed_at").nullable().desc("The oldest retrieved_at among its profiles."),
         boolean("last_check_failed"), str("failing_since").nullable()}));
    out.push_back(model("PricingManagedBotExit", "How this node's price bot last ended (ops/Pricing.cpp).",
        {integer("code").nullable().desc("Its exit status (0 stopped, 64 usage, 75 lock held, 78 configuration, "
                                         "other: a crash); null when it ended by a signal."),
         integer("signal").nullable(), str("description").desc("exit N | signal N (name)."),
         str("at").nullable(), boolean("requested").desc("The server asked for that stop.")}));
    out.push_back(model("PricingManagedBot",
        "This node's own price source (ops/Pricing.cpp): the vaulthalla-price-bot executable, run by the server as a "
        "supervised child while pricing is enabled, a source is chosen and an S3 upstream needs prices. Unknown values "
        "are null.",
        {str("state").oneOf({"not_installed", "not_needed", "standby", "starting", "running", "backing_off", "refused"}),
         str("reason").nullable().desc("Reason for standby, not_installed, backing_off or refused."),
         str("refusal").nullable().oneOf({"untrusted", "contract", "usage", "configuration", "key", "sandbox"}),
         boolean("supported").desc("false where the price bot does not run (macOS)."), boolean("needed"),
         str("executable"), str("version").nullable(), integer("contract").nullable().desc("Its runtime contract."),
         str("bundle").nullable().desc("Its catalog bundle schema."), str("commit").nullable(),
         integer("pid").nullable(), str("health_status").nullable().desc("starting | ok | degraded | failing, from "
                                                                          "its health.json."),
         str("last_publish_at").nullable(), object("last_exit", "PricingManagedBotExit").nullable(),
         str("next_start_at").nullable().desc("backing_off: when it is started again."),
         uinteger("consecutive_crashes"),
         strArray("providers").desc("The providers it covers: those of this node's S3 upstreams only."),
         str("upgrade_refused").nullable().desc("A replaced executable that cannot run; the running one is kept."),
         str("publish_error").nullable().desc("Why its newest published catalog was refused.")}));
    out.push_back(model("PricingSourceStatus",
        "pricing.status (ops/Pricing.cpp toJson(PriceSourceStatus)): state is current, stale or unavailable, with "
        "the plain reason when not current.",
        {str("policy").oneOf(policies), str("label"), boolean("disabled"),
         str("state").oneOf({"current", "stale", "unavailable"}), str("reason").nullable(),
         boolean("has_s3_upstream"),
         object("acquisition", "", {boolean("active"), str("blocked_reason").nullable(), str("source_url").nullable(),
                                    str("source_origin").oneOf({"hosted", "independent"}),
                                    str("last_attempt_at").nullable(), str("last_error").nullable()}),
         object("active_catalog", "PricingActiveCatalog").nullable(),
         objectArray("providers", "PricingProviderStatus"),
         objectArray("cached_catalogs", "PricingCachedCatalog"),
         object("managed_bot", "PricingManagedBot").desc("This node's own price bot.")}));
    return out;
}

// ---- the setup guide (core/src/ops/SetupGuide.cpp, render) ----------------------------------------------------------

std::vector<WsModel> adminSetupGuideModels() {
    std::vector<WsModel> out;
    out.push_back(model("SetupGuideFact", "Something worth knowing that the setup guide doesn't ask about.",
                        {str("text"), strArray("keys").desc("Its names in config.yaml.")}));
    out.push_back(model("SetupGuideChoice", "One choice of a question.",
                        {str("id"), str("title"), str("text"),
                         str("unavailable").desc("Why it can't be chosen here; empty when it can.")}));
    out.push_back(model("SetupGuideQuestion", "One question of the setup guide, with what is set on this server now.",
        {str("id"), str("name").desc("Short, for lists."), str("title"), str("text"),
         str("keep_in_mind").desc("The consequence people don't expect."), str("applies").desc("When an answer takes effect."),
         strArray("keys").desc("What it changes in config.yaml; empty when it is kept elsewhere."),
         objectArray("choices", "SetupGuideChoice"), str("recommended").desc("A choice's id, or empty."),
         str("current").desc("The choice in force; empty for a value the guide doesn't offer."),
         str("preselected").desc("The choice to open the question with: what is set, or on a new install what is "
                                 "recommended. May be empty."),
         str("answer").desc("What is in force, in words."), boolean("answered"),
         str("value").nullable().desc("cost_warning: the amount in force, or suggested.")}));
    out.push_back(model("SetupGuideStep", "One step of the setup guide.",
                        {str("id"), str("title"), objectArray("facts", "SetupGuideFact"),
                         objectArray("questions", "SetupGuideQuestion")}));
    out.push_back(model("SetupGuide", "The first-time setup guide (setup.guide.get).",
        {str("status").oneOf(setupGuideStatuses()), str("question").nullable().desc("Where it was left."),
         uinteger("vault_id").nullable().desc("The only vault, when there is exactly one."), objectArray("steps", "SetupGuideStep"), objectArray("facts", "SetupGuideFact"),
         objectArray("open", "", {str("id"), str("title"), str("text")}).desc("What is still to do."),
         uinteger("answered"), uinteger("total")}));
    return out;
}

// ---- changing one setting step by step (core/src/ops/SettingsChange.cpp) --------------------------------------------

std::vector<WsModel> adminSettingsChangeModels() {
    std::vector<WsModel> out;
    out.push_back(model("SettingsChangeTopic", "What somebody can want to change; the first list.",
                        {str("id").desc("\"vault\" begins with the vault, and offers what that vault has of its own."), str("title"),
                         str("text"), str("say").desc("Its words in the sentence \"I'd like to change …\".")}));
    out.push_back(model("SettingsChangePart", "One setting, for the whole server, for one vault, or both.",
                        {str("id"), str("topic").desc("Empty: only under one vault."), str("name"), str("say"),
                         str("words").desc("What people type for it, beside its name."), boolean("server"), boolean("vault"),
                         str("answer").desc("What is in force on the whole server, in words; empty without one.")}));
    out.push_back(model("SettingsChangeVault", "A vault, and what it has set of its own.",
                        {uinteger("id"), str("name"),
                         objectArray("parts", "", {str("id"), str("answer").desc("What is in force there, in words."),
                                                   boolean("own").desc("False: it follows the server.")})}));
    out.push_back(model("SettingsChanged", "A setting that was changed.",
                        {str("part"), uinteger("vault_id").nullable(), str("from"), str("to"),
                         str("undo").nullable().desc("For settings.change.undo; null where nothing can take it back, such as files "
                                                     "that are gone for good.")}));
    return out;
}

}

std::vector<WsModel> adminModels() {
    auto out = adminBudgetModels();
    for (auto& m : adminPricingSourceModels()) out.push_back(std::move(m));
    for (auto& m : adminSettingsModels()) out.push_back(std::move(m));
    out.push_back(adminEmailDeliveryRecord());
    for (auto& m : adminSetupGuideModels()) out.push_back(std::move(m));
    for (auto& m : adminSettingsChangeModels()) out.push_back(std::move(m));
    return out;
}

}
