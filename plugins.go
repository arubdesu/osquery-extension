package main

import (
	"context"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/macadmins/osquery-extension/tables/alt_system_info"
	"github.com/macadmins/osquery-extension/tables/authdb"
	"github.com/macadmins/osquery-extension/tables/chromeuserprofiles"
	"github.com/macadmins/osquery-extension/tables/crowdstrike_falcon"
	"github.com/macadmins/osquery-extension/tables/energyimpact"
	"github.com/macadmins/osquery-extension/tables/fileline"
	"github.com/macadmins/osquery-extension/tables/filevaultusers"
	gomodules "github.com/macadmins/osquery-extension/tables/go_modules"
	"github.com/macadmins/osquery-extension/tables/localnetworkpermissions"
	macosprofiles "github.com/macadmins/osquery-extension/tables/macos_profiles"
	"github.com/macadmins/osquery-extension/tables/macosrsr"
	mcpservers "github.com/macadmins/osquery-extension/tables/mcp_servers"
	"github.com/macadmins/osquery-extension/tables/mdm"
	"github.com/macadmins/osquery-extension/tables/munki"
	"github.com/macadmins/osquery-extension/tables/networkquality"
	"github.com/macadmins/osquery-extension/tables/pendingappleupdates"
	"github.com/macadmins/osquery-extension/tables/privileges"
	"github.com/macadmins/osquery-extension/tables/puppet"
	"github.com/macadmins/osquery-extension/tables/socpower"
	"github.com/macadmins/osquery-extension/tables/sofa"
	terraformproviders "github.com/macadmins/osquery-extension/tables/terraform_providers"
	"github.com/macadmins/osquery-extension/tables/thermalthrottling"
	"github.com/macadmins/osquery-extension/tables/touchid"
	"github.com/macadmins/osquery-extension/tables/unifiedlog"
	"github.com/macadmins/osquery-extension/tables/wifi_network"

	"github.com/osquery/osquery-go/plugin/table"
)

// The platform lists a table's spec reports. Each matches the runtime.GOOS switch in
// tablePlugins that registers the table, and TestTablePluginsSpec fails when they differ.
var (
	everyPlatform  = table.WithPlatforms(table.DarwinPlatform, table.LinuxPlatform, table.WindowsPlatform)
	darwinAndLinux = table.WithPlatforms(table.DarwinPlatform, table.LinuxPlatform)
	darwinOnly     = table.WithPlatforms(table.DarwinPlatform)
)

// tablePlugins returns the tables the extension registers on goos, which main passes as
// runtime.GOOS. Adding a new table? Add it to the list for the platforms it supports, with a
// one-sentence plain-text description, at least one example query and its platforms.
//
// The description, examples and platforms fill only table.Plugin.Spec(), an OsqueryTableSpec in
// osquery's spec-file format. osquery-go never sends the spec to osquery, so they change no
// query result. They are there for tools that generate table documentation from the specs.
func tablePlugins(goos, socketPath string, sofaOpts []sofa.Option) []*table.Plugin {
	hostsFile := "/etc/hosts"
	if goos == "windows" {
		hostsFile = `C:\Windows\System32\drivers\etc\hosts`
	}
	plugins := []*table.Plugin{
		newTable("puppet_info", puppet.PuppetInfoColumns(), puppet.PuppetInfoGenerate,
			table.WithDescription("Information on the last Puppet run."),
			table.WithExample("SELECT puppet_version, status, time FROM puppet_info;"),
			everyPlatform),
		newTable("puppet_logs", puppet.PuppetLogsColumns(), puppet.PuppetLogsGenerate,
			table.WithDescription("Logs from the last Puppet run."),
			table.WithExample("SELECT time, level, source, message FROM puppet_logs;"),
			everyPlatform),
		newTable("puppet_state", puppet.PuppetStateColumns(), puppet.PuppetStateGenerate,
			table.WithDescription("State of every resource Puppet is managing."),
			table.WithExample("SELECT resource, changed, out_of_sync FROM puppet_state;"),
			everyPlatform),
		newTable("puppet_facts", puppet.PuppetFactsColumns(), puppet.PuppetFactsGenerate,
			table.WithDescription("Puppet facts."),
			table.WithExample("SELECT node, fact, value FROM puppet_facts;"),
			everyPlatform),
		newTable("google_chrome_profiles", chromeuserprofiles.GoogleChromeProfilesColumns(), chromeuserprofiles.GoogleChromeProfilesGenerate,
			table.WithDescription("Profiles configured in Google Chrome."),
			table.WithExample("SELECT username, email, name FROM google_chrome_profiles;"),
			everyPlatform),
		newTable("file_lines", fileline.FileLineColumns(), fileline.FileLineGenerate,
			table.WithDescription("The lines of the file that the path constraint names."),
			table.WithExample("SELECT line FROM file_lines WHERE path = '"+hostsFile+"';"),
			everyPlatform),
	}

	// Platform specific tables
	// if goos == "windows" {
	// If there were windows only tables, they would go here
	// }

	// mcp_servers and go_modules are not darwin-only: pkg/fsscan has a symlink-refusing
	// backend for POSIX (iterated openat with O_NOFOLLOW) and for Windows (os.Root plus a
	// reparse-point check and a post-open identity re-check), and the per-user client
	// locations in pkg/devclients resolve per OS. Platforms with neither backend report
	// unsupported rather than degrading, so these tables are registered where they can answer
	// safely and left unregistered where they cannot.
	if goos == "darwin" || goos == "windows" || goos == "linux" {
		plugins = append(plugins,
			newTable("mcp_servers", mcpservers.MCPServersColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return mcpservers.MCPServersGenerate(ctx, queryContext, socketPath)
				},
				table.WithDescription("Model Context Protocol servers configured per user and client, read from each client's own configuration files."),
				table.WithExample("SELECT user, client, server_name, command_basename, package_name, pinned_version FROM mcp_servers WHERE scan_complete = 1 AND server_name != '';"),
				everyPlatform),
			newTable("go_modules", gomodules.GoModulesColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return gomodules.GoModulesGenerate(ctx, queryContext, socketPath)
				},
				table.WithDescription("Go module versions that projects on this host require in go.mod or hash in go.sum, as the files state them."),
				table.WithExample("SELECT user, project_path, module_path, version FROM go_modules WHERE scan_complete = 1 AND module_path != '';"),
				everyPlatform),
			newTable("terraform_providers", terraformproviders.TerraformProvidersColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return terraformproviders.TerraformProvidersGenerate(ctx, queryContext, socketPath)
				},
				table.WithDescription("One row per provider that a project on this host pins in its .terraform.lock.hcl."),
				table.WithExample("SELECT user, project_path, provider_source, version, scan_complete FROM terraform_providers WHERE provider_source = 'registry.terraform.io/hashicorp/aws';"),
				everyPlatform),
		)
	}

	if goos == "linux" || goos == "darwin" {
		plugins = append(plugins,
			newTable("crowdstrike_falcon", crowdstrike_falcon.CrowdstrikeFalconColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return crowdstrike_falcon.CrowdstrikeFalconGenerate(ctx, queryContext, socketPath)
				},
				table.WithDescription("Basic information about the currently installed CrowdStrike Falcon sensor."),
				table.WithExample("SELECT agent_id, falcon_version, sensor_loaded FROM crowdstrike_falcon;"),
				darwinAndLinux),
		)
	}

	if goos == "darwin" {
		plugins = append(plugins,
			newTable("energy_impact", energyimpact.EnergyImpactColumns(), energyimpact.EnergyImpactGenerate,
				table.WithDescription("Process energy impact data from powermetrics."),
				table.WithExample("SELECT pid, name, energy_impact FROM energy_impact WHERE interval = 1000;"),
				darwinOnly),
			newTable("filevault_users", filevaultusers.FileVaultUsersColumns(), filevaultusers.FileVaultUsersGenerate,
				table.WithDescription("The users able to unlock the current boot volume when it is encrypted with FileVault."),
				table.WithExample("SELECT username, uuid FROM filevault_users;"),
				darwinOnly),
			newTable("local_network_permissions", localnetworkpermissions.LocalNetworkPermissionsColumns(), localnetworkpermissions.LocalNetworkPermissionsGenerate,
				table.WithDescription("Local network permission state for applications."),
				table.WithExample("SELECT bundle_id, display_name, state FROM local_network_permissions;"),
				darwinOnly),
			newTable("macos_profiles", macosprofiles.MacOSProfilesColumns(), macosprofiles.MacOSProfilesGenerate,
				table.WithDescription("Device-level configuration profiles that profiles -C reports, with a checksum of each profile's payloads."),
				table.WithExample("SELECT identifier, display_name, install_date FROM macos_profiles;"),
				darwinOnly),
			newTable("mdm", mdm.MDMInfoColumns(), mdm.MDMInfoGenerate,
				table.WithDescription("Information on the device's MDM enrollment."),
				table.WithExample("SELECT enrolled, server_url, installed_from_dep FROM mdm;"),
				darwinOnly),
			newTable("munki_info", munki.MunkiInfoColumns(), munki.MunkiInfoGenerate,
				table.WithDescription("Information from the last Munki run."),
				table.WithExample("SELECT version, success, errors, warnings FROM munki_info;"),
				darwinOnly),
			newTable("munki_installs", munki.MunkiInstallsColumns(), munki.MunkiInstallsGenerate,
				table.WithDescription("Items Munki is managing."),
				table.WithExample("SELECT name, installed_version, installed FROM munki_installs;"),
				darwinOnly),
			newTable("network_quality", networkquality.NetworkQualityColumns(), networkquality.NetworkQualityGenerate,
				table.WithDescription("Output from the networkQuality binary."),
				table.WithExample("SELECT dl_throughput_mbps, ul_throughput_mbps FROM network_quality;"),
				darwinOnly),
			newTable("pending_apple_updates", pendingappleupdates.PendingAppleUpdatesColumns(), pendingappleupdates.PendingAppleUpdatesGenerate,
				table.WithDescription("Updates macOS Software Update recommends, as it last recorded them."),
				table.WithExample("SELECT display_name, display_version, product_key FROM pending_apple_updates;"),
				darwinOnly),
			newTable("privileges_events", privileges.PrivilegesEventsColumns(), privileges.PrivilegesEventsGenerate,
				table.WithDescription("Audit events from Privileges.app, admin changes and tamper attempts on its own files, with the acting process's details."),
				table.WithExample("SELECT * FROM privileges_events WHERE last = '15m' AND event_type LIKE 'ADMIN_%';"),
				darwinOnly),
			newTable("macadmins_unified_log", unifiedlog.UnifiedLogColumns(), unifiedlog.UnifiedLogGenerate,
				table.WithDescription("Results from macOS' Unified Log."),
				table.WithExample(`SELECT * FROM macadmins_unified_log WHERE last = '1h' AND log_level = 'debug' AND predicate = 'processImagePath contains "mdmclient"';`),
				darwinOnly),
			newTable("macos_rsr", macosrsr.MacOSRsrColumns(), macosrsr.MacOSRsrGenerate,
				table.WithDescription("The Rapid Security Response installed on top of the running macOS version."),
				table.WithExample("SELECT macos_version, rsr_version, full_macos_version FROM macos_rsr;"),
				darwinOnly),
			newTable("sofa_security_release_info", sofa.SofaSecurityReleaseInfoColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return sofa.SofaSecurityReleaseInfoGenerate(ctx, queryContext, socketPath, sofaOpts...)
				},
				table.WithDescription("Every security release in the SOFA feed, from every macOS major version, whose product version is at or above the os_version constraint, which defaults to the running macOS version."),
				table.WithExample("SELECT update_name, product_version, unique_cves_count FROM sofa_security_release_info;"),
				darwinOnly),
			newTable("sofa_unpatched_cves", sofa.SofaUnpatchedCVEsColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return sofa.SofaUnpatchedCVEsGenerate(ctx, queryContext, socketPath, sofaOpts...)
				},
				table.WithDescription("The CVEs that are unpatched on the device, from SOFA."),
				table.WithExample("SELECT cve, patched_version, actively_exploited FROM sofa_unpatched_cves;"),
				darwinOnly),
			newTable("authdb", authdb.AuthDBColumns(), authdb.AuthDBGenerate,
				table.WithDescription("Rights in the macOS Authorization database."),
				table.WithExample("SELECT name, rule, mechanisms FROM authdb WHERE name = 'system.login.console';"),
				darwinOnly),
			newTable("wifi_network", wifi_network.WifiNetworkColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return wifi_network.WifiNetworkGenerate(ctx, queryContext, socketPath)
				},
				table.WithDescription("The current Wi-Fi network name from networksetup and security type from wdutil, with the interface, signal, noise, channel, channel width, channel band, transmit rate and mode from osquery's wifi_status table."),
				table.WithExample("SELECT ssid, interface, rssi FROM wifi_network;"),
				darwinOnly),
			newTable(alt_system_info.TableName, alt_system_info.AltSystemInfoColumns(),
				func(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
					return alt_system_info.AltSystemInfoGenerate(ctx, queryContext, socketPath)
				},
				table.WithDescription("An alternative to the system_info table that does not trigger the local network prompt on macOS 15.0."),
				table.WithExample("SELECT hostname, hardware_model, hardware_serial FROM alt_system_info;"),
				darwinOnly),
			newTable("macos_thermal_pressure", thermalthrottling.ThermalPressureColumns(), thermalthrottling.ThermalPressureGenerate,
				table.WithDescription("Whether macOS is thermally throttling the device, from powermetrics."),
				table.WithExample("SELECT thermal_pressure, is_throttling FROM macos_thermal_pressure;"),
				darwinOnly),
			newTable("macos_soc_power", socpower.SocPowerColumns(), socpower.SocPowerGenerate,
				table.WithDescription("Power draw in milliwatts for the CPU, GPU, Apple Neural Engine and total System on a Chip, plus the GPU active ratio, from powermetrics."),
				table.WithExample("SELECT cpu_power_mw, gpu_power_mw, combined_power_mw FROM macos_soc_power WHERE interval = 3000;"),
				darwinOnly),
			newTable("touchid_system_config", touchid.TouchIDSystemConfigColumns(), touchid.TouchIDSystemConfigGenerate,
				table.WithDescription("Machine-wide Touch ID and Secure Enclave configuration, from bioutil and ioreg."),
				table.WithExample("SELECT touchid_sensor_present, touchid_unlock FROM touchid_system_config;"),
				darwinOnly),
			newTable("touchid_user_config", touchid.TouchIDUserConfigColumns(), touchid.TouchIDUserConfigGenerate,
				table.WithDescription("Per-user Touch ID configuration and enrolled fingerprint count, from bioutil."),
				table.WithExample("SELECT uid, fingerprints_registered, effective_unlock FROM touchid_user_config;"),
				darwinOnly),
		)
	}

	return plugins
}

// newTable registers a table with its generate function wrapped by utils.RecoverPanics, so a
// panic in one table becomes an error for that query instead of ending the process that serves
// every table. opts carry the table's spec description, examples and platforms.
func newTable(name string, columns []table.ColumnDefinition, generate table.GenerateFunc, opts ...table.TableOpt) *table.Plugin {
	return table.NewPlugin(name, columns, utils.RecoverPanics(name, generate), opts...)
}
