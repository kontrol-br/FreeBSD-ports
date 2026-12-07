<?php
require_once('guiconfig.inc');
require_once('/usr/local/pkg/kontrol_id.inc');
require_once('/usr/local/pkg/kontrol_id_table.inc');
$pgtitle = array('Services', 'Kontrol-ID', 'Access Portal');
$settings = kontrol_id_get_settings();
$input_errors = array();
$savemsg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
	try {
		if (isset($_POST['revoke'])) {
			$ip = (string)$_POST['revoke'];
			if (!kontrol_id_access_revoke($ip) || !kontrol_id_access_confirm_revocation($ip)) {
				throw new RuntimeException('Could not confirm session revocation. Check the access controller and refresh.');
			}
			$savemsg = 'Portal session revoked.';
		} elseif (isset($_POST['save'])) {
			$previous = $settings;
			foreach (array('access_enable','access_auto_identity','access_manage_dhcp') as $key) {
				$settings[$key] = isset($_POST[$key]) ? 'on' : '';
			}
			$settings['access_interfaces'] = implode(',', array_filter((array)($_POST['access_interfaces'] ?? array()),
				fn($v) => is_string($v) && preg_match('/^[A-Za-z0-9_.]+$/D', $v)));
			$mode = $_POST['access_scope_mode'] ?? 'custom';
			if (!in_array($mode, ['custom', 'general'], true)) {
				throw new Exception('Select a valid portal source mode.');
			}
			$settings['access_scope_mode'] = $mode;
			if ($mode === 'custom') {
				if (!is_string($_POST['access_sources'] ?? null)) {
					throw new Exception('Reload the page and check the custom source networks.');
				}
				$settings['access_sources'] = str_replace("\r", '', $_POST['access_sources']);
			}
			$settings['access_http_port'] = (string)($_POST['access_http_port'] ?? '8089');
			$settings['access_hostname'] = strtolower(trim((string)($_POST['access_hostname'] ?? '')));
			$settings['access_cert_ref'] = trim((string)($_POST['access_cert_ref'] ?? ''));
			$hours = $_POST['portal_ttl_hours'] ?? '';
			if (!is_string($hours) || !ctype_digit($hours) || (int)$hours < 1 || (int)$hours > 24) {
				throw new Exception('Enter a portal session duration from 1 to 24 whole hours.');
			}
			$settings['portal_ttl'] = (string)((int)$hours * 3600);
			kontrol_id_access_portal_url($settings);
			if ($settings['access_cert_ref'] !== '') {
				kontrol_id_access_certificate($settings['access_cert_ref'], $settings['access_hostname']);
			}
			kontrol_id_access_runtime($settings);
			$snapshot = config_get_path('dhcpd', array());
			try {
				kontrol_id_access_dhcp($settings);
				kontrol_id_set_settings($settings);
				write_config('Kontrol-ID access portal scope and authorization settings saved.');
				kontrol_id_resync(false);
				mwexec('/usr/local/sbin/nginx -t -c /var/etc/nginx-webConfigurator.conf');
				send_event('service restart webgui');
				if (($settings['access_manage_dhcp'] ?? '') === 'on' || ($previous['access_manage_dhcp'] ?? '') === 'on') {
					require_once('services.inc'); services_dhcpd_configure();
				}
				$savemsg = 'Access portal saved. Only the selected sources require network authorization.';
			} catch (Throwable $e) {
				config_set_path('dhcpd', $snapshot); kontrol_id_set_settings($previous);
				write_config('Kontrol-ID access portal configuration restored after a failed update.');
				kontrol_id_access_configure(); filter_configure();
				throw $e;
			}
		}
	} catch (Throwable $e) { $input_errors[] = $e->getMessage(); }
}
$saved = kontrol_id_get_settings();
$inherit = ($settings['access_scope_mode'] ?? 'custom') === 'general';
try {
	$general_sources = kontrol_id_access_sources(array_replace($saved, ['access_scope_mode'=>'general']), []);
	$preview = $saved['identity_scope'] === 'all' ? 'All IPv4 sources' : implode(', ', $general_sources);
} catch (Throwable $e) {
	$preview = $e->getMessage();
}
$api = preg_replace('#/kontrol_id_portal\.php$#', '/kontrol_id_capport.php', kontrol_id_access_portal_url($saved));
$state = json_decode((string)@file_get_contents(KID_ACCESS_STATE), true);
$alive = ($state['updated'] ?? 0) >= time()-5;
$query = trim((string)($_GET['search'] ?? ''));
$rows = array_filter($state['sessions'] ?? array(), fn($row,$ip) => $query === '' ||
	stripos($ip . ' ' . $row['username'], $query) !== false, ARRAY_FILTER_USE_BOTH);
$listing = new KontrolIdTable(['ip'=>'IP','username'=>'User / ID','source'=>'Source','expires'=>'Expires'],
	$_GET, ['search'=>$query], 'ip', '#authorized-sessions');
foreach ($rows as $ip=>$row) { $rows[$ip]['ip'] = $ip; }
$listing->sortRows($rows);
$total = count($rows);
$page = min(max(0, (int)($_GET['page'] ?? 0)), max(0, (int)ceil($total/50)-1));
$rows = array_slice($rows, $page*50, 50);
include('head.inc'); display_top_tabs(kontrol_id_tabs('access'));
if ($input_errors) { print_input_errors($input_errors); }
if ($savemsg) { print_info_box($savemsg, 'success'); }
$egress_help = ($settings['access_mode'] ?? '') === 'explicit_identity'
	? 'After login, clients use the explicit proxy and its policy group. Direct access requires an administrator firewall rule, such as an exception for a device with a reserved IP. '
	: 'After login, the transparent access portal permits public IPv4 traffic subject to firewall rules. Only proxied connections receive URL and content filtering. ';
print_info_box($egress_help .
	'The selected interfaces must not provide routed IPv6; IPv6 is blocked on these interfaces while the portal is enabled.', 'info');
?>
<form method="post">
<div class="panel panel-default"><div class="panel-heading"><h2 class="panel-title">Network authorization</h2></div>
<div class="panel-body">
<div class="form-group"><label><input type="checkbox" name="access_enable" <?=($settings['access_enable']==='on'?'checked':'')?>> Enable Kontrol-ID access portal</label></div>
<div class="form-group"><label for="access_interfaces">Internal VLANs / interfaces</label>
<select class="form-control" id="access_interfaces" name="access_interfaces[]" multiple size="5">
<?php foreach (get_configured_interface_with_descr() as $name=>$description): if ($name==='wan') { continue; } ?>
<option value="<?=htmlspecialchars($name)?>" <?=in_array($name,explode(',',$settings['access_interfaces']),true)?'selected':''?>><?=htmlspecialchars($description)?></option>
<?php endforeach; ?></select>
<p class="help-block">Select the internal interfaces for portal discovery and HTTP capture. Clients outside the required networks can still open the HTTPS login page wherever firewall rules permit.</p></div>
<div class="form-group"><label for="access_scope_mode">Require portal login on</label>
<select class="form-control" id="access_scope_mode" name="access_scope_mode">
<option value="general" <?=$inherit?'selected':''?>>Use identification scope from General</option>
<option value="custom" <?=!$inherit?'selected':''?>>Custom source networks</option>
</select>
<p class="help-block" id="access_general_preview" <?=$inherit?'':'hidden'?>>IPv4 sources from <a href="/pkg_edit.php?xml=kontrol_id.xml&amp;id=0">General &gt; Unknown User Fallback</a>
<br><strong><?=htmlspecialchars($preview)?></strong><br>Changes applied in General also update the portal. Other sources keep their firewall rules and proxy ACLs.</p>
</div>
<div class="form-group" id="access_custom_sources" <?=$inherit?'hidden':''?>><label for="access_sources">Required source IPs, subnets, ranges or firewall aliases</label>
<textarea class="form-control" rows="5" id="access_sources" name="access_sources" <?=$inherit?'disabled':''?>><?=htmlspecialchars($settings['access_sources'])?></textarea>
<p class="help-block">One entry per line, comma or semicolon. Leave empty to require authorization on all primary IPv4 subnets of the selected interfaces. Other sources keep their existing firewall and proxy behavior.</p></div>
<div class="form-group"><label><input type="checkbox" name="access_auto_identity" <?=($settings['access_auto_identity']==='on'?'checked':'')?>> Automatically authorize valid Provisioner / WinRM identities</label>
<p class="help-block">Uses valid identification cache entries and their existing expiration. Unknown and expired identities are never authorized automatically.</p></div>
<div class="form-group"><label for="portal_ttl_hours">Portal session duration (hours)</label>
<input class="form-control" type="number" min="1" max="24" step="1" required id="portal_ttl_hours" name="portal_ttl_hours" value="<?=min(24, kontrol_id_portal_duration_hours($settings['portal_ttl']))?>"></div>
<div class="form-group"><label for="access_http_port">Internal HTTP capture port</label>
<input class="form-control" type="number" min="1024" max="65535" id="access_http_port" name="access_http_port" value="<?=htmlspecialchars($settings['access_http_port'])?>"></div>
<div class="form-group"><label for="access_hostname">Portal DNS name</label>
<input class="form-control" type="text" id="access_hostname" name="access_hostname" value="<?=htmlspecialchars($settings['access_hostname'] ?? '')?>">
<p class="help-block">Configure an internal DNS record pointing this name to the firewall's portal interface.</p></div>
<div class="form-group"><label for="access_cert_ref">Portal TLS certificate</label>
<select class="form-control" id="access_cert_ref" name="access_cert_ref">
<option value="">Use the WebGUI hostname and certificate</option>
<?php foreach (config_get_path('cert', array()) as $cert): if (empty($cert['crt']) || empty($cert['prv'])) { continue; } ?>
<option value="<?=htmlspecialchars($cert['refid'])?>" <?=($settings['access_cert_ref'] ?? '') === $cert['refid'] ? 'selected' : ''?>><?=htmlspecialchars($cert['descr'] ?? $cert['refid'])?></option>
<?php endforeach; ?></select>
<p class="help-block">For a dedicated portal hostname, select the matching server certificate from Certificate Manager.</p></div>
<p>Portal authentication: <strong><?=htmlspecialchars(['local'=>'Local only', 'ad'=>'AD only', 'local_ad'=>'Local + AD'][$settings['portal_auth_mode']] ?? 'Invalid mode')?></strong>.
<?php if (in_array($settings['portal_auth_mode'], ['local', 'local_ad'], true)): ?>
Authorized local group: <strong><?=htmlspecialchars($settings['local_group'])?></strong>.
<?php endif; ?>
<?php if (in_array($settings['portal_auth_mode'], ['ad', 'local_ad'], true)): ?>
AD server: <strong><?=htmlspecialchars($settings['auth_server'])?></strong>. Allowed AD groups: <strong><?=htmlspecialchars(kontrol_id_directory_summary($settings['ad_groups'], $settings['auth_server']))?></strong>.
<?php endif; ?>
Configure these in <a href="/pkg_edit.php?xml=kontrol_id.xml&amp;id=0">General</a>.</p>
<div class="form-group"><label><input type="checkbox" name="access_manage_dhcp" <?=($settings['access_manage_dhcp']==='on'?'checked':'')?>> Manage DHCP Option 114 on selected interfaces</label></div>
<p class="help-block">For an external DHCP server, set Option 114 to the HTTPS API URL below. Discovery affects compatible desktops and phones. Clients must trust the portal/API certificate. HTTP probes are redirected; HTTPS traffic is not intercepted merely to display the login portal.</p>
<p>CAPPORT API: <code><?=htmlspecialchars($api)?></code></p>
<button class="btn btn-primary" type="submit" name="save" value="1"><i class="fa fa-save"></i> Save and apply</button>
</div></div></form>
<div id="authorized-sessions" class="panel panel-default"><div class="panel-heading"><h2 class="panel-title">Authorized sessions — <?=$alive?'controller online':'controller offline / portal disabled'?></h2></div>
<div class="panel-body"><form method="get" action="#authorized-sessions"><?=$listing->inputs()?><input name="search" placeholder="IP or user" value="<?=htmlspecialchars($query)?>"> <button class="btn btn-default">Search</button></form></div>
<div class="table-responsive"><table class="table table-striped table-hover"><thead><tr><?=$listing->headers()?><th></th></tr></thead><tbody>
<?php foreach ($rows as $row): $ip=$row['ip']; ?>
<tr><td><?=htmlspecialchars($ip)?></td><td><?=htmlspecialchars($row['username'])?></td><td><?=htmlspecialchars($row['source'])?></td><td><?=date('Y-m-d H:i:s',$row['expires'])?></td><td>
<form method="post"><button class="btn btn-danger btn-xs" name="revoke" value="<?=htmlspecialchars($ip)?>">Revoke</button></form></td></tr>
<?php endforeach; ?></tbody></table></div><div class="panel-footer"><?=$total?> sessions.
<?php if ($page>0): ?><a href="<?=$listing->pageUrl($page-1)?>">Previous</a><?php endif; ?>
<?php if (($page+1)*50<$total): ?><a href="<?=$listing->pageUrl($page+1)?>">Next</a><?php endif; ?></div></div>
<script>
events.push(function() {
	const mode = document.getElementById('access_scope_mode');
	function showSources() {
		const inherited = mode.value === 'general';
		document.getElementById('access_general_preview').hidden = !inherited;
		document.getElementById('access_custom_sources').hidden = inherited;
		document.getElementById('access_sources').disabled = inherited;
	}
	mode.addEventListener('change', showSources);
	showSources();
});
</script>
<?php include('foot.inc'); ?>
