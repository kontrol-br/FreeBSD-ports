<?php

require_once('guiconfig.inc');
require_once('/usr/local/pkg/kontrol_id.inc');
require_once('/usr/local/pkg/kontrol_id_table.inc');

$pgtitle = array('Services', 'Kontrol-ID', 'Status and Enrollment');
$savemsg = '';
$saveerror = false;
$view = $_GET['view'] ?? '';
if (!in_array($view, array('stations', 'sessions'), true)) {
	$view = '';
}
$search = trim(substr($_GET['q'] ?? '', 0, 100));
$page = max(1, (int)($_GET['page'] ?? 1));
$page_size = 50;

kontrol_id_ensure_storage();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
	if (isset($_POST['prepare_secure_provisioning'])) {
		try {
			$provisioning_result = kontrol_id_prepare_secure_provisioning();
			write_config('Kontrol-ID secure HTTPS provisioning endpoint prepared.');
			if (!empty($provisioning_result['restart_webgui'])) {
				send_event('service restart webgui');
			}
			$savemsg = 'Secure provisioning is ready. Reopen this page using HTTPS if the WebGUI connection changes.';
		} catch (Exception $exception) {
			$saveerror = true;
			$savemsg = 'Secure provisioning could not be prepared: ' . $exception->getMessage();
		}
	} elseif (isset($_POST['mark_renewal']) && is_string($_POST['mark_renewal']) &&
		preg_match('/^[A-F0-9]{64}$/D', $_POST['mark_renewal'])) {
		$db = new SQLite3(KONTROL_ID_DB);
		$db->busyTimeout(2000);
		$mark = empty($_POST['cancel_renewal']);
		$stmt = $db->prepare('UPDATE endpoints SET renew_requested=:when WHERE cert_sha256=:fp AND revoked=0');
		$stmt->bindValue(':when', $mark ? time() : 0, SQLITE3_INTEGER);
		$stmt->bindValue(':fp', $_POST['mark_renewal'], SQLITE3_TEXT);
		$saveerror = !$stmt->execute() || $db->changes() !== 1;
		$db->close();
		$savemsg = $saveerror ? 'Station record changed. Refresh the list.' : ($mark ?
			'Marked for renewal. Run the Provisioner on this station and select Renovar certificado.' :
			'Renewal reminder cleared.');
	} elseif (isset($_POST['revoke_endpoint']) && preg_match('/^[A-Fa-f0-9]{64}$/D', $_POST['revoke_endpoint'])) {
		kontrol_id_station_change_lock();
		config_read_file(true, false);
		$db = new SQLite3(KONTROL_ID_DB);
		$stmt = $db->prepare('SELECT ip,hostname FROM endpoints WHERE cert_sha256=:fingerprint LIMIT 1');
		$stmt->bindValue(':fingerprint', strtoupper($_POST['revoke_endpoint']), SQLITE3_TEXT);
		$result = $stmt->execute();
		$endpoint = $result ? $result->fetchArray(SQLITE3_ASSOC) : false;
		$endpoint_ip = is_array($endpoint) ? (string)($endpoint['ip'] ?? '') : '';
		$endpoint_name = is_array($endpoint) ? (string)($endpoint['hostname'] ?? '') : '';
		if ($result instanceof SQLite3Result) {
			$result->finalize();
		}
		$db->exec('BEGIN IMMEDIATE');
		$stmt = $db->prepare('DELETE FROM endpoints WHERE cert_sha256=:fingerprint');
		$stmt->bindValue(':fingerprint', strtoupper($_POST['revoke_endpoint']), SQLITE3_TEXT);
		$stmt->execute();
		if ($endpoint_ip !== '') {
			$stmt = $db->prepare('DELETE FROM identities WHERE ip=:ip');
			$stmt->bindValue(':ip', $endpoint_ip, SQLITE3_TEXT);
			$stmt->execute();
			$stmt = $db->prepare('DELETE FROM portal_sessions WHERE ip=:ip');
			$stmt->bindValue(':ip', $endpoint_ip, SQLITE3_TEXT);
			$stmt->execute();
		}
		$db->exec('COMMIT');
		kontrol_id_station_save_metadata($db);
		$db->close();
		write_config('Kontrol-ID station removed by administrator: ' .
			($endpoint_name !== '' ? $endpoint_name : strtoupper($_POST['revoke_endpoint'])));
		$savemsg = 'Station removed.';
	} elseif (isset($_POST['revoke_session']) && filter_var($_POST['revoke_session'], FILTER_VALIDATE_IP)) {
		try {
			$db = new SQLite3(KONTROL_ID_DB);
			$revoked = kontrol_id_portal_revoke_session($db, $_POST['revoke_session'], $_POST['session_version'] ?? '');
			$saveerror = !$revoked;
			$savemsg = $revoked ? 'Portal session revoked.' : 'The session expired or changed. Refresh and try again.';
		} catch (Throwable $e) {
			$saveerror = true;
			$savemsg = 'Could not confirm portal session revocation. Check the access controller and refresh.';
			syslog(LOG_ERR, '[Kontrol-ID portal] Revocation failed: ' . $e->getMessage());
		} finally {
			if (isset($db)) { $db->close(); }
		}
	}
}

$db = new SQLite3(KONTROL_ID_DB, SQLITE3_OPEN_READONLY);
$now = time();
$endpoint_summary = $db->querySingle(
	'SELECT COUNT(*) AS active, ' .
	'COALESCE(SUM(CASE WHEN last_seen=0 THEN 1 ELSE 0 END),0) AS never_seen ' .
	'FROM endpoints WHERE revoked=0', true
);
$session_summary_stmt = $db->prepare(
	'SELECT COUNT(*) AS total, ' .
	'COALESCE(SUM(CASE WHEN revoked=0 AND expires_at>:now THEN 1 ELSE 0 END),0) AS active ' .
	'FROM portal_sessions'
);
$session_summary_stmt->bindValue(':now', $now, SQLITE3_INTEGER);
$session_summary_result = $session_summary_stmt->execute();
$session_summary = $session_summary_result ? $session_summary_result->fetchArray(SQLITE3_ASSOC) : array('total' => 0, 'active' => 0);

$rows = array();
$row_count = 0;
if ($view === 'stations') {
	$listing = new KontrolIdTable(['registered_id'=>'Registered ID','station_comment'=>'Comment','ip'=>'IP',
		'hostname'=>'Hostname','fqdn'=>'FQDN','enrolled_at'=>'Enrolled','last_seen'=>'Last Seen','cert_until'=>'Certificate expires','renew_requested'=>'Renewal'],
		$_GET, ['view'=>$view,'q'=>$search], 'hostname');
	$where = ' WHERE revoked=0';
	if ($search !== '') {
		$where .= ' AND (ip LIKE :search OR hostname LIKE :search OR fqdn LIKE :search OR registered_id LIKE :search OR station_comment LIKE :search)';
	}
	$count_stmt = $db->prepare('SELECT COUNT(*) FROM endpoints' . $where);
	if ($search !== '') {
		$count_stmt->bindValue(':search', '%' . $search . '%', SQLITE3_TEXT);
	}
	$count_result = $count_stmt->execute();
	$count_row = $count_result ? $count_result->fetchArray(SQLITE3_NUM) : array(0);
	$row_count = (int)$count_row[0];
	$max_page = max(1, (int)ceil($row_count / $page_size));
	$page = min($page, $max_page);
	$stmt = $db->prepare(
		'SELECT cert_sha256,ip,hostname,fqdn,enrolled_at,last_seen,registered_id,station_comment,cert_until,renew_requested FROM endpoints' . $where .
		' ORDER BY ' . $listing->stationOrder($db) . ' LIMIT :limit OFFSET :offset'
	);
	if ($search !== '') {
		$stmt->bindValue(':search', '%' . $search . '%', SQLITE3_TEXT);
	}
	$stmt->bindValue(':limit', $page_size, SQLITE3_INTEGER);
	$stmt->bindValue(':offset', ($page - 1) * $page_size, SQLITE3_INTEGER);
	$result = $stmt->execute();
	while ($result && ($row = $result->fetchArray(SQLITE3_ASSOC))) {
		$rows[] = $row;
	}
} elseif ($view === 'sessions') {
	$listing = new KontrolIdTable(['ip'=>'IP','username'=>'User','backend'=>'Backend',
		'created_at'=>'Created','expires_at'=>'Expires'], $_GET, ['view'=>$view,'q'=>$search], 'expires_at');
	// The mirror expires every few seconds. Sort and search the real lease fields.
	$leases = [];
	if (is_file(KID_ACCESS_DIR . '/sessions.db')) {
		$network_db = new SQLite3(KID_ACCESS_DIR . '/sessions.db', SQLITE3_OPEN_READONLY);
		$network_db->busyTimeout(1000);
		$result = $network_db->query('SELECT ip,username,backend,created AS created_at,expires AS expires_at,token
			FROM sessions WHERE expires>' . (int)$now);
		while ($result && ($lease = $result->fetchArray(SQLITE3_ASSOC))) {
			$lease['version'] = hash('sha256', $lease['token']);
			unset($lease['token']);
			$leases[$lease['ip']] = $lease;
		}
		$network_db->close();
	}
	$result = $db->query('SELECT ip,username,backend,created_at,expires_at FROM portal_sessions
		WHERE revoked=0 AND expires_at>' . (int)$now);
	while ($result && ($row = $result->fetchArray(SQLITE3_ASSOC))) {
		if (str_starts_with($row['backend'], 'kontrol-access:')) {
			if (!isset($leases[$row['ip']])) { continue; }
			$row = $leases[$row['ip']];
		} else {
			$row['version'] = kontrol_id_proxy_session_version($row);
		}
		if ($search === '' || stripos($row['ip'] . ' ' . $row['username'] . ' ' . $row['backend'], $search) !== false) {
			$rows[] = $row;
		}
	}
	$listing->sortRows($rows);
	$row_count = count($rows);
	$page = min($page, max(1, (int)ceil($row_count / $page_size)));
	$rows = array_slice($rows, ($page-1)*$page_size, $page_size);
}
$db->close();

$settings = kontrol_id_get_settings();
$chain_status = kontrol_id_chain_status();
$chain_ok = !empty($chain_status);
foreach ($chain_status as $check) {
	if (!$check['ok']) {
		$chain_ok = false;
		break;
	}
}
$identity_ca = kontrol_id_extract_item(lookup_ca($settings['ca_ref']));
$access_labels = array(
	'transparent' => 'Transparent identification',
	'transparent_no_identity' => 'Transparent without identification',
	'explicit_identity' => 'Explicit proxy with endpoint identification',
	'explicit_no_identity' => 'Explicit proxy without identification',
	'explicit' => 'Explicit proxy authentication',
);
$access_label = $access_labels[$settings['access_mode'] ?? 'transparent'] ??
	'Kontrol-ID gateway';
$configured_auth_plugin = trim((string)config_get_path(
	'installedpackages/e2guardianconfig/config/0/auth_plugin', ''));
if ($configured_auth_plugin !== '') {
	$configured_auth_plugin = implode(', ', array_map('basename',
		preg_split('/\s*,\s*/', $configured_auth_plugin)));
}
$engine_auth_plugin = '';
$engine_config = @file_get_contents('/usr/local/etc/e2guardian/e2guardian.conf');
if ($engine_config !== false &&
	preg_match_all('/^\s*authplugin\s*=\s*[\'\"]([^\'\"\r\n]*)[\'\"]/mi',
		$engine_config, $auth_matches)) {
	$engine_auth_plugin = implode(', ', array_map('basename', $auth_matches[1]));
}
$auth_plugin_active = $settings['enable'] === 'on' &&
	!empty($chain_status[0]['ok']);
$endpoint_identity_active = kontrol_id_endpoint_identity_mode($settings);
$provisioning_authority = trim((string)($_SERVER['HTTP_HOST'] ?? ''));
$provisioning_host = preg_match('/^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?$/D', $provisioning_authority) ?
	strtolower((string)parse_url('https://' . $provisioning_authority, PHP_URL_HOST)) : '';
$webcert_ref = (string)config_get_path('system/webgui/ssl-certref', '');
$webcert = kontrol_id_extract_item(lookup_cert($webcert_ref));
$provisioning_ready = config_get_path('system/webgui/protocol', 'https') === 'https' &&
	$provisioning_host !== '' &&
	kontrol_id_certificate_matches_ca($webcert, $identity_ca) &&
	kontrol_id_certificate_covers_host($webcert, $provisioning_host);

include('head.inc');

display_top_tabs(kontrol_id_tabs('status'));

if (!empty($savemsg)) {
	print_info_box($savemsg, $saveerror ? 'danger' : 'success');
}
?>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title">Managed Traffic Chain</h2></div>
	<div class="panel-body">
		<p><strong>Client &rarr; Kontrol-ID secure web gateway &rarr; Internet</strong></p>
		<p>
			Access: <strong><?=htmlspecialchars($access_label)?></strong> &nbsp;
			Inspection: <strong><?=($settings['traffic_mode'] === 'http_https') ? 'HTTP + HTTPS' : 'HTTP only'?></strong> &nbsp;
			Interfaces: <strong><?=htmlspecialchars(kontrol_id_normalize_interfaces($settings['intercept_interfaces']) ?: 'not selected')?></strong> &nbsp;
			CA: <strong><?=htmlspecialchars($identity_ca['descr'] ?? 'unavailable')?></strong>
		</p>
		<p>
			Authentication plugin: configured <code><?=htmlspecialchars($configured_auth_plugin ?: 'none')?></code>;
			engine configuration <code><?=htmlspecialchars($engine_auth_plugin ?: 'none')?></code>
			<?php if (!$auth_plugin_active): ?>
				<span class="text-muted">(service inactive)</span>
			<?php elseif ($configured_auth_plugin !== $engine_auth_plugin): ?>
				<span class="label label-warning">Mismatch</span>
			<?php elseif ($configured_auth_plugin === ''): ?>
				<span class="label label-default">No plugin selected</span>
			<?php else: ?>
				<span class="label label-success">Matches</span>
			<?php endif; ?>
		</p>
		<div class="alert alert-<?=$chain_ok ? 'success' : 'warning'?>">
			<?=$chain_ok ? 'The saved configuration matches the complete managed chain.' : 'The managed chain has configuration drift. Review the failed checks below and save General Settings to reapply it.'?>
		</div>
		<div class="table-responsive">
		<table class="table table-striped table-hover">
			<thead><tr><th>Component</th><th>Status</th><th>Expected configuration</th></tr></thead>
			<tbody>
			<?php foreach ($chain_status as $check): ?>
			<tr>
				<td><?=htmlspecialchars($check['name'])?></td>
				<td><?=$check['ok'] ? '<span class="label label-success">OK</span>' : '<span class="label label-danger">Needs attention</span>'?></td>
				<td><?=htmlspecialchars($check['detail'])?></td>
			</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		</div>
		<p class="help-block">Kontrol-ID owns the proxy, authentication, inspection and policy runtime while enabled. Use <a href="/pkg_edit.php?xml=kontrol_id.xml&amp;id=0">General Settings</a> to change the traffic mode or interfaces.</p>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title">WinRM certificates</h2></div>
	<div class="table-responsive"><table class="table table-striped table-hover">
		<thead><tr><th>Certificate</th><th>Expires</th><th>Days left</th><th>Status</th><th>Renewal</th></tr></thead>
		<tbody>
		<?php foreach (kontrol_id_certificate_inventory($settings) as $name=>$end):
			[$style,$label,$days] = kontrol_id_cert_status($end,$now); ?>
			<tr><td><?=htmlspecialchars($name)?></td><td><?=$end ? date('Y-m-d', $end) : '—'?></td>
			<td><?=$days ?? '—'?></td><td><span class="label label-<?=$style?>"><?=$label?></span></td>
			<td><?=$name === 'CA' ? 'Manual. Distribute the new CA before retiring this one.' :
				'Automatic for the managed client within 180 days of expiry, if the CA is valid long enough.'?></td></tr>
		<?php endforeach; ?>
		</tbody>
	</table></div>
	<div class="panel-body">
		<a class="btn btn-default btn-sm" href="?view=stations&amp;sort=cert_until&amp;dir=asc"><i class="fa fa-calendar"></i> Review station certificates</a>
		<p class="help-block">Warnings appear at 180, 90 and 30 days. To renew early, run the configured Provisioner on the station and select <strong>Renovar certificado</strong>. Marking a station creates a local reminder only. No scheduled task runs on Windows. Older enrollments may show an unknown expiry until renewed.</p>
	</div>
</div>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title">Windows Provisioning</h2></div>
	<div class="panel-body">
		<?php if (!$endpoint_identity_active): ?>
			<div class="alert alert-info">The Provisioner is available for advance station preparation. Automatic user and hostname queries remain on standby until an endpoint-identification mode is selected.</div>
		<?php endif; ?>
		<p>Download the Windows Provisioner configured with this appliance CA. The same executable can be reused on any number of stations and on other Kontrol appliances that share this CA.</p>
		<?php if (!$provisioning_ready): ?>
			<div class="alert alert-danger">The enrollment API requires an HTTPS WebGUI certificate issued by the selected Kontrol-ID CA and valid for the address used to access this appliance.</div>
			<form method="post" class="form-inline">
				<button class="btn btn-primary" type="submit" name="prepare_secure_provisioning" value="1"><i class="fa fa-lock"></i> Prepare secure provisioning</button>
			</form>
			<p class="help-block">This action creates and validates the managed server certificate before enabling HTTPS. The current WebGUI certificate and protocol are preserved if validation fails.</p>
		<?php else: ?>
			<a class="btn btn-success" href="/kontrol_id_provisioner.php" download><i class="fa fa-download"></i> Download configured Provisioner</a>
		<?php endif; ?>
		<p class="help-block">This executable contains the public certificate of the selected Kontrol-ID CA and the appliance address. Run it as administrator and authorize enrollment directly in the application with a Kontrol administrator account. Credentials and certificate data remain only in memory; no enrollment JSON file is created.</p>
		<p class="help-block">Each station creates its own non-exportable private key and receives a unique WinRM HTTPS server certificate. Kontrol-ID uses one appliance client certificate to authenticate its queries; no shared station private key is distributed.</p>
	</div>
</div>


<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title">Linux — CA and Portal Access</h2></div>
	<div class="panel-body">
		<p>Install the selected public CA on Linux, then let the user authenticate through the login portal. This tool creates no station enrollment, identity service or background task.</p>
		<?php if ($provisioning_ready): ?>
			<a class="btn btn-success" href="/kontrol_id_provisioner.php?platform=linux" download><i class="fa fa-linux"></i> Download Linux CA Provisioner</a>
		<?php else: ?>
			<p class="text-warning">Prepare secure provisioning in the section above before downloading.</p>
		<?php endif; ?>
		<p class="help-block">Run <code>sudo python3 Kontrol-ID-CA-Linux.py install</code>. Close browsers first. The invoking sudo user's existing Firefox and Chromium certificate databases are included when certutil is available. Use <code>--system-only</code> for system trust only, or <code>--browser-user USER</code> to select another user.</p>
		<p class="help-block">To remove only the managed CA imports: <code>sudo python3 Kontrol-ID-CA-Linux.py remove</code>. New browser profiles may require running the installer again. Initial system support: Debian/Ubuntu/Mint and Fedora/RHEL/Rocky/AlmaLinux.</p>
		<p class="help-block">Portal access requires traffic through Kontrol-ID and <strong>Unknown User Action: Redirect to Login</strong>. Installing the CA does not change proxy settings or the firewall policy. The portal identifies the authenticated user for the session.</p>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title">Identity Overview</h2></div>
	<div class="panel-body">
		<div class="row">
			<div class="col-sm-4 text-center"><h3><?=htmlspecialchars((int)($endpoint_summary['active'] ?? 0))?></h3><p>Active stations</p></div>
			<div class="col-sm-4 text-center"><h3><?=htmlspecialchars((int)($endpoint_summary['never_seen'] ?? 0))?></h3><p>Awaiting first query</p></div>
			<div class="col-sm-4 text-center"><h3><?=htmlspecialchars((int)($session_summary['active'] ?? 0))?></h3><p>Active portal sessions</p></div>
		</div>
		<p class="text-center">
			<a class="btn btn-default" href="?view=stations"><i class="fa fa-desktop"></i> Manage stations</a>
			<a class="btn btn-default" href="?view=sessions"><i class="fa fa-user"></i> Manage portal sessions</a>
		</p>
		<p class="help-block">Only currently enrolled stations are retained. Removing Kontrol-ID with the Provisioner also removes the station from this list. Runtime identity diagnostics remain available on the Real Time tab.</p>
	</div>
</div>

<?php if ($view === 'stations'): ?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title">Enrolled Stations</h2></div>
	<div class="panel-body">
		<form method="get" class="form-inline">
			<input type="hidden" name="view" value="stations"><?=$listing->inputs()?>
			<div class="form-group"><label class="sr-only" for="station-search">Search stations</label><input class="form-control" id="station-search" name="q" value="<?=htmlspecialchars($search)?>" placeholder="ID, IP, hostname or comment"></div>
			<button class="btn btn-primary" type="submit"><i class="fa fa-search"></i> Search</button>
			<a class="btn btn-default" href="?view=stations">Clear</a>
			<a class="btn btn-default pull-right" href="kontrol_id_status.php">Back to overview</a>
		</form>
	</div>
	<div class="panel-body table-responsive">
	<table class="table table-striped table-hover">
		<thead><tr><?=$listing->headers()?><th>Status</th><th></th></tr></thead>
		<tbody>
		<?php foreach ($rows as $row): ?>
		<tr>
			<td><?=htmlspecialchars($row['registered_id'])?></td><td><?=htmlspecialchars($row['station_comment'])?></td>
			<td><?=$row['ip'] !== '' ? htmlspecialchars($row['ip']) : '<span class="text-muted">Awaiting current IP</span>'?></td><td><?=htmlspecialchars($row['hostname'])?></td><td><?=htmlspecialchars($row['fqdn'])?></td>
			<td><?=htmlspecialchars(date('Y-m-d H:i:s', (int)$row['enrolled_at']))?></td>
			<td><?=$row['last_seen'] ? htmlspecialchars(date('Y-m-d H:i:s', (int)$row['last_seen'])) : 'Never'?></td>
			<?php [$style,$label,$days] = kontrol_id_cert_status((int)$row['cert_until'],$now); ?>
			<td class="text-nowrap"><?=$days === null ? '—' : date('Y-m-d', (int)$row['cert_until'])?>
				<?php if ($days !== null): ?><br><small><?=intval($days)?> days left</small><?php endif; ?></td>
			<td><form method="post">
				<input type="hidden" name="mark_renewal" value="<?=htmlspecialchars($row['cert_sha256'])?>">
				<?php if ($row['renew_requested']): ?>
				<span class="label label-info">Requested <?=date('Y-m-d',(int)$row['renew_requested'])?></span>
				<button type="submit" class="btn btn-xs btn-default" name="cancel_renewal" value="1">Clear</button>
				<?php else: ?>
				<button type="submit" class="btn btn-xs btn-default">Mark for renewal</button>
				<?php endif; ?>
			</form></td>
			<td><span class="label label-<?=$style?>"><?=$label?></span></td>
			<td><form method="post"><button class="btn btn-xs btn-danger" name="revoke_endpoint" value="<?=htmlspecialchars($row['cert_sha256'])?>">Remove</button></form></td>
		</tr>
		<?php endforeach; ?>
		<?php if (empty($rows)): ?><tr><td colspan="11">No station matches this search.</td></tr><?php endif; ?>
		</tbody>
	</table>
	<?php if ($row_count > $page_size): ?>
	<nav class="text-center"><ul class="pagination">
		<?php if ($page > 1): ?><li><a href="<?=$listing->pageUrl($page - 1)?>">&laquo; Previous</a></li><?php endif; ?>
		<li class="active"><span>Page <?=$page?> of <?=max(1, (int)ceil($row_count / $page_size))?></span></li>
		<?php if ($page * $page_size < $row_count): ?><li><a href="<?=$listing->pageUrl($page + 1)?>">Next &raquo;</a></li><?php endif; ?>
	</ul></nav>
	<?php endif; ?>
	</div>
</div>
<?php elseif ($view === 'sessions'): ?>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title">Manage Active Portal Sessions</h2></div>
	<div class="panel-body">
		<form method="get" class="form-inline">
			<input type="hidden" name="view" value="sessions"><?=$listing->inputs()?>
			<div class="form-group"><label class="sr-only" for="session-search">Search sessions</label><input class="form-control" id="session-search" name="q" value="<?=htmlspecialchars($search)?>" placeholder="IP, user or backend"></div>
			<button class="btn btn-primary" type="submit"><i class="fa fa-search"></i> Search</button>
			<a class="btn btn-default" href="?view=sessions">Clear</a>
			<a class="btn btn-default pull-right" href="kontrol_id_status.php">Back to overview</a>
		</form>
	</div>
	<div class="panel-body table-responsive">
	<table class="table table-striped table-hover">
		<thead><tr><?=$listing->headers()?><th>Status</th><th></th></tr></thead>
		<tbody>
		<?php foreach ($rows as $row): ?>
		<tr>
			<td><?=htmlspecialchars($row['ip'])?></td><td><?=htmlspecialchars($row['username'])?></td><td><?=htmlspecialchars($row['backend'])?></td>
			<td><?=htmlspecialchars(date('Y-m-d H:i:s', (int)$row['created_at']))?></td><td><?=htmlspecialchars(date('Y-m-d H:i:s', (int)$row['expires_at']))?></td>
			<td><span class="label label-success">Active</span></td>
			<td><form method="post">
				<input type="hidden" name="session_version" value="<?=htmlspecialchars($row['version'])?>">
				<button class="btn btn-xs btn-danger" name="revoke_session" value="<?=htmlspecialchars($row['ip'])?>">Revoke</button>
			</form></td>
		</tr>
		<?php endforeach; ?>
		<?php if (empty($rows)): ?><tr><td colspan="7">No active portal session matches this search.</td></tr><?php endif; ?>
		</tbody>
	</table>
	<?php if ($row_count > $page_size): ?>
	<nav class="text-center"><ul class="pagination">
		<?php if ($page > 1): ?><li><a href="<?=$listing->pageUrl($page - 1)?>">&laquo; Previous</a></li><?php endif; ?>
		<li class="active"><span>Page <?=$page?> of <?=max(1, (int)ceil($row_count / $page_size))?></span></li>
		<?php if ($page * $page_size < $row_count): ?><li><a href="<?=$listing->pageUrl($page + 1)?>">Next &raquo;</a></li><?php endif; ?>
	</ul></nav>
	<?php endif; ?>
	</div>
</div>
<?php endif; ?>

<?php include('foot.inc'); ?>
