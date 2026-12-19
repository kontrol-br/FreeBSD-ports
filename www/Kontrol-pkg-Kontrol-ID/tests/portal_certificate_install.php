<?php
/* Exercise the actual certificate decision without touching a running WebGUI. */
$src = file_get_contents(__DIR__ . '/../files/usr/local/pkg/kontrol_id.inc');
$start = strpos($src, 'function kontrol_id_restore_webgui_certificate(');
$end = strpos($src, 'function kontrol_id_load_pki_backup(', $start);
if ($start === false || $end === false) {
	throw new RuntimeException('Cannot locate portal certificate helpers.');
}
eval(substr($src, $start, $end - $start));

function check_portal($ok, $message) {
	if (!$ok) {
		throw new RuntimeException($message);
	}
	echo "PASS {$message}\n";
}
function kontrol_id_get_settings() { return $GLOBALS['settings']; }
function kontrol_id_set_settings($s) { $GLOBALS['settings'] = $s; }
function config_get_path($key, $default = null) { return $GLOBALS['cfg'][$key] ?? $default; }
function config_set_path($key, $value) {
	if ($key === 'cert/') {
		$GLOBALS['cfg']['cert'][$value['refid']] = $value;
	} else {
		$GLOBALS['cfg'][$key] = $value;
	}
}
function config_del_path($key) { unset($GLOBALS['cfg'][$key]); }
function kontrol_id_portal_url() { return 'https://portal.example.test/'; }
function is_hostname($host) { return $host === 'portal.example.test'; }
function lookup_cert($ref) { return $GLOBALS['cfg']['cert'][$ref] ?? []; }
function lookup_ca($ref) { return ['refid' => $ref]; }
function kontrol_id_extract_item($item) { return $item; }
function kontrol_id_ca_is_usable($ca) { return true; }
function kontrol_id_certificate_matches_ca($cert, $ca) { return !empty($cert['managed']); }
function kontrol_id_certificate_covers_host($cert, $host) { return !empty($cert['managed']); }
function kontrol_id_portal_certificate_sans($settings, $host) { return ['DNS:' . $host]; }
function cert_create(&$cert, ...$args) {
	$cert['managed'] = true;
	return true;
}

$cfg = ['system/webgui/protocol' => 'https', 'system/webgui/ssl-certref' => 'admin',
    'cert' => ['admin' => ['crt' => 'original', 'prv' => 'original']]];
$settings = ['ca_ref' => 'test-ca', 'enable' => '', 'manage_portal_certificate' => 'on', 'portal_url' => ''];
$initial = [$cfg, $settings];
foreach (['install', 'subsequent resync'] as $step) {
	$result = kontrol_id_ensure_portal_certificate();
	check_portal(!$result['changed'] && !$result['restart_webgui'] && [$cfg, $settings] === $initial,
	    "Disabled {$step} leaves WebGUI unchanged");
}
$settings['enable'] = 'on';
$result = kontrol_id_ensure_portal_certificate();
check_portal($result['changed'] && $result['restart_webgui'] &&
    $cfg['system/webgui/ssl-certref'] === $settings['portal_cert_ref'] &&
    $settings['previous_webgui_cert_ref'] === 'admin', 'Activation applies the managed certificate');
$settings['enable'] = '';
$before = [$cfg, $settings];
$result = kontrol_id_ensure_portal_certificate();
check_portal(!$result['restart_webgui'] && [$cfg, $settings] === $before,
    'Disabled upgrade preserves existing certificate references');
$settings['manage_portal_certificate'] = '';
$result = kontrol_id_ensure_portal_certificate();
check_portal($result['restart_webgui'] && $cfg['system/webgui/ssl-certref'] === 'admin',
    'Explicit opt-out restores the administrator certificate');
[$cfg, $settings] = $initial;
$result = kontrol_id_prepare_secure_provisioning();
check_portal($result['restart_webgui'] && $cfg['system/webgui/ssl-certref'] === $settings['portal_cert_ref'],
    'Explicit secure provisioning works before activation');
