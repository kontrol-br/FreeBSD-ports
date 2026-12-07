<?php
// Run on a DEV appliance as the proxy service user. Pass the test password on stdin.
// All configuration overrides below are confined to this PHP process.
if (PHP_SAPI !== 'cli' || $argc !== 4 || posix_getpwuid(posix_geteuid())['name'] !== 'proxy') {
	fwrite(STDERR, "Run as proxy: php basic_ldaps.php <server> <allowed AD user> <unrelated CA ref>\n");
	exit(2);
}
require_once('/usr/local/pkg/kontrol_id.inc');
[, $name, $user, $other_ca] = $argv;
$password = rtrim(stream_get_contents(STDIN), "\r\n");
$settings = kontrol_id_get_settings();
$servers = config_get_path('system/authserver', []);
$index = array_search($name, array_column($servers, 'name'), true);
$ca = $servers[$index]['ldap_caref'] ?? '';
if ($index === false || $password === '' || $ca === '' || $ca === $other_ca ||
    empty(kontrol_id_extract_item(lookup_ca($other_ca))['crt']) ||
    !str_contains($servers[$index]['ldap_urltype'] ?? '', 'SSL')) {
	throw new RuntimeException('Select an LDAPS server and a separate test CA.');
}
$settings['basic_auth_mode'] = 'local_ad';
$settings['basic_auth_server'] = $name;
config_set_path('installedpackages/kontrolid/config/0', $settings);
foreach ([[$ca, true], [$ca, true], [$other_ca, false], [$ca, true]] as [$trust, $expect]) {
	$servers[$index]['ldap_caref'] = $trust;
	config_set_path('system/authserver', $servers);
	if (kontrol_id_authenticate_basic($user, $password) !== $expect) {
		throw new RuntimeException('Unexpected result for a consecutive Basic LDAPS login.');
	}
}
echo "Basic LDAPS service-user checks passed\n";
