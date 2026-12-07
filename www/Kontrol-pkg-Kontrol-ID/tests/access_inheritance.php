<?php
/* Run on DEV. Test candidates in memory without applying config or PF. */
require_once('/usr/local/pkg/kontrol_id.inc');
function check_scope($actual, $expected, $name) {
	if ($actual !== $expected) { throw new RuntimeException($name); }
	echo "PASS $name\n";
}
$settings = kontrol_id_get_settings();
$settings['access_sources'] = '192.0.2.0/24';
$settings['identity_scope'] = 'selected';
$settings['identity_scope_interfaces'] = '';
$settings['identity_scope_sources'] = "198.51.100.20-198.51.100.30, 203.0.113.15/24\n2001:db8::/64";
$interfaces = ['lan'=>[]];
unset($settings['access_scope_mode']);
check_scope(kontrol_id_access_sources($settings, $interfaces), ['192.0.2.0/24'], 'legacy portal scope retained');
$settings['access_scope_mode'] = 'general';
check_scope(kontrol_id_access_sources($settings, $interfaces), ['198.51.100.20-198.51.100.30','203.0.113.0/24'], 'IPv4 range and subnet inherited');
$settings['identity_scope_sources'] = '198.51.100.45';
check_scope(kontrol_id_access_sources($settings, $interfaces), ['198.51.100.45'], 'General changes take effect without copying');
foreach (['', '2001:db8::/64', '192.0.2.9-192.0.2.1'] as $input) {
	$settings['identity_scope_sources'] = $input;
	$rejected = false;
	try { kontrol_id_access_sources($settings, $interfaces); }
	catch (Exception $exception) { $rejected = true; }
	check_scope($rejected, true, 'invalid or IPv6-only scope rejected');
}
$settings['identity_scope_sources'] = '';
$settings['identity_scope_interfaces'] = 'lan';
$primary = gen_subnet(get_interface_ip('lan'), get_interface_subnet('lan')) . '/' . get_interface_subnet('lan');
check_scope(kontrol_id_access_sources($settings, $interfaces), [$primary], 'LAN subnet inherited');
$settings['identity_scope'] = 'all';
check_scope(kontrol_id_access_sources($settings, $interfaces), ['0.0.0.0/0'], 'all IPv4 including routed networks');
$settings['access_scope_mode'] = 'custom';
check_scope(kontrol_id_access_sources($settings, $interfaces), ['192.0.2.0/24'], 'independent custom list restored');
$settings['access_sources'] = '';
check_scope(kontrol_id_access_sources($settings, $interfaces), [$primary], 'custom empty uses primary subnet');
