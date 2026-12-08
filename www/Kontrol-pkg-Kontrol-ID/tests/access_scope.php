<?php
require_once(__DIR__ . '/../files/usr/local/pkg/kontrol_id_access.inc');
function verify($condition, $message) {
	if (!$condition) { throw new Exception($message); }
}
foreach (array(
	array(array('192.168.1.0/24'),array('192.168.1.11','192.168.1.102')),
	array(array('192.168.1.100-192.168.1.105'),array('192.168.1.101','192.168.1.105')),
	array(array('192.168.1.11'),array('192.168.1.11')),
	array(array('192.168.1.11'),array()),
	array(array('0.0.0.0/0'),array('0.0.0.0','255.255.255.255','192.168.1.102'))
) as [$scope,$allowed]) {
	$pending = kontrol_id_access_pending($scope,$allowed);
	foreach ($allowed as $ip) { verify(!kontrol_id_access_contains($ip,$pending),'Authorized address still pending: '.$ip); }
	for ($i=0;$i<256;++$i) {
		$ip = '192.168.1.'.$i;
		verify(kontrol_id_access_contains($ip,$pending) ===
			(kontrol_id_access_contains($ip,$scope) && !in_array($ip,$allowed,true)), 'Scope mismatch: '.$ip);
	}
}
echo "Access scope subtraction: PASS\n";
$runtime = array('sources'=>array('192.168.1.0/24'), 'interfaces'=>array('lan'=>array('ip'=>'192.168.1.1')));
$path = tempnam(sys_get_temp_dir(), 'kid-iot-');
try {
	file_put_contents($path, "192.168.1.11\t192.168.1.1\tprinter\tOffice\n" .
		"192.168.1.12\t192.168.2.1\twrong-interface\tOffice\n" .
		"192.168.2.13\t192.168.1.1\toutside\tOffice\n" .
		"192.168.1.14\t192.168.1.1\tmissing-group\t\n");
	$devices = kontrol_id_access_devices($runtime, $path);
	verify($devices === array('192.168.1.11'=>'192.168.1.1'), 'Invalid IoT scope');
	$logins = array('192.168.1.50');
	$pending = kontrol_id_access_pending($runtime['sources'], $logins);
	$capture = kontrol_id_access_pending($runtime['sources'], array_merge($logins, array_keys($devices)));
	verify(kontrol_id_access_contains('192.168.1.11', $pending), 'IoT must remain restricted');
	verify(!kontrol_id_access_contains('192.168.1.11', $capture), 'IoT must skip HTTP portal capture');
	verify(kontrol_id_access_contains('192.168.1.12', $capture), 'Unregistered host must sign in');
	verify(!kontrol_id_access_contains('192.168.1.50', $capture), 'Portal login must stay valid');
	file_put_contents($path, '');
	verify(!kontrol_id_access_devices($runtime, $path), 'Device removal must take effect');
} finally { unlink($path); }
verify(!kontrol_id_access_devices($runtime, $path), 'Missing device file must require login');
echo "IoT proxy-only identification: PASS\n";
$ldap = array('type'=>'ldap');
verify(kontrol_id_portal_account('KONTROL\\Teste',$ldap)==='Teste','NetBIOS login normalization');
verify(kontrol_id_portal_account('teste@kontrol.corp',$ldap)==='teste','UPN login normalization');
verify(kontrol_id_portal_account('teste)(memberOf=*)',$ldap)==='','LDAP group-filter injection rejected');
verify(kontrol_id_portal_account('local@name',array('type'=>'local'))==='local@name','Local username preserved');
echo "Portal account normalization: PASS\n";
