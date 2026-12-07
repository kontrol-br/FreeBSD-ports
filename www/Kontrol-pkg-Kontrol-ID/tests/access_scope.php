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
$ldap = array('type'=>'ldap');
verify(kontrol_id_portal_account('KONTROL\\Teste',$ldap)==='Teste','NetBIOS login normalization');
verify(kontrol_id_portal_account('teste@kontrol.corp',$ldap)==='teste','UPN login normalization');
verify(kontrol_id_portal_account('teste)(memberOf=*)',$ldap)==='','LDAP group-filter injection rejected');
verify(kontrol_id_portal_account('local@name',array('type'=>'local'))==='local@name','Local username preserved');
echo "Portal account normalization: PASS\n";
