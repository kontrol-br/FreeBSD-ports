<?php
require_once(__DIR__ . '/../files/usr/local/pkg/kontrol_id_directory.inc');

function check_directory($value, $message) {
	if (!$value) { throw new RuntimeException($message); }
}

$server = 'AD test';
$sid1 = '01020000000000052000000020020000';
$sid2 = '01020000000000052000000021020000';
$encoded = KID_AD_PREFIX . base64_encode(json_encode(['server'=>$server, 'groups'=>[
	['name'=>'Users, Sales', 'sid'=>$sid1], ['name'=>'Users, Sales', 'sid'=>$sid2]
]]));
check_directory(kontrol_id_directory_selection($encoded, $server) === [$sid1=>'Users, Sales', $sid2=>'Users, Sales'], 'Different SIDs must remain distinct');
check_directory(kontrol_id_directory_selection('Sales, Domain Users', $server) === null, 'Legacy list');
check_directory(kontrol_id_directory_summary('Domain Users', $server) === 'Domain Users', 'Legacy display');
foreach ([[$encoded,'Other server'], [KID_AD_PREFIX.'invalid',$server], [[], $server],
	[KID_AD_PREFIX.base64_encode('{"server":"AD test","groups":[]}'),$server]] as [$input,$backend]) {
	try { kontrol_id_directory_selection($input,$backend); }
	catch (InvalidArgumentException $e) { continue; }
	throw new RuntimeException('Invalid configuration was accepted');
}
echo "LDAP selection checks passed\n";
