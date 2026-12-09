<?php
/* Standalone PHP/SQLite tests. No appliance configuration or live account. */
require_once __DIR__.'/../files/usr/local/pkg/kontrol_id_station_identity.inc';
require_once __DIR__.'/../files/usr/local/pkg/kontrol_id_certificates.inc';
function expect_cert($condition,$name) {
	if (!$condition) { throw new RuntimeException($name); }
	echo "PASS $name\n";
}
function expect_rejection($callback,$name) {
	try { $callback(); } catch (DomainException $e) { expect_cert(true,$name); return; }
	throw new RuntimeException($name);
}
$now=time();
foreach ([0=>'expired',30=>'within 30 days',31=>'within 90 days',90=>'within 90 days',
	91=>'within 180 days',180=>'within 180 days',181=>''] as $days=>$status) {
	expect_cert(kontrol_id_certificate_warning($now+$days*86400,$now)===$status,'warning at day '.$days);
}
expect_cert(kontrol_id_cert_status(0,$now)[2]===null,'no invented expiry');
$msg='adf37301-ad0a-456b-9953-6178ffd5fea8';
$request=kontrol_id_winrm_computer_get('pc.lab',5986,'pc',$msg);
expect_cert(str_contains($request, KID_WINRM_COMPUTER_URI) && str_contains($request,'/transfer/Get</a:Action>') &&
	str_contains($request, '<w:Selector Name="Name">pc</w:Selector>'), 'check the same WMI class as the helper');
$response='<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" ' .
	'xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">' .
	'<s:Header><a:RelatesTo>uuid:'.$msg.'</a:RelatesTo></s:Header><s:Body>' .
	'<p:Win32_ComputerSystem xmlns:p="'.KID_WINRM_COMPUTER_URI.'"><p:Name>PC</p:Name></p:Win32_ComputerSystem></s:Body></s:Envelope>';
expect_cert(kontrol_id_winrm_computer_matches($response,'pc',$msg),'logged-off computer with matching name');
expect_cert(!kontrol_id_winrm_computer_matches($response,'other',$msg),'reject another host');
expect_cert(!kontrol_id_winrm_computer_matches($response,'pc','stale'),'reject another message');
expect_cert(!kontrol_id_winrm_computer_matches(str_replace(KID_WINRM_COMPUTER_URI,'urn:fake',$response),'pc',$msg),'reject unrelated resource');
expect_cert(!kontrol_id_winrm_computer_matches('<!DOCTYPE s:Envelope>'.$response,'pc',$msg),'reject DTD');
expect_cert(!kontrol_id_winrm_computer_matches('<s:Fault>','pc',$msg),'reject malformed SOAP');
$key=openssl_pkey_new(['private_key_bits'=>2048]);
$csr=openssl_csr_new(['commonName'=>'test-ca'],$key);
foreach ([7300,400,1] as $duration) {
	openssl_x509_export(openssl_csr_sign($csr,null,$key,$duration),$pem);
	try {
		$leaf=kontrol_id_winrm_lifetime(['crt'=>base64_encode($pem)]);
		expect_cert($duration===7300 ? $leaf===3650 : ($duration===400 && in_array($leaf,[398,399])),'CA bound '.$duration);
	} catch (RuntimeException $e) {
		if ($duration!==1) { throw $e; }
		expect_cert(true,'near-expired CA rejected');
	}
}
$db=new SQLite3(':memory:');
$db->enableExceptions(true);
$db->exec("CREATE TABLE endpoints(cert_sha256 TEXT PRIMARY KEY,ip TEXT,hostname TEXT,fqdn TEXT,enrolled_at INTEGER,last_seen INTEGER DEFAULT 0,revoked INTEGER DEFAULT 0);
	CREATE TABLE identities(ip TEXT);CREATE TABLE portal_sessions(ip TEXT);CREATE TABLE enrollment_authorizations(code_hash TEXT)");
kontrol_id_station_identity_schema($db);
$old=['cert_sha256'=>str_repeat('A',64),'hostname'=>'test','fqdn'=>'test.local','registered_id'=>'qa.test',
	'station_comment'=>'Test station','ip'=>'192.0.2.3','cert_until'=>$now+86400];
kontrol_id_station_store($db,$old);
$setup=kontrol_id_station_stage($db,$old['cert_sha256'],$old);
$db->exec("INSERT INTO identities(ip) VALUES('192.0.2.3'),('192.0.2.4'); INSERT INTO portal_sessions(ip) VALUES('192.0.2.3')");
$verify=fn($works)=>kontrol_id_station_confirm($db,$setup,$old['ip'],fn($s)=>$s===$old && $works,static function(){});
expect_rejection(fn()=>$verify(false),'WMI failure is visible on initial setup');
expect_cert($db->querySingle('SELECT count(*) FROM identities')===2,'failed setup leaves the cache intact');
expect_cert(!$verify(true) && !$verify(false),'setup confirmation is idempotent without re-enrollment');
expect_cert($db->querySingle('SELECT group_concat(ip) FROM identities')==='192.0.2.4' &&
	$db->querySingle('SELECT count(*) FROM portal_sessions')===1,'clear initial miss for this station only');
$new=array_replace($old,['cert_sha256'=>str_repeat('B',64),'cert_until'=>$now+3650*86400]);
$token=kontrol_id_station_stage($db,$old['cert_sha256'],$new);
$second=kontrol_id_station_stage($db,$old['cert_sha256'],$new);
$confirm=fn($token,$ip,$result)=>kontrol_id_station_confirm($db,$token,$ip,fn($s)=>$s===$new && $result,static function(){});
expect_rejection(fn()=>$confirm($token,'192.0.2.4',true),'foreign station rejected');
expect_rejection(fn()=>$confirm(str_repeat('0',64),$old['ip'],true),'unknown token rejected');
expect_rejection(fn()=>$confirm($token,$old['ip'],false),'failed WinRM probe');
expect_cert($db->querySingle('SELECT cert_sha256 FROM endpoints')===$old['cert_sha256'],'unchanged after failed probe');
expect_cert($confirm($token,$old['ip'],true),'valid renewal committed');
expect_cert(!$confirm($token,$old['ip'],false),'lost acknowledgment can be retried');
expect_rejection(fn()=>$confirm($second,$old['ip'],true),'concurrent stale replacement rejected');
$rows=kontrol_id_station_current_metadata($db);
expect_cert(count($rows)===1 && $rows[0]['cert_sha256']===$new['cert_sha256'] &&
	$rows[0]['registered_id']==='qa.test' && $rows[0]['station_comment']==='Test station' &&
	$rows[0]['cert_until']===$new['cert_until'],'ID, comment and expiration retained');
$db->exec('DELETE FROM endpoints');
kontrol_id_station_restore_metadata($db,$rows);
expect_cert(kontrol_id_station_current_metadata($db)===$rows,'expiry restored');
$token=kontrol_id_station_stage($db,$new['cert_sha256'],$old);
$db->exec('UPDATE station_renewals SET deadline=1');
expect_rejection(fn()=>$confirm($token,$old['ip'],true),'expired request rejected');
$token=kontrol_id_station_stage($db,$new['cert_sha256'],$old);
expect_rejection(fn()=>kontrol_id_station_confirm($db,$token,$old['ip'],fn()=>true,
	fn()=>$db->exec('DELETE FROM endpoints')),'revocation during verification wins');
