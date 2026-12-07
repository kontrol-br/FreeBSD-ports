<?php
/* DEV HTTPS regression. Credentials are stdin-only; cookies stay in memory. */
$test_credentials=json_decode(stream_get_contents(STDIN),true);
$test_root=$argv[1]??'';
if(!is_array($test_credentials)||!is_dir($test_root)){exit(2);}
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
function gui_check($ok,$message){if(!$ok){throw new RuntimeException($message);}echo "PASS {$message}\n";}
function gui_csrf($html){
	$doc=new DOMDocument();@$doc->loadHTML($html);$xpath=new DOMXPath($doc);
	$node=$xpath->query('//input[@name="__csrf_magic"]')->item(0);
	if(!$node){throw new RuntimeException('Native CSRF field missing.');}return $node->getAttribute('value');
}
$test_handle=curl_init();
curl_setopt_array($test_handle,array(CURLOPT_RETURNTRANSFER=>true,CURLOPT_CAINFO=>KONTROL_ID_CA_FILE,
	CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_PROXY=>'',CURLOPT_TIMEOUT=>20,
	CURLOPT_COOKIEFILE=>'',CURLOPT_FOLLOWLOCATION=>true));
function gui_request($path,$fields=null){
	global $test_handle;
	curl_setopt($test_handle,CURLOPT_URL,'https://192.168.1.1/'.$path);
	if($fields===null){curl_setopt($test_handle,CURLOPT_HTTPGET,true);}else{
		curl_setopt($test_handle,CURLOPT_POSTFIELDS,http_build_query($fields));}
	$body=curl_exec($test_handle);$code=curl_getinfo($test_handle,CURLINFO_RESPONSE_CODE);
	if($body===false){throw new RuntimeException('GUI TLS/transport failed: '.curl_error($test_handle));}
	return array($code,$body,curl_getinfo($test_handle,CURLINFO_CONTENT_TYPE));
}
try{
	$login=gui_request('index.php');
	$session=gui_request('index.php',array('__csrf_magic'=>gui_csrf($login[1]),'usernamefld'=>$test_credentials['username'],
		'passwordfld'=>$test_credentials['password'],'login'=>'Sign In'));
	unset($test_credentials);
	$fixture=json_decode(file_get_contents($test_root.'/mock-fixture.json'),true);
	$page=gui_request('kontrol_id_status.php?view=stations&q='.rawurlencode($fixture['id']));
	gui_check($page[0]===200&&strpos($page[1],'<th>Registered ID</th>')!==false&&strpos($page[1],'<th>Comment</th>')!==false,
		'authenticated station page exposes ID and comment columns');
	gui_check(strpos($page[1],htmlspecialchars($fixture['id']))!==false&&strpos($page[1],'PC de vendas atualizado')!==false,
		'station search finds the assigned ID and its comment');
	$download=gui_request('kontrol_id_provisioner.php');
	gui_check($download[0]===200&&strpos($download[2],'portable-executable')!==false&&substr($download[1],0,2)==='MZ',
		'authenticated download returns the real Windows executable');
	$binary=file_get_contents('/usr/local/www/kontrol-id/Kontrol-ID-Provisioner.exe');
	gui_check(substr($download[1],0,strlen($binary))===$binary&&substr($download[1],-8)==='KIDCFG01',
		'download contains the current executable and embedded public trust configuration');
	$footer=substr($download[1],-44);$length=unpack('N',substr($footer,32,4))[1];
	$payload=substr($download[1],-44-$length,$length);
	gui_check(hash_equals(substr($footer,0,32),hash('sha256',$payload,true)),'embedded configuration checksum validates');
	file_put_contents($test_root.'/Kontrol-ID-Provisioner-configured.exe',$download[1]);
	$removed=gui_request('kontrol_id_status.php?view=stations&q='.rawurlencode($fixture['id']),
		array('__csrf_magic'=>gui_csrf($page[1]),'revoke_endpoint'=>$fixture['fingerprint']));
	gui_check($removed[0]===200&&strpos($removed[1],'Station removed.')!==false,'native GUI Remove succeeds with CSRF validation');
	$db=new SQLite3(KONTROL_ID_DB,SQLITE3_OPEN_READONLY);
	gui_check(!kontrol_id_station_id_in_use($db,$fixture['id']),'removing a station releases its administrative ID');$db->close();
	echo "GUI HTTPS and download tests passed.\n";
}catch(Throwable $error){echo 'FAIL '.$error->getMessage()."\n";exit(1);}
finally{curl_close($test_handle);unset($test_credentials);}
