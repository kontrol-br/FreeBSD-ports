<?php
/* DEV-only portal regression. Capture the log offset, request example.org
 * through this proxy from the Windows host without trusting the private CA,
 * then pass that offset as argv[2]. The client must report TLS trust failure. */
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
$test_before=($argv[1]??'')==='before';$test_offset=(int)($argv[2]??-1);
function portal_check($ok,$message){if(!$ok){throw new RuntimeException($message);}echo "PASS {$message}\n";}
function portal_request($url,$ca){
	$curl=curl_init($url);
	curl_setopt_array($curl,array(CURLOPT_PROXY=>'http://192.168.1.1:3128',CURLOPT_NOPROXY=>'',CURLOPT_INTERFACE=>'192.168.1.1',
		CURLOPT_RETURNTRANSFER=>true,CURLOPT_HEADER=>true,CURLOPT_TIMEOUT=>15,CURLOPT_CAINFO=>$ca,
		CURLOPT_CAPATH=>'/root/kontrol-id-station-id-20261129/empty-ca',
		CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
		CURLOPT_USERAGENT=>'Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36',
		CURLOPT_PROXYHEADER=>array('User-Agent: Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36')));
	$body=curl_exec($curl);$error=curl_errno($curl);$code=curl_getinfo($curl,CURLINFO_RESPONSE_CODE);curl_close($curl);
	return array($code,$body,$error);
}
try{
	$test_empty_ca='/root/kontrol-id-station-id-20261129/empty-ca';
	if(!is_dir($test_empty_ca)){mkdir($test_empty_ca,0700);}
	$test_settings=kontrol_id_get_settings();
	portal_check($test_settings['access_mode']==='explicit_identity'&&$test_settings['unknown_action']==='portal',
		'DEV is configured for explicit identification with portal fallback');
	portal_check($test_offset>=0,'explicit native log offset supplied');
	$test_log=fopen('/var/log/kontrol-id/kontrol-id-access.log','r');fseek($test_log,$test_offset);
	$test_row=false;$test_buffer='';
	for($test_attempt=0;$test_attempt<100&&!$test_row;$test_attempt++){
		$test_buffer.=stream_get_contents($test_log);
		foreach(explode("\n",$test_buffer)as$test_line){
			$test_fields=explode(' ',$test_line,6);
			if(count($test_fields)===6&&$test_fields[3]==='192.168.1.100'&&strpos($test_fields[4],'https://example.org')===0&&strpos($test_fields[5],'Failed to negotiate ssl connection to client')!==false){$test_row=$test_fields;break;}
		}
		if(!$test_row){usleep(100000);}
	}fclose($test_log);
	portal_check((bool)$test_row,'native denied log captures the TLS failure');
	portal_check($test_before?strpos($test_row[2],'https://')===0:$test_row[2]===$test_settings['unknown_user'],
		$test_before?'reproduced redirect URL leaking into username':'TLS-denied log retains the configured unknown username');
	if(!$test_before){
		$test_http=portal_request('http://www.example.com/',KONTROL_ID_CA_FILE);
		portal_check($test_http[0]===302&&strpos($test_http[1],'kontrol_id_portal.php?url=')!==false,'HTTP redirect destination remains intact');
		$test_https=portal_request('https://www.example.com/',KONTROL_ID_CA_FILE);
		portal_check($test_https[2]===0&&$test_https[0]===302&&strpos($test_https[1],'kontrol_id_portal.php?url=')!==false,'HTTPS redirect remains valid with trusted CA and hostname');
	}
}catch(Throwable $test_error){echo 'FAIL '.$test_error->getMessage()."\n";exit(1);}
