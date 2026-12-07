<?php
/* DEV only: check identity denial with the currently selected native catalog. */
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
function language_check($ok,$message){if(!$ok){throw new RuntimeException($message);}echo "PASS {$message}\n";}
try{
	$test_settings=kontrol_id_get_settings();$test_report=config_get_path('installedpackages/e2guardianlog/config/0',array());
	language_check($test_settings['access_mode']==='explicit_identity'&&$test_settings['unknown_action']==='deny','DEV identity denial mode');
	$test_messages=file(E2GUARDIAN_SHAREDIR.'/languages/'.$test_report['report_language'].'/messages');$test_expected=array();
	foreach($test_messages as$test_line){if(preg_match('/^"(910[01])","([^"]+)"/',$test_line,$test_match)){$test_expected[(int)$test_match[1]]=$test_match[2];}}
	language_check(count($test_expected)===2,'selected native catalog includes identification reason/category');
	foreach(array('http','https')as$test_scheme){
		$test_curl=curl_init($test_scheme.'://example.com/');
		curl_setopt_array($test_curl,array(CURLOPT_PROXY=>'http://192.168.1.1:3128',CURLOPT_NOPROXY=>'',CURLOPT_INTERFACE=>'192.168.1.1',
			CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>20,CURLOPT_CAINFO=>KONTROL_ID_CA_FILE,
			CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
			CURLOPT_USERAGENT=>'Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36',
			CURLOPT_PROXYHEADER=>array('User-Agent: Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36')));
		$test_body=curl_exec($test_curl);$test_code=curl_getinfo($test_curl,CURLINFO_RESPONSE_CODE);$test_verify=curl_getinfo($test_curl,CURLINFO_SSL_VERIFYRESULT);$test_error=curl_error($test_curl);curl_close($test_curl);
		language_check($test_body!==false&&$test_code===200&&$test_verify===0,strtoupper($test_scheme).' block page and TLS remain valid: '.$test_error);
		$test_html=html_entity_decode($test_body,ENT_QUOTES|ENT_HTML5,'UTF-8');
		foreach($test_expected as$test_id=>$test_text){language_check(strpos($test_html,$test_text)!==false,strtoupper($test_scheme).' uses '.$test_report['report_language'].' message '.$test_id);}
		language_check(strpos($test_html,'TRANSLATION KEY')===false,'no missing-translation placeholder in the response');
	}
}catch(Throwable $test_error){echo 'FAIL '.$test_error->getMessage()."\n";exit(1);}
