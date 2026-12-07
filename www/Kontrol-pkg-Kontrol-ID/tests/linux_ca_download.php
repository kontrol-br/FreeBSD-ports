<?php
/* DEV download regression. Credentials are stdin-only; no station enrollment. */
$test_credentials=json_decode(stream_get_contents(STDIN),true);$test_root=$argv[1]??'';
if(!is_array($test_credentials)||!is_dir($test_root)){exit(2);}
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
function linux_check($ok,$message){if(!$ok){throw new RuntimeException($message);}echo "PASS {$message}\n";}
function linux_token($html){$doc=new DOMDocument();@$doc->loadHTML($html);$node=(new DOMXPath($doc))->query('//input[@name="__csrf_magic"]')->item(0);if(!$node){throw new RuntimeException('Native CSRF token missing');}return $node->getAttribute('value');}
$test_handle=curl_init();curl_setopt_array($test_handle,array(CURLOPT_RETURNTRANSFER=>true,CURLOPT_CAINFO=>KONTROL_ID_CA_FILE,
 CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_PROXY=>'',CURLOPT_TIMEOUT=>20,CURLOPT_COOKIEFILE=>'',CURLOPT_FOLLOWLOCATION=>true));
function linux_request($path,$fields=null){global$test_handle;curl_setopt($test_handle,CURLOPT_URL,'https://192.168.1.1/'.$path);if($fields===null){curl_setopt($test_handle,CURLOPT_HTTPGET,true);}else{curl_setopt($test_handle,CURLOPT_POSTFIELDS,http_build_query($fields));}$body=curl_exec($test_handle);if($body===false){throw new RuntimeException('HTTPS transport failed: '.curl_error($test_handle));}return array(curl_getinfo($test_handle,CURLINFO_RESPONSE_CODE),$body,curl_getinfo($test_handle,CURLINFO_CONTENT_TYPE));}
try{
 $test_login=linux_request('index.php');
 linux_request('index.php',array('__csrf_magic'=>linux_token($test_login[1]),'usernamefld'=>$test_credentials['username'],'passwordfld'=>$test_credentials['password'],'login'=>'Sign In'));unset($test_credentials);
 $test_page=linux_request('kontrol_id_status.php');
 linux_check($test_page[0]===200&&strpos($test_page[1],'kontrol_id_provisioner.php?platform=linux')!==false,'Linux CA download appears on the authenticated GUI');
 $test_linux=linux_request('kontrol_id_provisioner.php?platform=linux');
 linux_check($test_linux[0]===200&&strpos($test_linux[2],'text/x-python')!==false&&strpos($test_linux[1],'#!/usr/bin/env python3')===0,'Linux download returns a configured Python installer');
 linux_check(strpos($test_linux[1],'@@')===false&&strpos($test_linux[1],'PRIVATE KEY-----')===false,'download contains no unresolved placeholders or private key');
 preg_match('/^CA_PEM_B64 = "([A-Za-z0-9+\/=]+)"$/m',$test_linux[1],$test_pem);
 preg_match('/^CA_SHA256 = "([A-F0-9]{64})"$/m',$test_linux[1],$test_fp);
 linux_check(!empty($test_pem[1])&&!empty($test_fp[1])&&strtoupper(openssl_x509_fingerprint(base64_decode($test_pem[1]),'sha256'))===$test_fp[1],'embedded CA fingerprint matches the selected public certificate');
 file_put_contents($test_root.'/Kontrol-ID-CA-Linux.py',$test_linux[1]);
 file_put_contents($test_root.'/linux-ca.crt',base64_decode($test_pem[1]));
 $test_webcert=kontrol_id_extract_item(lookup_cert(config_get_path('system/webgui/ssl-certref','')));
 file_put_contents($test_root.'/linux-portal-public.crt',base64_decode($test_webcert['crt']));
 $test_windows=linux_request('kontrol_id_provisioner.php');
 linux_check($test_windows[0]===200&&substr($test_windows[1],0,2)==='MZ'&&substr($test_windows[1],-8)==='KIDCFG01','Windows download remains intact');
}catch(Throwable$test_error){echo 'FAIL '.$test_error->getMessage()."\n";exit(1);}
finally{curl_close($test_handle);unset($test_credentials);}
