<?php
/* DEV integration. Run before/after an engine-only package reinstall.
 * Requires the existing DEV policy to block xvideos.com. No policy is changed. */
require_once('/etc/inc/config.inc');require_once('/usr/local/pkg/kontrol_id.inc');
function template_check($ok,$message){if(!$ok){throw new RuntimeException($message);}echo "PASS {$message}\n";}
try{
	$test_report=config_get_path('installedpackages/e2guardianlog/config/0',array());
	$test_runtime=e2g_block_runtime_template_path($test_report['report_language']);
	$test_selected=e2g_block_template_path($test_report['block_template']);
	$settings = kontrol_id_get_settings();
	template_check($test_selected && file_get_contents($test_runtime) === e2g_render_block_portal_link(
		file_get_contents($test_selected), $settings, $test_report['report_language']), 'runtime page matches the rendered managed template');
	foreach (e2g_block_template_catalog() as $theme => $filename) {
		$source = file_get_contents(e2g_block_template_path($theme));
		$fixture = array('enable'=>'on', 'access_enable'=>'on', 'access_cert_ref'=>'test', 'access_hostname'=>'portal-a.example.org');
		foreach (array('portal-a.example.org','portal-b.example.org') as $host) {
			$fixture['access_hostname'] = $host;
			$html = e2g_render_block_portal_link($source, $fixture, 'ptbrazilian');
			$dom = new DOMDocument();
			@$dom->loadHTML($html);
			$links = (new DOMXPath($dom))->query('//a[@rel="noreferrer"]');
			template_check($links->length === 1 && $links->item(0)->getAttribute('href') === kontrol_id_access_portal_url($fixture)
				&& trim($links->item(0)->textContent) === 'Entrar no portal', "$theme links to the configured hostname");
		}
		$fixture['access_enable'] = '';
		$html = e2g_render_block_portal_link($source, $fixture, 'ptbrazilian');
		template_check(!str_contains($html, 'rel="noreferrer"') && !str_contains($html, '<!--KONTROL_ACCESS_PORTAL-->'), "$theme hides the inactive portal");
	}
	foreach(glob('/usr/local/etc/e2guardian/e2guardianf*.conf')as$test_group){
		$test_conf=file_get_contents($test_group);
		if(preg_match('/^reportinglevel\s*=\s*3\s*$/m',$test_conf)){
			template_check(strpos($test_conf,"htmltemplate='kontrol-id-block.html'")!==false,'HTML policy group uses the protected runtime filename');
		}
	}
	$test_html=file_get_contents($test_selected);
	preg_match('/data-kontrol-id-block-page="([^"]+)"/',$test_html,$test_marker);
	if(empty($test_marker[0])){throw new RuntimeException('Managed page marker missing');}
	foreach(array('http','https')as$test_scheme){
		$test_curl=curl_init($test_scheme.'://xvideos.com/');
		curl_setopt_array($test_curl,array(CURLOPT_PROXY=>'http://192.168.1.1:3128',CURLOPT_NOPROXY=>'',CURLOPT_INTERFACE=>'127.0.0.1',
			CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>20,CURLOPT_CAINFO=>KONTROL_ID_CA_FILE,
			CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
			CURLOPT_USERAGENT=>'Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36',
			CURLOPT_PROXYHEADER=>array('User-Agent: Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36')));
		$test_body=curl_exec($test_curl);$test_error=curl_error($test_curl);$test_code=curl_getinfo($test_curl,CURLINFO_RESPONSE_CODE);
		$test_verify=curl_getinfo($test_curl,CURLINFO_SSL_VERIFYRESULT);curl_close($test_curl);
		template_check($test_body!==false&&$test_code===200&&$test_verify===0&&strpos($test_body,$test_marker[0])!==false,
			strtoupper($test_scheme).' proxy response delivers selected template with valid TLS: '.$test_error);
		if (kontrol_id_access_enabled($settings)) {
			$dom = new DOMDocument();
			@$dom->loadHTML($test_body);
			$links = (new DOMXPath($dom))->query('//a[@rel="noreferrer"]');
			template_check($links->length === 1 && $links->item(0)->getAttribute('href') === kontrol_id_access_portal_url($settings),
				strtoupper($test_scheme).' policy denial links to the active portal');
		}
	}
}catch(Throwable $test_error){echo 'FAIL '.$test_error->getMessage()."\n";exit(1);}
